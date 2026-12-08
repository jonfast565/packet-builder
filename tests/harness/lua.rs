use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use packet_builder::Language;
use packet_builder::generators::common::accessors;
use packet_builder::generators::common::lua::index;
use packet_builder::ir::{Member, Module, Packet, ValueType};
use serde_json::Value;

use super::{Case, Target, packet, quote, resolve_path, run, which};

pub struct LuaTarget;

/// The interpreter: `$LUA`, or `lua` on the PATH.
fn lua() -> Option<PathBuf> {
    match std::env::var_os("LUA") {
        Some(l) => {
            let p = PathBuf::from(&l);
            if p.is_file() { Some(p) } else { which(&l.to_string_lossy()) }
        }
        None => which("lua"),
    }
}

/// A `set` value: uint64 values above i64::MAX as hex, since Lua reads
/// larger decimal literals as floats; floats with a `.`.
fn set_literal(v: &Value, m: &Member) -> String {
    match v {
        Value::Number(n) if n.as_i64().is_none() && n.as_u64().is_some() => format!("0x{:x}", n.as_u64().unwrap()),
        Value::Number(_) if matches!(m.ty, ValueType::Float { .. }) => super::set_literal_for(v, m),
        Value::Number(n) => n.to_string(),
        Value::String(s) => quote(s),
        Value::Bool(b) => b.to_string(),
        other => panic!("set values must be numbers, strings or booleans, got {}", other),
    }
}

/// True when no member of `p` is called `name` (the generator skips such accessors).
fn free(p: &Packet, name: &str) -> bool {
    !p.members.iter().any(|m| m.name == name)
}

/// The driver: one generic runner over a table of cases (a function per
/// case would hit Lua's limits on large specs).
const RUNNER: &str = r#"package.path = "./?.lua;" .. package.path
local M = require("packets")

local function unhex(h) return (h:gsub("..", function(x) return string.char(tonumber(x, 16)) end)) end
local function hex(s) return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end)) end
local function js(s)
  return '"' .. s:gsub('[%c"\\]', function(c)
    if c == '"' then return '\\"' end
    if c == "\\" then return "\\\\" end
    return string.format("\\u%04x", c:byte())
  end) .. '"'
end

-- The PbError a pcall caught; anything else is a bug and is raised again.
local function caught(e)
  if getmetatable(e) ~= M.PbError then error(e, 0) end
  return e
end

local function fields(e, pre)
  return string.format(',"%serror":%s,"%skind":%s,"%spath":%s', pre, js(tostring(e)), pre, js(e.kind), pre, js(e.path))
end

-- f(x, args..., version): parameters come before the version.
local function call(f, x, args, version)
  local t = { x }
  for i, a in ipairs(args) do t[i + 1] = a end
  t[#args + 2] = version
  return pcall(f, (table.unpack or unpack)(t, 1, #args + 2))
end

-- Decode d, through a source when `source` is set: { from, to } is a byte
-- range the fetch refuses to load ({} for none).
local function decode(C, d, args, version, source)
  if not source then return call(C.decode, d, args, version) end
  local from, to = source[1], source[2]
  local src = M.PbSource.new(#d, SOURCE_PAGE, function(at, n)
    if from and math.max(at, from) < math.min(at + n, to) then error("fetched an unread byte", 0) end
    return d:sub(at + 1, at + n)
  end)
  return pcall(C.decode_from, M.PbReader.from_source(src))
end

local function run(C, h, version, set, frame, args, source, defaults)
  local d = unhex(h)
  local ok, p
  if defaults then ok, p = true, C.new() else ok, p = decode(C, d, args, version, source) end
  if not ok then
    print('{"ok":false' .. fields(caught(p), "") .. "}")
  else
    if set then set(p) end
    local v = C.to_json(p)
    local ok2, b = call(C.encode, p, args, version)
    if ok2 then
      print('{"ok":true,"value":' .. v .. ',"encoded":"' .. hex(b) .. '"}')
    else
      print('{"ok":true,"value":' .. v .. fields(caught(b), "encode_") .. "}")
    end
  end
  -- Packets with parameters have no stream helpers.
  if #args > 0 then print("{}") return end
  local s
  local ok3, q, n = pcall(C.try_decode, d, version)
  if not ok3 then
    caught(q)
    s = '{"try":"error"'
  else
    s = string.format('{"try":"%s","n":%d', q ~= nil and "done" or "incomplete", n)
  end
  if frame then
    local ok4, f = pcall(C.frame_len, d)
    if not ok4 then
      caught(f)
      s = s .. ',"frame":"error"'
    else
      s = s .. ',"frame":' .. (f == nil and "null" or string.format("%d", f))
    end
  end
  print(s .. "}")
end

"#;

impl Target for LuaTarget {
    fn language(&self) -> Option<Language> {
        Some(Language::Lua)
    }

    fn unavailable(&self) -> Option<String> {
        lua().is_none().then(|| "lua not found (set $LUA or put lua on the PATH)".into())
    }

    fn harness(&self, module: &Module, cases: &[Case], _zero_copy: bool) -> String {
        let mut s = String::from(RUNNER);
        let _ = writeln!(s, "SOURCE_PAGE = {}\n", super::SOURCE_PAGE);
        s.push_str("local cases = {\n");
        for c in cases {
            let p = packet(module, &c.packet);
            let ver = c.version.map(|v| v.to_string()).unwrap_or_else(|| "nil".into());
            // Getters feed setters (re-encoding must still give the input),
            // then `set`, `set_kind` and `set_value`.
            let mut body = String::new();
            for (m, _) in accessors::category_members(module, p) {
                if free(p, &format!("{}_kind", m.name)) && free(p, &format!("set_{}_kind", m.name)) {
                    let _ = write!(body, " local k = p:{0}_kind(); if k then p:set_{0}_kind(k) end;", m.name);
                }
            }
            for (m, _) in accessors::scaled_members(p) {
                if free(p, &format!("{}_value", m.name)) && free(p, &format!("set_{}_value", m.name)) {
                    let _ = write!(body, " p:set_{0}_value(p:{0}_value());", m.name);
                }
            }
            for (path, v) in &c.set {
                let chain = resolve_path(module, p, path);
                let place: String = chain.iter().map(|(_, m)| index(&m.name)).collect();
                let _ = write!(body, " p{} = {};", place, set_literal(v, chain.last().unwrap().1));
            }
            for (name, kind) in &c.set_kind {
                let _ = write!(body, " p:set_{}_kind({});", super::member(p, name).name, quote(kind));
            }
            for (name, v) in &c.set_value {
                let _ = write!(body, " p:set_{}_value({:?});", super::member(p, name).name, v);
            }
            let set = if body.is_empty() { "nil".to_string() } else { format!("function(p){} end", body) };
            let source = match (c.source, c.unread) {
                (false, _) => "false".to_string(),
                (true, None) => "{}".to_string(),
                (true, Some((from, to))) => format!("{{ {}, {} }}", from, to),
            };
            let _ = writeln!(
                s,
                "  {{ M{}, \"{}\", {}, {}, {}, {{ {} }}, {}, {} }},",
                index(&p.name),
                c.hex,
                ver,
                set,
                super::has_frame(module, p),
                c.arg_list(),
                source,
                c.defaults
            );
        }
        s.push_str("}\n\nfor _, c in ipairs(cases) do run(c[1], c[2], c[3], c[4], c[5], c[6], c[7], c[8]) end\n");
        s
    }

    fn build_and_run(&self, dir: &Path, generated: &str, harness: &str) -> Result<String, String> {
        fs::write(dir.join("packets.lua"), generated).unwrap();
        fs::write(dir.join("main.lua"), harness).unwrap();
        let lua = lua().ok_or("lua not found")?;
        run(Command::new(lua).current_dir(dir).arg("main.lua"), "lua harness")
    }
}
