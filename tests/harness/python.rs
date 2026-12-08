use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;

use packet_builder::Language;
use packet_builder::generators::common::accessors;
use packet_builder::generators::python::ident;
use packet_builder::ir::Module;
use serde_json::Value;

use super::{Case, Target, packet, quote, run, set_literal_for, which};

pub struct PythonTarget;

impl Target for PythonTarget {
    fn language(&self) -> Option<Language> {
        Some(Language::Python)
    }

    fn unavailable(&self) -> Option<String> {
        which("python3").is_none().then(|| "python3 not found on PATH".into())
    }

    fn harness(&self, module: &Module, cases: &[Case], _zero_copy: bool) -> String {
        let mut s = String::from("import json\nfrom packets import *\n\n");
        s.push_str("def pb_e(e, pre):\n    return ',' + ','.join('\"%s%s\":%s' % (pre, k, json.dumps(v)) for k, v in (('error', str(e)), ('kind', e.kind), ('path', e.path)))\n\n");
        s.push_str("def hx(b):\n    return '\"' + bytes(b).hex() + '\"'\n\n");
        for (i, c) in cases.iter().enumerate() {
            let p = packet(module, &c.packet);
            let _ = writeln!(s, "def case_{}():", i);
            s.push_str("    try:\n");
            let ver = c.version.map(|v| format!(", version={}", v)).unwrap_or_default();
            if c.source {
                let _ = writeln!(s, "        d = bytes.fromhex({})", quote(&c.hex));
                s.push_str("        def fetch(at, buf):\n");
                if let Some((from, to)) = c.unread {
                    let _ = writeln!(
                        s,
                        "            if max(at, {}) < min(at + len(buf), {}):\n                raise OSError('fetched an unread byte')",
                        from, to
                    );
                }
                s.push_str("            buf[:] = d[at:at + len(buf)]\n");
                let _ = writeln!(
                    s,
                    "        p = {}.decode_from(PbReader.from_source(PbSource(len(d), {}, fetch)))",
                    p.name,
                    super::SOURCE_PAGE
                );
            } else if c.defaults {
                let _ = writeln!(s, "        p = {}()", p.name);
            } else {
                let _ = writeln!(
                    s,
                    "        p = {}.decode(bytes.fromhex({}){}{})",
                    p.name,
                    quote(&c.hex),
                    c.more_args(),
                    ver
                );
            }
            s.push_str(
                "    except PbError as e:\n        print('{\"ok\":false' + pb_e(e, '') + '}')\n        return\n",
            );
            // Getters feed setters: re-encoding must still give the input.
            for (m, _) in accessors::category_members(module, p) {
                let _ = writeln!(s, "    k = p.{0}_kind()\n    if k is not None:\n        p.set_{0}_kind(k)", m.name);
            }
            for (m, _) in accessors::scaled_members(p) {
                let _ = writeln!(s, "    p.set_{0}_value(p.{0}_value())", m.name);
            }
            for (name, v) in &c.set {
                let m = super::resolve_path(module, p, name).last().unwrap().1;
                let lit = match v {
                    Value::Bool(b) => if *b { "True" } else { "False" }.to_string(),
                    _ => set_literal_for(v, m),
                };
                let _ = writeln!(s, "    p.{} = {}", super::accessor(module, p, name, |_, m| ident(&m.name)), lit);
            }
            for (name, kind) in &c.set_kind {
                let _ = writeln!(s, "    assert p.set_{}_kind({})", super::member(p, name).name, quote(kind));
            }
            for (name, v) in &c.set_value {
                let _ = writeln!(s, "    p.set_{}_value({:?})", super::member(p, name).name, v);
            }
            s.push_str("    v = p.to_json()\n");
            let enc = c.args_then(&ver);
            let _ = writeln!(s, "    try:\n        b = p.encode({})", enc);
            s.push_str("    except PbError as e:\n        print('{\"ok\":true,\"value\":' + v + pb_e(e, 'encode_') + '}')\n        return\n");
            s.push_str("    print('{\"ok\":true,\"value\":' + v + ',\"encoded\":' + hx(b) + '}')\n\n");
            let _ = writeln!(s, "def stream_{}():", i);
            if !c.args.is_empty() {
                s.push_str("    print('{}')\n\n");
                continue;
            }
            let _ = writeln!(s, "    d = bytes.fromhex({})", quote(&c.hex));
            s.push_str("    try:\n");
            let _ = writeln!(s, "        p, n = {}.try_decode(d{})", p.name, ver);
            s.push_str("        s = '{\"try\":\"%s\",\"n\":%d' % (\"done\" if p is not None else \"incomplete\", n)\n");
            s.push_str("    except PbError:\n        s = '{\"try\":\"error\"'\n");
            if super::has_frame(module, p) {
                s.push_str("    try:\n");
                let _ = writeln!(s, "        f = {}.frame_len(d)", p.name);
                s.push_str("        s += ',\"frame\":' + ('null' if f is None else str(f))\n");
                s.push_str("    except PbError:\n        s += ',\"frame\":\"error\"'\n");
            }
            s.push_str("    print(s + '}')\n\n");
        }
        for i in 0..cases.len() {
            let _ = writeln!(s, "case_{}()", i);
            let _ = writeln!(s, "stream_{}()", i);
        }
        s
    }

    fn build_and_run(&self, dir: &Path, generated: &str, harness: &str) -> Result<String, String> {
        fs::write(dir.join("packets.py"), generated).unwrap();
        fs::write(dir.join("main.py"), harness).unwrap();
        run(Command::new("python3").current_dir(dir).args(["-W", "error", "main.py"]), "python harness")
    }
}
