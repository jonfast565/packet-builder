//! Cross-language test driver.
//!
//! For every `tests/specs/*.json` file the driver generates a parser from
//! the referenced `.packet` file, writes a small program in the target
//! language that decodes each test vector, prints the decoded value as JSON,
//! re-encodes it and prints the bytes. The output is compared against the
//! expectations in the spec file.
//!
//! Spec file format:
//! ```json
//! { "spec": "features.packet",
//!   "cases": [
//!     { "name": "flags", "packet": "Flags8", "hex": "b0",
//!       "expect": { "one": 1, "two": 2 } },            // decoded members (subset)
//!     { "name": "short", "packet": "Item", "hex": "00", "error": true },
//!     { "name": "range", "packet": "Flags8", "hex": "b0",
//!       "set": { "two": 4 }, "encode_error": true },   // mutate, then encode
//!     { "name": "trail", "packet": "Item", "hex": "000100ff",
//!       "encoded": "00010000" }                         // expected re-encoding
//!   ] }
//! ```
//! Unless `encoded` or an error is given, re-encoding must reproduce `hex`.
//! `"defaults": true` encodes a default-constructed packet instead of
//! decoding `hex` (members with `==` checks, byte sequences included, start
//! with their magic values); the result must be `hex` (or `encoded`).
//! `"set_kind": {"color": "blue"}` calls the category setter
//! `set_<field>_kind` with that category member, and `"set_value": {"temp":
//! 21.5}` the scale setter `set_<field>_value`, after `set` and before
//! encoding. Before `set`, every driver also feeds each accessor getter back
//! into its setter (`set_x_kind(x_kind())` when the value has a name,
//! `set_x_value(x_value())`), so re-encoding checks the getters too.
//! `set` values may be numbers (floats always spelled with a `.` for float
//! members: `set_literal_for`), strings, or booleans for `bool` members.
//! `"access": true` next to `"spec"` adds the views of `generate --access`
//! (`<Packet>_<field>`), which cases decode like any other packet.
//! `PB_ACCESS_ALL=1 cargo test` adds them to every spec, so every view of
//! every feature must compile in every language.
//! `version` (files with `version N`) is the protocol version the caller
//! passes to decode, encode and try_decode.
//! `args` (a list of integers) are the arguments of a packet with
//! parameters, such as the index of an element view (`<Packet>_<field>_at`).
//! Such packets have no stream helpers: drivers print `{}` as the second line.
//! `"source": true` next to `"spec"` decodes every case through a seekable
//! source instead of a buffer (`decode_from` on the runtime's source
//! reader), fetched in pages of 4 bytes; such specs give no `version` or
//! `args`. A case's `"unread": [from, to]` is a byte range the fetch
//! callback refuses to load, so decoding fails if it touches it.
//! `error_kind` / `error_path` (and `encode_error_kind` / `encode_error_path`)
//! also check the error's kind (`incomplete`, `invalid`, `range`, `text`,
//! `mismatch`, `constraint`) and where it happened (`Packet.field[1].field`).
//!
//! Every driver prints two JSON lines per case. The first: `{"ok":false,
//! "error":..,"kind":..,"path":..}` when decoding fails, otherwise
//! `{"ok":true,"value":..}` plus `"encoded":"hex"` or `"encode_error":..,
//! "encode_kind":..,"encode_path":..`. The second is what the stream helpers
//! say about the same bytes: `{"try":"done","n":bytes taken}`,
//! `{"try":"incomplete","n":bytes needed}` or `{"try":"error"}`, plus
//! `"frame":size` (null while the header is incomplete, "error" for a bad
//! length) for packets with a frame length (`has_frame`).

pub mod ada;
pub mod c;
pub mod cobol;
pub mod cpp;
pub mod csharp;
pub mod fortran;
pub mod go;
pub mod interp;
pub mod java;
pub mod lua;
pub mod pascal;
pub mod python;
pub mod rust;
pub mod swift;
pub mod typescript;
pub mod zig;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use packet_builder::ir::{Member, Module, Packet};
use packet_builder::{GenOptions, Language};
use serde_json::Value;

pub struct Case {
    pub name: String,
    pub packet: String,
    pub hex: String,
    /// Scalar members to overwrite before encoding: (member name, value).
    pub set: Vec<(String, Value)>,
    /// `"defaults": true`: encode a default-constructed packet (members with
    /// `==` checks hold their magic values) instead of decoding `hex`; the
    /// encoding must give `hex` (or `encoded`).
    pub defaults: bool,
    /// Category setters to call before encoding (after `set`): (member, name
    /// of a category member). Drivers call `set_<field>_kind`.
    pub set_kind: Vec<(String, String)>,
    /// Scale setters to call before encoding (after `set_kind`): (member,
    /// real value). Drivers call `set_<field>_value`.
    pub set_value: Vec<(String, f64)>,
    pub expect: Option<serde_json::Map<String, Value>>,
    pub error: bool,
    pub encode_error: bool,
    pub encoded: Option<String>,
    pub error_kind: Option<String>,
    pub error_path: Option<String>,
    pub encode_error_kind: Option<String>,
    pub encode_error_path: Option<String>,
    /// Derived robustness case: any outcome is fine as long as the decoder
    /// reports it cleanly (no crash, leak or hang).
    pub any: bool,
    /// The protocol version the caller passes (files with `version N`);
    /// None: the version in the data, or the latest.
    pub version: Option<u32>,
    /// Arguments of a packet with parameters, passed to decode and encode.
    pub args: Vec<i64>,
    /// Decode through a seekable source (pages of `SOURCE_PAGE` bytes).
    pub source: bool,
    /// Bytes `from..to` the source must not fetch.
    pub unread: Option<(usize, usize)>,
}

/// The page size of the sources test drivers build.
pub const SOURCE_PAGE: usize = 4;

impl Case {
    /// Whether the case builds its value other than by decoding `hex`
    /// alone (`defaults`, `set_kind`, `set_value`).
    pub fn mutates(&self) -> bool {
        self.defaults || !self.set_kind.is_empty() || !self.set_value.is_empty()
    }

    /// The arguments as a comma-separated list (empty without parameters).
    pub fn arg_list(&self) -> String {
        self.args.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", ")
    }

    /// The arguments, then `rest` (`, version` or empty): the whole
    /// argument list of a call whose only other arguments are optional.
    pub fn args_then(&self, rest: &str) -> String {
        if self.args.is_empty() { rest.trim_start_matches(", ").to_string() } else { self.arg_list() + rest }
    }

    /// The arguments with a leading `, `, to follow other arguments.
    pub fn more_args(&self) -> String {
        self.args.iter().map(|a| format!(", {}", a)).collect()
    }

    /// `(version, min, latest)` when the case gives a version.
    /// The case's version with its packet's bounds (a family with versions
    /// of its own has its own).
    pub fn versions(&self, module: &Module) -> Option<(u32, u32, u32)> {
        let vs = module.packets.iter().find(|p| p.name == self.packet).and_then(|p| p.versions).or(module.versions)?;
        self.version.map(|v| (v, vs.min, vs.latest))
    }
}

pub struct Spec {
    pub name: String,
    pub module: Module,
    pub cases: Vec<Case>,
}

pub fn specs_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("specs")
}

pub fn load_specs() -> Vec<Spec> {
    let mut paths: Vec<PathBuf> = fs::read_dir(specs_dir())
        .expect("tests/specs exists")
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().map(|x| x == "json").unwrap_or(false))
        .collect();
    paths.sort();
    paths.iter().map(|p| load_spec(p)).collect()
}

fn load_spec(path: &Path) -> Spec {
    let text = fs::read_to_string(path).unwrap();
    let json: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {}", path.display(), e));
    let packet_file = json["spec"].as_str().expect("spec field");
    let source_path = path.parent().unwrap().join(packet_file);
    let mut module = packet_builder::compile_file(&source_path).unwrap_or_else(|e| panic!("{}", e.render()));
    // `"access": true`: generate with views (`generate --access`), so cases
    // can decode `<Packet>_<field>`.
    if std::env::var("PB_ACCESS_ALL").is_ok() || json.get("access").and_then(|a| a.as_bool()).unwrap_or(false) {
        module.add_views().unwrap();
    }

    let source = json.get("source").and_then(|a| a.as_bool()).unwrap_or(false);
    let mut cases = Vec::new();
    for c in json["cases"].as_array().expect("cases array") {
        let hex: String = c["hex"].as_str().expect("hex").chars().filter(|c| !c.is_whitespace()).collect();
        let set = c
            .get("set")
            .and_then(|s| s.as_object())
            .map(|o| o.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default();
        let text = |k: &str| c.get(k).and_then(|e| e.as_str()).map(str::to_string);
        let (error_kind, error_path) = (text("error_kind"), text("error_path"));
        let (encode_error_kind, encode_error_path) = (text("encode_error_kind"), text("encode_error_path"));
        let case = Case {
            name: c["name"].as_str().expect("name").to_string(),
            packet: c["packet"].as_str().expect("packet").to_string(),
            hex,
            set,
            defaults: c.get("defaults").and_then(|d| d.as_bool()).unwrap_or(false),
            set_kind: c
                .get("set_kind")
                .and_then(|s| s.as_object())
                .map(|o| o.iter().map(|(k, v)| (k.clone(), v.as_str().expect("category member name").into())).collect())
                .unwrap_or_default(),
            set_value: c
                .get("set_value")
                .and_then(|s| s.as_object())
                .map(|o| o.iter().map(|(k, v)| (k.clone(), v.as_f64().expect("number"))).collect())
                .unwrap_or_default(),
            expect: c.get("expect").and_then(|e| e.as_object()).cloned(),
            error: c.get("error").and_then(|e| e.as_bool()).unwrap_or(false)
                || error_kind.is_some()
                || error_path.is_some(),
            encode_error: c.get("encode_error").and_then(|e| e.as_bool()).unwrap_or(false)
                || encode_error_kind.is_some()
                || encode_error_path.is_some(),
            encoded: c
                .get("encoded")
                .and_then(|e| e.as_str())
                .map(|s| s.chars().filter(|c| !c.is_whitespace()).collect()),
            error_kind,
            error_path,
            encode_error_kind,
            encode_error_path,
            any: false,
            version: c.get("version").and_then(|v| v.as_u64()).map(|v| v as u32),
            args: c
                .get("args")
                .and_then(|a| a.as_array())
                .map(|a| a.iter().map(|v| v.as_i64().expect("integer argument")).collect())
                .unwrap_or_default(),
            source,
            unread: c.get("unread").and_then(|u| u.as_array()).map(|u| {
                let at = |i: usize| u[i].as_u64().expect("byte offset") as usize;
                (at(0), at(1))
            }),
        };
        assert!(
            !source || (case.version.is_none() && case.args.is_empty()),
            "{}: case {}: source specs take no version or arguments",
            path.display(),
            case.name
        );
        assert!(
            module.packets.iter().any(|p| p.name == case.packet),
            "{}: case {} uses unknown packet {}",
            path.display(),
            case.name,
            case.packet
        );
        cases.push(case);
    }
    let derived = derived_cases(&cases);
    cases.extend(derived);
    Spec { name: path.file_stem().unwrap().to_string_lossy().into_owned(), module, cases }
}

/// Truncated and bit-flipped variants of every vector. Decoders must handle
/// them without crashing; with sanitizers (C) and leak checks (Zig) this
/// also exercises cleanup on every error path.
fn derived_cases(cases: &[Case]) -> Vec<Case> {
    let mut out = Vec::new();
    let mut seed: u64 = 0x9e3779b97f4a7c15;
    for c in cases.iter().filter(|c| c.set.is_empty() && !c.mutates()) {
        let bytes: Vec<u8> =
            (0..c.hex.len() / 2).map(|i| u8::from_str_radix(&c.hex[2 * i..2 * i + 2], 16).unwrap()).collect();
        let mut variants: Vec<Vec<u8>> = truncation_points(bytes.len()).map(|n| bytes[..n].to_vec()).collect();
        for _ in 0..4 {
            if bytes.is_empty() {
                break;
            }
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let mut v = bytes.clone();
            let bit = (seed % (bytes.len() as u64 * 8)) as usize;
            v[bit / 8] ^= 0x80 >> (bit % 8);
            variants.push(v);
        }
        for (i, v) in variants.into_iter().enumerate() {
            out.push(Case {
                name: format!("{} (variant {})", c.name, i),
                packet: c.packet.clone(),
                hex: v.iter().map(|b| format!("{:02x}", b)).collect(),
                set: Vec::new(),
                defaults: false,
                set_kind: Vec::new(),
                set_value: Vec::new(),
                expect: None,
                error: false,
                encode_error: false,
                encoded: None,
                error_kind: None,
                error_path: None,
                encode_error_kind: None,
                encode_error_path: None,
                any: true,
                version: c.version,
                args: c.args.clone(),
                source: c.source,
                unread: None,
            });
        }
    }
    out
}

/// Vectors up to this size are truncated at every length.
const EVERY_PREFIX_UP_TO: usize = 4096;
/// A larger vector keeps every prefix of its head and tail and samples the
/// middle: every prefix of an n-byte vector puts O(n^2) bytes of literals in
/// each harness (2 GB for a 32 KB vector, which go build never finishes).
const DENSE_HEAD: usize = 512;
const DENSE_TAIL: usize = 64;
const SAMPLE_STRIDE: usize = 257; // prime, so samples land at varied offsets within repeated records

/// The prefix lengths a vector of `len` bytes is truncated to.
fn truncation_points(len: usize) -> Box<dyn Iterator<Item = usize>> {
    if len <= EVERY_PREFIX_UP_TO {
        return Box::new(0..len);
    }
    let tail_from = len - DENSE_TAIL;
    let middle = (DENSE_HEAD..tail_from).step_by(SAMPLE_STRIDE);
    Box::new((0..DENSE_HEAD).chain(middle).chain(tail_from..len))
}

/// A target language as seen by the test driver.
pub trait Target {
    /// The generated language, or None for the reference interpreter.
    fn language(&self) -> Option<Language>;
    fn name(&self) -> &'static str {
        self.language().map(|l| l.name()).unwrap_or("interp")
    }
    /// Returns a reason when the toolchain is missing.
    fn unavailable(&self) -> Option<String>;
    /// Program that runs every case and prints its JSON lines; the code
    /// was generated with `--zero-copy` when `zero_copy`.
    fn harness(&self, module: &Module, cases: &[Case], zero_copy: bool) -> String;
    /// Write `generated` and `harness` into `dir`, build, run, return stdout.
    fn build_and_run(&self, dir: &Path, generated: &str, harness: &str) -> Result<String, String>;
}

pub fn packet<'a>(module: &'a Module, name: &str) -> &'a Packet {
    module.packets.iter().find(|p| p.name == name).expect("packet exists")
}

pub fn member<'a>(p: &'a Packet, name: &str) -> &'a Member {
    p.members.iter().find(|m| m.name == name).unwrap_or_else(|| panic!("packet {} has no member {}", p.name, name))
}

/// Resolve a dotted `set` path such as `header.flags` through nested
/// (non-array) packet members: returns (owning packet, member) per segment.
pub fn resolve_path<'a>(module: &'a Module, p: &'a Packet, path: &str) -> Vec<(&'a Packet, &'a Member)> {
    let mut out = Vec::new();
    let mut cur = p;
    for seg in path.split('.') {
        let m = member(cur, seg);
        out.push((cur, m));
        if let packet_builder::ir::ValueType::Packet(n) = &m.ty {
            cur = packet(module, n);
        }
    }
    out
}

/// Accessor for a `set` path using a per-language member naming function.
pub fn accessor(module: &Module, p: &Packet, path: &str, name: impl Fn(&Packet, &Member) -> String) -> String {
    resolve_path(module, p, path).into_iter().map(|(owner, m)| name(owner, m)).collect::<Vec<_>>().join(".")
}

/// Literal for a `set` value: a number, or a double-quoted string literal
/// (valid in every target language for printable text). Numbers for float
/// members always have a `.` (`2051.0`).
pub fn set_literal_for(v: &Value, m: &Member) -> String {
    match (v, &m.ty) {
        (Value::Number(n), packet_builder::ir::ValueType::Float { .. }) => {
            let f = n.as_f64().expect("number");
            let s = format!("{:?}", f);
            if s.contains('.') || s.contains('e') { s } else { format!("{}.0", s) }
        }
        _ => set_literal(v),
    }
}

/// Literal for a `set` value: a number, or a double-quoted string literal
/// (valid in every target language for printable text).
pub fn set_literal(v: &Value) -> String {
    match v {
        Value::Number(n) => n.to_string(),
        Value::String(s) => quote(s),
        Value::Bool(b) => b.to_string(),
        other => panic!("set values must be numbers, strings or booleans, got {}", other),
    }
}

pub fn run(cmd: &mut Command, what: &str) -> Result<String, String> {
    let output = cmd.output().map_err(|e| format!("{}: cannot start {:?}: {}", what, cmd, e))?;
    if !output.status.success() {
        return Err(format!(
            "{} failed ({}):\n--- stdout ---\n{}\n--- stderr ---\n{}",
            what,
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

pub fn which(program: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(program)).find(|p| p.is_file())
}

pub fn work_dir(target: &str, spec: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("codegen").join(target).join(spec);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Generate, build and run every spec for `target`, then check the results.
pub fn run_target(target: &dyn Target) {
    let name = target.name();
    if let Some(reason) = target.unavailable() {
        if std::env::var("PB_REQUIRE_ALL").is_ok() {
            panic!("{} toolchain required (PB_REQUIRE_ALL is set): {}", name, reason);
        }
        eprintln!("skipping {} tests: {}", name, reason);
        return;
    }

    let mut failures = Vec::new();
    // Every spec runs with the default options and with --zero-copy (the
    // interpreter has no options).
    let modes: &[bool] = if target.language().is_some() { &[false, true] } else { &[false] };
    for (spec, &zero_copy) in load_specs().iter().flat_map(|s| modes.iter().map(move |m| (s, m))) {
        let mode = if zero_copy { "-zero-copy" } else { "" };
        let name = format!("{}{}", target.name(), mode);
        let name = name.as_str();
        let dir = work_dir(name, &spec.name);
        let opts = GenOptions { zero_copy, ..GenOptions::default() };
        let generated = match target.language() {
            Some(lang) => packet_builder::generate_module(&spec.module, lang, &opts),
            None => String::new(),
        };
        let harness = target.harness(&spec.module, &spec.cases, zero_copy);
        let stdout = match target.build_and_run(&dir, &generated, &harness) {
            Ok(s) => s,
            Err(e) => {
                failures.push(format!("[{} / {}] {}", name, spec.name, e));
                continue;
            }
        };
        let lines: Vec<&str> = stdout.lines().filter(|l| l.starts_with('{')).collect();
        if lines.len() != 2 * spec.cases.len() {
            failures.push(format!(
                "[{} / {}] expected {} result lines, got {}:\n{}",
                name,
                spec.name,
                2 * spec.cases.len(),
                lines.len(),
                stdout
            ));
            continue;
        }
        for (case, pair) in spec.cases.iter().zip(lines.chunks(2)) {
            let sequential = !uses_at(&spec.module, packet(&spec.module, &case.packet));
            let result = check_case(case, pair[0]).and_then(|_| {
                // Stream helpers read a buffer: a source case's decode may
                // fail where they do not.
                if case.args.is_empty() && !case.source {
                    check_stream(case, sequential, pair[0], pair[1])
                } else {
                    Ok(())
                }
            });
            if let Err(e) = result {
                failures.push(format!(
                    "[{} / {} / {}] {}\n    output: {}\n    stream: {}",
                    name, spec.name, case.name, e, pair[0], pair[1]
                ));
            }
        }
    }
    if !failures.is_empty() {
        panic!("{} failure(s):\n{}", failures.len(), failures.join("\n"));
    }
}

fn check_case(case: &Case, line: &str) -> Result<(), String> {
    let out: Value = serde_json::from_str(line).map_err(|e| format!("invalid JSON from harness: {}", e))?;
    let ok = out["ok"].as_bool().unwrap_or(false);
    if case.any {
        return if out.get("ok").is_some() { Ok(()) } else { Err("malformed result".into()) };
    }
    if case.error {
        if ok {
            return Err("expected a decode error, but decoding succeeded".into());
        }
        return check_error(&out, "kind", "path", &case.error_kind, &case.error_path);
    }
    if !ok {
        return Err(format!("decode failed: {}", out["error"]));
    }
    if let Some(expect) = &case.expect {
        for (k, v) in expect {
            let got = out["value"].get(k).ok_or_else(|| format!("member `{}` missing from output", k))?;
            if !json_eq(v, got) {
                return Err(format!("member `{}`: expected {}, got {}", k, v, got));
            }
        }
    }
    if case.encode_error {
        if out.get("encode_error").is_none() {
            return Err("expected an encode error, but encoding succeeded".into());
        }
        return check_error(&out, "encode_kind", "encode_path", &case.encode_error_kind, &case.encode_error_path);
    }
    if let Some(e) = out.get("encode_error") {
        return Err(format!("encode failed: {}", e));
    }
    let want = case.encoded.as_deref().unwrap_or(&case.hex).to_ascii_lowercase();
    let got = out["encoded"].as_str().unwrap_or("").to_ascii_lowercase();
    if want != got {
        return Err(format!("re-encoded bytes differ:\n      want {}\n      got  {}", want, got));
    }
    Ok(())
}

/// Whether `packet` has stream helpers that find its size from its header.
pub fn has_frame(module: &Module, packet: &Packet) -> bool {
    packet.params.is_empty() && module.frame_length(packet).is_some()
}

/// Whether decoding `p` reads data elsewhere (`at`), directly or in a
/// nested packet: then it takes fewer bytes than the vector holds.
fn uses_at(module: &Module, p: &Packet) -> bool {
    fn visit(module: &Module, p: &Packet, seen: &mut Vec<String>) -> bool {
        if seen.contains(&p.name) {
            return false;
        }
        seen.push(p.name.clone());
        p.steps.iter().any(|s| match s {
            packet_builder::ir::Step::At { .. } => true,
            packet_builder::ir::Step::Field { codec: packet_builder::ir::Codec::Packet(r), .. } => {
                visit(module, packet(module, &r.name), seen)
            }
            packet_builder::ir::Step::Switch { arms, .. } => arms.iter().any(|a| match &a.codec {
                Some(packet_builder::ir::Codec::Packet(r)) => visit(module, packet(module, &r.name), seen),
                _ => false,
            }),
            _ => false,
        })
    }
    visit(module, p, &mut Vec::new())
}

/// Check the stream helpers against the decode result for the same bytes;
/// `sequential`: the packet takes every byte of a vector it decodes.
fn check_stream(case: &Case, sequential: bool, line: &str, stream: &str) -> Result<(), String> {
    let out: Value = serde_json::from_str(line).map_err(|e| format!("invalid JSON from harness: {}", e))?;
    let st: Value = serde_json::from_str(stream).map_err(|e| format!("invalid stream JSON from harness: {}", e))?;
    let kind = st["try"].as_str().unwrap_or("");
    let n = st["n"].as_u64();
    if out["ok"].as_bool().unwrap_or(false) {
        let n = match (kind, n) {
            ("done", Some(n)) => n,
            _ => return Err("try_decode should succeed like decode".into()),
        };
        if sequential && !case.any && case.encoded.is_none() && n as usize != case.hex.len() / 2 {
            return Err(format!("try_decode took {} byte(s) of {}", n, case.hex.len() / 2));
        }
        if let Some(frame) = st.get("frame")
            && frame.as_u64() != Some(n)
        {
            return Err(format!("frame_len says {} but the packet took {} byte(s)", frame, n));
        }
        return Ok(());
    }
    match (out["kind"].as_str(), kind, n) {
        (Some("incomplete"), "incomplete", Some(n)) if n > 0 => Ok(()),
        (Some("incomplete"), ..) => Err("try_decode should ask for more bytes".into()),
        (_, "error", _) => Ok(()),
        _ => Err("try_decode should fail like decode".into()),
    }
}

/// Compare an error's reported kind and path with the expectations.
fn check_error(
    out: &Value,
    kind_key: &str,
    path_key: &str,
    kind: &Option<String>,
    path: &Option<String>,
) -> Result<(), String> {
    for (key, want) in [(kind_key, kind), (path_key, path)] {
        // A driver that cannot know the path (Zig rejects some values at
        // compile time) leaves the key out.
        if let (Some(want), Some(got)) = (want, out.get(key)) {
            let got = got.as_str().unwrap_or("");
            if got != want {
                return Err(format!("error {}: expected `{}`, got `{}`", key, want, got));
            }
        }
    }
    Ok(())
}

fn json_eq(want: &Value, got: &Value) -> bool {
    match (want, got) {
        (Value::Number(a), Value::Number(b)) => {
            if let (Some(x), Some(y)) = (a.as_i64(), b.as_i64()) {
                return x == y;
            }
            if let (Some(x), Some(y)) = (a.as_u64(), b.as_u64()) {
                return x == y;
            }
            let (x, y) = (a.as_f64().unwrap(), b.as_f64().unwrap());
            x == y || (x - y).abs() <= 1e-9 * x.abs().max(y.abs())
        }
        (Value::String(a), Value::String(b)) => a.eq_ignore_ascii_case(b),
        (Value::Array(a), Value::Array(b)) => a.len() == b.len() && a.iter().zip(b).all(|(x, y)| json_eq(x, y)),
        (Value::Object(a), Value::Object(b)) => a.iter().all(|(k, v)| b.get(k).map(|g| json_eq(v, g)).unwrap_or(false)),
        (a, b) => a == b,
    }
}

/// Escape a string for a double-quoted literal in C-like languages.
pub fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
