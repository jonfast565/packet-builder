//! The reference interpreter as a test target: it runs the cases in-process,
//! so it needs no toolchain.

use std::path::Path;

use packet_builder::Language;
use packet_builder::generators::common::accessors;
use packet_builder::ir::interp::{self, Value};
use packet_builder::ir::{Module, ValueType};

use super::{Case, Target, packet, resolve_path};

pub struct InterpTarget;

impl Target for InterpTarget {
    fn language(&self) -> Option<Language> {
        None
    }

    fn unavailable(&self) -> Option<String> {
        None
    }

    /// The "program" is the output itself: one JSON line per case.
    fn harness(&self, module: &Module, cases: &[Case], _zero_copy: bool) -> String {
        cases.iter().map(|c| run_case(module, c) + "\n" + &stream_case(module, c) + "\n").collect()
    }

    fn build_and_run(&self, _dir: &Path, _generated: &str, harness: &str) -> Result<String, String> {
        Ok(harness.to_string())
    }
}

fn error_json(e: &interp::Error, pre: &str) -> String {
    format!(
        "\"{0}error\":{1},\"{0}kind\":{2},\"{0}path\":{3}",
        pre,
        Value::Str(e.to_string()).to_json(),
        Value::Str(format!("{:?}", e.kind).to_lowercase()).to_json(),
        Value::Str(e.path.clone()).to_json()
    )
}

fn run_case(module: &Module, c: &Case) -> String {
    let data: Vec<u8> =
        (0..c.hex.len()).step_by(2).map(|i| u8::from_str_radix(&c.hex[i..i + 2], 16).unwrap()).collect();
    let decoded = if c.defaults {
        // Missing members keep their defaults (magic values included).
        Ok(Value::from_json(module, &c.packet, "{}").unwrap_or_else(|e| panic!("{}: defaults: {}", c.name, e)))
    } else if c.source {
        let src = interp::Source::new(data.len(), super::SOURCE_PAGE, |at, buf| {
            let at = at as usize;
            if let Some((from, to)) = c.unread
                && at < to
                && at + buf.len() > from
            {
                return Err(std::io::Error::other("fetched an unread byte"));
            }
            buf.copy_from_slice(&data[at..at + buf.len()]);
            Ok(())
        });
        interp::decode_from(module, &c.packet, &mut interp::Reader::from_source(&src))
    } else {
        interp::decode_args(module, &c.packet, &data, c.version, &c.args)
    };
    let mut value = match decoded {
        Ok(v) => v,
        Err(e) => return format!("{{\"ok\":false,{}}}", error_json(&e, "")),
    };
    // JSON input is the inverse of JSON output.
    let json = value.to_json();
    match Value::from_json(module, &c.packet, &json) {
        Ok(back) => assert_eq!(back.to_json(), json, "{}: JSON round trip", c.name),
        Err(e) => panic!("{}: reading back {}: {}", c.name, json, e),
    }
    for (path, v) in &c.set {
        set(module, &c.packet, &mut value, path, v);
    }
    // What `set_<field>_kind` and `set_<field>_value` store.
    let p = packet(module, &c.packet);
    for (name, kind) in &c.set_kind {
        let m = super::member(p, name);
        let cat = module.categories.iter().find(|x| Some(&x.name) == m.category.as_ref()).expect("tagged member");
        let k = cat.members.iter().find(|x| &x.name == kind).expect("category member");
        set(module, &c.packet, &mut value, name, &serde_json::json!(k.value));
    }
    for (name, real) in &c.set_value {
        let m = super::member(p, name);
        let s = m.scale.expect("scaled member");
        let (lo, hi) = accessors::int_bounds(&m.ty);
        let raw = ((real - s.offset) / s.factor).round();
        let raw = if raw.is_nan() { 0 } else { raw.clamp(lo as f64, hi as f64) as i64 };
        set(module, &c.packet, &mut value, name, &serde_json::json!(raw));
    }
    let dumped = value.to_json();
    match interp::encode_args(module, &c.packet, &value, c.version, &c.args) {
        Ok(b) => format!("{{\"ok\":true,\"value\":{},\"encoded\":{}}}", dumped, Value::Bytes(b).to_json()),
        Err(e) => format!("{{\"ok\":true,\"value\":{},{}}}", dumped, error_json(&e, "encode_")),
    }
}

/// What a stream decoder sees: the bytes taken or still needed, and the
/// frame length from the header.
fn stream_case(module: &Module, c: &Case) -> String {
    if !c.args.is_empty() {
        return "{}".into();
    }
    let data: Vec<u8> =
        (0..c.hex.len()).step_by(2).map(|i| u8::from_str_radix(&c.hex[i..i + 2], 16).unwrap()).collect();
    let mut r = interp::Reader::new(&data);
    if let Some((v, min, latest)) = c.versions(module) {
        let _ = r.set_version(v as i64, min, latest);
    }
    let mut line = match interp::decode_from(module, &c.packet, &mut r) {
        Ok(_) => format!("{{\"try\":\"done\",\"n\":{}", r.position_bits().div_ceil(8)),
        Err(e) if e.kind == interp::ErrorKind::Incomplete => {
            format!("{{\"try\":\"incomplete\",\"n\":{}", e.needed_bits.div_ceil(8).max(1))
        }
        Err(_) => "{\"try\":\"error\"".to_string(),
    };
    let p = packet(module, &c.packet);
    if let (true, Some(f)) = (super::has_frame(module, p), module.frame_length(p)) {
        let frame = match interp::frame_length(module, p, &f, &data) {
            Ok(n) if n >= 0 => n.to_string(),
            Ok(_) => "\"error\"".into(),
            Err(e) if e.kind == interp::ErrorKind::Incomplete => "null".into(),
            Err(_) => "\"error\"".into(),
        };
        line.push_str(&format!(",\"frame\":{}", frame));
    }
    line + "}"
}

/// Overwrite the member at a dotted path with a JSON number or string.
fn set(module: &Module, packet_name: &str, value: &mut Value, path: &str, v: &serde_json::Value) {
    let segments = resolve_path(module, packet(module, packet_name), path);
    let mut cur = value;
    for (_, m) in &segments {
        let Value::Struct(s) = cur else { panic!("{} is not a packet", path) };
        cur = s.get_mut(&m.name).expect("member exists");
    }
    let m = segments.last().unwrap().1;
    *cur = match (&m.ty, v) {
        (_, serde_json::Value::String(s)) => Value::Str(s.clone()),
        (_, serde_json::Value::Bool(b)) => Value::Bool(*b),
        (ValueType::Float { .. }, n) => Value::Float(n.as_f64().unwrap()),
        (_, n) => Value::Int(n.as_i64().map(|x| x as i128).or(n.as_u64().map(|x| x as i128)).unwrap()),
    };
}
