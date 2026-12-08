//! JSON input: the inverse of [`Value::to_json`]. A small JSON parser (the
//! crate has no JSON dependency) and a typed conversion that turns a JSON
//! document into the value of a packet, ready for [`super::encode`].
//!
//! The shapes are the ones `to_json` writes: integers and floats are
//! numbers, byte buffers and MAC addresses hex strings, strings strings,
//! arrays lists, packets objects and unions `{"kind": arm, "value": ...}`.
//! Members an object leaves out keep their default (magic values included),
//! so a document only needs the fields that vary. An integer may also be
//! given as the name of a member of its category (`"snac"` or
//! `"Channel.snac"`).

use std::fmt::Write;

use super::value::{Struct, Value};
use crate::ir::{Member, Module, ValueType};

/// A parsed JSON document.
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    /// An integer literal (no fraction or exponent), kept exact.
    Int(i128),
    Float(f64),
    Str(String),
    List(Vec<Json>),
    /// Keys in document order.
    Object(Vec<(String, Json)>),
}

impl Json {
    /// Parse a JSON document.
    pub fn parse(text: &str) -> Result<Json, String> {
        let mut p = Parser { s: text.as_bytes(), at: 0, depth: 0 };
        let v = p.value()?;
        p.ws();
        if p.at != p.s.len() {
            return Err(p.err("trailing characters after the JSON value"));
        }
        Ok(v)
    }

    /// Parse a sequence of JSON documents separated by whitespace (JSON
    /// Lines, as `decode --all --json` prints).
    pub fn parse_stream(text: &str) -> Result<Vec<Json>, String> {
        let mut p = Parser { s: text.as_bytes(), at: 0, depth: 0 };
        let mut out = Vec::new();
        loop {
            p.ws();
            if p.at == p.s.len() {
                return Ok(out);
            }
            out.push(p.value()?);
        }
    }

    fn describe(&self) -> &'static str {
        match self {
            Json::Null => "null",
            Json::Bool(_) => "a boolean",
            Json::Int(_) | Json::Float(_) => "a number",
            Json::Str(_) => "a string",
            Json::List(_) => "a list",
            Json::Object(_) => "an object",
        }
    }
}

struct Parser<'a> {
    s: &'a [u8],
    at: usize,
    depth: usize,
}

impl Parser<'_> {
    fn err(&self, msg: &str) -> String {
        let line = self.s[..self.at.min(self.s.len())].iter().filter(|&&c| c == b'\n').count() + 1;
        format!("JSON line {}: {}", line, msg)
    }

    fn ws(&mut self) {
        while self.at < self.s.len() && matches!(self.s[self.at], b' ' | b'\t' | b'\n' | b'\r') {
            self.at += 1;
        }
    }

    fn eat(&mut self, c: u8) -> bool {
        self.ws();
        if self.s.get(self.at) == Some(&c) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    fn word(&mut self, w: &str, v: Json) -> Result<Json, String> {
        if self.s[self.at..].starts_with(w.as_bytes()) {
            self.at += w.len();
            Ok(v)
        } else {
            Err(self.err("unexpected character"))
        }
    }

    fn value(&mut self) -> Result<Json, String> {
        self.ws();
        match self.s.get(self.at) {
            None => Err(self.err("unexpected end of input")),
            Some(b'n') => self.word("null", Json::Null),
            Some(b't') => self.word("true", Json::Bool(true)),
            Some(b'f') => self.word("false", Json::Bool(false)),
            Some(b'"') => self.string().map(Json::Str),
            Some(b'[') => self.nested(|p| {
                let mut items = Vec::new();
                if p.eat(b']') {
                    return Ok(Json::List(items));
                }
                loop {
                    items.push(p.value()?);
                    if p.eat(b']') {
                        return Ok(Json::List(items));
                    }
                    if !p.eat(b',') {
                        return Err(p.err("expected `,` or `]`"));
                    }
                }
            }),
            Some(b'{') => self.nested(|p| {
                let mut fields = Vec::new();
                if p.eat(b'}') {
                    return Ok(Json::Object(fields));
                }
                loop {
                    p.ws();
                    if p.s.get(p.at) != Some(&b'"') {
                        return Err(p.err("expected a key"));
                    }
                    let k = p.string()?;
                    if !p.eat(b':') {
                        return Err(p.err("expected `:`"));
                    }
                    fields.push((k, p.value()?));
                    if p.eat(b'}') {
                        return Ok(Json::Object(fields));
                    }
                    if !p.eat(b',') {
                        return Err(p.err("expected `,` or `}`"));
                    }
                }
            }),
            Some(c) if *c == b'-' || c.is_ascii_digit() => self.number(),
            Some(_) => Err(self.err("unexpected character")),
        }
    }

    fn nested(&mut self, f: impl FnOnce(&mut Self) -> Result<Json, String>) -> Result<Json, String> {
        self.depth += 1;
        if self.depth > 256 {
            return Err(self.err("nested too deeply"));
        }
        self.at += 1;
        let v = f(self);
        self.depth -= 1;
        v
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.at;
        let mut float = false;
        while let Some(&c) = self.s.get(self.at) {
            match c {
                b'0'..=b'9' | b'-' | b'+' => {}
                b'.' | b'e' | b'E' => float = true,
                _ => break,
            }
            self.at += 1;
        }
        let text = std::str::from_utf8(&self.s[start..self.at]).unwrap_or("");
        let bad = || self.err(&format!("bad number `{}`", text));
        if float {
            text.parse::<f64>().map(Json::Float).map_err(|_| bad())
        } else {
            text.parse::<i128>().map(Json::Int).map_err(|_| bad())
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let digits = self.s.get(self.at..self.at + 4).ok_or_else(|| self.err("truncated \\u escape"))?;
        let v = std::str::from_utf8(digits)
            .ok()
            .and_then(|d| u32::from_str_radix(d, 16).ok())
            .ok_or_else(|| self.err("bad \\u escape"))?;
        self.at += 4;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, String> {
        self.at += 1;
        let mut out = String::new();
        loop {
            let start = self.at;
            while let Some(&c) = self.s.get(self.at) {
                if c == b'"' || c == b'\\' || c < 0x20 {
                    break;
                }
                self.at += 1;
            }
            out.push_str(std::str::from_utf8(&self.s[start..self.at]).map_err(|_| self.err("invalid UTF-8"))?);
            match self.s.get(self.at) {
                None => return Err(self.err("unterminated string")),
                Some(b'"') => {
                    self.at += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.at += 1;
                    let c = *self.s.get(self.at).ok_or_else(|| self.err("unterminated string"))?;
                    self.at += 1;
                    match c {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xd800..0xdc00).contains(&hi) && self.s[self.at..].starts_with(b"\\u") {
                                self.at += 2;
                                let lo = self.hex4()?;
                                if !(0xdc00..0xe000).contains(&lo) {
                                    return Err(self.err("unpaired surrogate"));
                                }
                                0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00)
                            } else {
                                hi
                            };
                            out.push(char::from_u32(cp).ok_or_else(|| self.err("unpaired surrogate"))?);
                        }
                        _ => return Err(self.err("bad escape")),
                    }
                }
                Some(_) => return Err(self.err("control character in string")),
            }
        }
    }
}

impl Value {
    /// The value of packet `packet` described by JSON `text` (see the
    /// module documentation for the accepted shapes).
    pub fn from_json(module: &Module, packet: &str, text: &str) -> Result<Value, String> {
        let json = Json::parse(text)?;
        Value::from_json_value(module, packet, &json)
    }

    /// As [`Value::from_json`], from parsed JSON.
    pub fn from_json_value(module: &Module, packet: &str, json: &Json) -> Result<Value, String> {
        Conv { module }.packet(packet, json, packet)
    }
}

struct Conv<'a> {
    module: &'a Module,
}

impl Conv<'_> {
    fn packet(&self, name: &str, json: &Json, path: &str) -> Result<Value, String> {
        let p =
            self.module.packets.iter().find(|p| p.name == name).ok_or_else(|| format!("no packet named `{}`", name))?;
        let Json::Object(fields) = json else {
            return Err(format!("{}: expected an object, found {}", path, json.describe()));
        };
        let mut s = Struct::default_for(self.module, p);
        for (k, v) in fields {
            let Some(m) = p.members.iter().find(|m| &m.name == k) else {
                let mut known = String::new();
                for m in &p.members {
                    let _ = write!(known, "{}{}", if known.is_empty() { "" } else { ", " }, m.name);
                }
                return Err(format!("{}: no member `{}` in `{}` (members: {})", path, k, name, known));
            };
            let at = format!("{}.{}", path, k);
            *s.get_mut(k).expect("default has every member") = self.member(m, v, &at)?;
        }
        Ok(Value::Struct(s))
    }

    fn member(&self, m: &Member, json: &Json, path: &str) -> Result<Value, String> {
        if m.array.is_some() {
            if m.ty.is_byte() {
                return hex(json, path).map(Value::Bytes);
            }
            let Json::List(items) = json else {
                return Err(format!("{}: expected a list, found {}", path, json.describe()));
            };
            return items
                .iter()
                .enumerate()
                .map(|(i, v)| self.scalar(&m.ty, m.category.as_deref(), v, &format!("{}[{}]", path, i)))
                .collect::<Result<_, _>>()
                .map(Value::List);
        }
        self.scalar(&m.ty, m.category.as_deref(), json, path)
    }

    fn scalar(&self, ty: &ValueType, category: Option<&str>, json: &Json, path: &str) -> Result<Value, String> {
        match ty {
            ValueType::Int { .. } => self.int(category, json, path).map(Value::Int),
            ValueType::Bool => match json {
                Json::Bool(b) => Ok(Value::Bool(*b)),
                _ => Err(format!("{}: expected true or false, found {}", path, json.describe())),
            },
            ValueType::Float { .. } => match json {
                Json::Int(v) => Ok(Value::Float(*v as f64)),
                Json::Float(v) => Ok(Value::Float(*v)),
                Json::Null => Ok(Value::Float(f64::NAN)),
                _ => Err(format!("{}: expected a number, found {}", path, json.describe())),
            },
            ValueType::Mac => {
                let b = hex(json, path)?;
                if b.len() != 6 {
                    return Err(format!("{}: a MAC address is 6 bytes, found {}", path, b.len()));
                }
                Ok(Value::Bytes(b))
            }
            ValueType::Str => match json {
                Json::Str(s) => Ok(Value::Str(s.clone())),
                _ => Err(format!("{}: expected a string, found {}", path, json.describe())),
            },
            ValueType::Packet(n) => self.packet(n, json, path),
            ValueType::Union(n) => self.union(n, json, path),
        }
    }

    fn int(&self, category: Option<&str>, json: &Json, path: &str) -> Result<i128, String> {
        match json {
            Json::Int(v) => Ok(*v),
            Json::Bool(b) => Ok(*b as i128),
            Json::Float(f) if f.fract() == 0.0 && f.abs() < 1e19 => Ok(*f as i128),
            Json::Str(s) => {
                let (cat, member) = match s.split_once('.') {
                    Some((c, m)) => (Some(c), m),
                    None => (category, s.as_str()),
                };
                let found = cat
                    .and_then(|c| self.module.categories.iter().find(|k| k.name == c))
                    .and_then(|k| k.members.iter().find(|m| m.name == member).map(|m| (k, m)));
                match found {
                    Some((k, m)) if k.ty.is_signed() => Ok(m.value as i128),
                    Some((_, m)) => Ok(m.value as u64 as i128),
                    None => match category {
                        Some(c) => Err(format!("{}: `{}` is not a member of category `{}`", path, s, c)),
                        None => Err(format!("{}: expected an integer, found a string", path)),
                    },
                }
            }
            _ => Err(format!("{}: expected an integer, found {}", path, json.describe())),
        }
    }

    fn union(&self, name: &str, json: &Json, path: &str) -> Result<Value, String> {
        let u = self.module.union(name).ok_or_else(|| format!("no union named `{}`", name))?;
        let Json::Object(fields) = json else {
            return Err(format!("{}: expected {{\"kind\": ..., \"value\": ...}}, found {}", path, json.describe()));
        };
        let get = |k: &str| fields.iter().find(|(n, _)| n == k).map(|(_, v)| v);
        let Some(Json::Str(kind)) = get("kind") else {
            return Err(format!("{}: a union needs a string `kind` naming its arm", path));
        };
        let arm = u.arms.iter().find(|a| &a.name == kind).ok_or_else(|| {
            let arms: Vec<&str> = u.arms.iter().map(|a| a.name.as_str()).collect();
            format!("{}: no arm `{}` (arms: {})", path, kind, arms.join(", "))
        })?;
        let at = format!("{}.{}", path, kind);
        let value = match (&arm.ty, get("value")) {
            (None, _) => None,
            (Some(_), _) if arm.is_bytes() => Some(Box::new(Value::Bytes(match get("value") {
                Some(v) => hex(v, &at)?,
                None => Vec::new(),
            }))),
            (Some(t), None) => Some(Box::new(Value::default_scalar(self.module, t))),
            (Some(t), Some(v)) => Some(Box::new(self.scalar(t, None, v, &at)?)),
        };
        Ok(Value::Variant { arm: kind.clone(), value })
    }
}

/// Bytes from a hex string (spaces and colons are ignored) or a list of
/// byte values.
fn hex(json: &Json, path: &str) -> Result<Vec<u8>, String> {
    match json {
        Json::Str(s) => {
            let digits: Vec<u8> = s.bytes().filter(|c| !matches!(c, b' ' | b':' | b'-')).collect();
            if !digits.len().is_multiple_of(2) {
                return Err(format!("{}: odd number of hex digits", path));
            }
            digits
                .chunks(2)
                .map(|d| {
                    std::str::from_utf8(d)
                        .ok()
                        .and_then(|d| u8::from_str_radix(d, 16).ok())
                        .ok_or_else(|| format!("{}: `{}` is not hex", path, s))
                })
                .collect()
        }
        Json::List(items) => items
            .iter()
            .enumerate()
            .map(|(i, v)| match v {
                Json::Int(b) if (0..=255).contains(b) => Ok(*b as u8),
                _ => Err(format!("{}[{}]: expected a byte (0 to 255)", path, i)),
            })
            .collect(),
        _ => Err(format!("{}: expected a hex string, found {}", path, json.describe())),
    }
}

#[cfg(test)]
mod tests {
    use super::Json;

    #[test]
    fn parses_json() {
        let j = Json::parse(r#" {"a": [1, -2, 3.5e1, true, null], "b": "x\"\u00e9\ud83d\ude00"} "#).unwrap();
        let Json::Object(f) = j else { panic!() };
        assert_eq!(
            f[0].1,
            Json::List(vec![Json::Int(1), Json::Int(-2), Json::Float(35.0), Json::Bool(true), Json::Null])
        );
        assert_eq!(f[1].1, Json::Str("x\"é😀".into()));
        assert_eq!(Json::parse("18446744073709551615").unwrap(), Json::Int(u64::MAX as i128));
        assert!(Json::parse("[1,]").is_err());
        assert!(Json::parse("{} x").is_err());
        assert!(Json::parse("\"\\ud800\"").is_err());
    }
}
