//! What a packet looks like on the wire in one protocol version, in words
//! that can be compared between two descriptions.

use std::collections::BTreeSet;

use super::version::{arms_at, at_version, condition, reads_arm};
use crate::ast::Endianness;
use crate::ir::expr::{CmpOp, LogicOp};
use crate::ir::frame::steps_in;
use crate::ir::{
    Arm, CheckKind, Codec, Count, Member, Packet, PacketRef, Step, StrMode, TExpr, TextEncoding, ValueType,
};

/// A field or bitfield member, or padding (`_`).
pub struct Field {
    pub name: String,
    /// How it travels: `2 bytes big-endian`.
    pub kind: String,
    /// What else both sides must agree on: (what, how), the same list for
    /// every field.
    pub rules: Vec<(&'static str, String)>,
    pub union: Option<UnionShape>,
}

pub struct UnionShape {
    /// The union's type name.
    pub name: String,
    pub arms: Vec<ArmShape>,
}

pub struct ArmShape {
    pub name: String,
    pub values: Vec<i64>,
    pub default: bool,
    pub kind: String,
}

pub struct Shape {
    pub fields: Vec<Field>,
    pub params: Vec<String>,
    pub asserts: Vec<String>,
    /// Calculated members something on the wire depends on.
    pub calcs: Vec<(String, String)>,
}

fn endian(e: &Endianness) -> &'static str {
    if *e == Endianness::Le { "little-endian" } else { "big-endian" }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// `u8`, `i16`: the type of a parameter or calculated member.
fn type_name(ty: &ValueType) -> String {
    match ty {
        ValueType::Int { width, signed } => format!("{}{}", if *signed { "i" } else { "u" }, width),
        ValueType::Float { width } => format!("float{}", width),
        ValueType::Bool => "bool".into(),
        _ => String::new(),
    }
}

/// Describes one packet in version `v`, collecting the members its wire
/// expressions read.
struct Describer<'a> {
    p: &'a Packet,
    v: u32,
    reads: Vec<usize>,
}

impl Describer<'_> {
    fn text(&mut self, e: &TExpr) -> String {
        let e = at_version(e, self.v);
        e.deps(&mut self.reads);
        self.p.show(&e)
    }

    fn nested(&mut self, r: &PacketRef) -> String {
        if r.args.is_empty() {
            return format!("packet {}", r.name);
        }
        let args: Vec<String> = r.args.iter().map(|a| self.text(a)).collect();
        format!("packet {}({})", r.name, args.join(", "))
    }

    /// How a value travels, in words.
    fn codec(&mut self, c: &Codec) -> String {
        match c {
            Codec::Bytes { nbytes: 1, .. } => "1 byte".into(),
            Codec::Bytes { nbytes, endian: e } => format!("{} bytes {}", nbytes, endian(e)),
            Codec::Bits { width } => format!("{} bits", width),
            Codec::Float { width, endian: e } => format!("{}-bit float {}", width, endian(e)),
            Codec::Mac => "mac address".into(),
            Codec::Packet(r) => self.nested(r),
            Codec::Varint(k) => k.name().into(),
            Codec::Str(StrMode::Padded) => "padded text".into(),
            Codec::Str(StrMode::Exact) => "text".into(),
            Codec::Str(StrMode::CString) => "NUL-terminated text".into(),
            Codec::Str(StrMode::Prefixed { prefix, .. }) => format!("text with a {} length", self.codec(prefix)),
            Codec::Str(StrMode::Terminated { term, optional }) => {
                format!("text ending in {}{}", hex(term), if *optional { " or at the end" } else { "" })
            }
        }
    }

    fn value(&mut self, ty: &ValueType, codec: &Codec, count: &Option<Count>) -> String {
        let mut out = self.codec(codec);
        match ty {
            ValueType::Int { signed: true, .. } if !matches!(codec, Codec::Varint(_)) => out.push_str(" signed"),
            ValueType::Bool => out.push_str(" bool"),
            _ => {}
        }
        match count {
            None => {}
            Some(Count::Expr(e)) => out.push_str(&format!(", `{}` of them", self.text(e))),
            Some(Count::Remaining) => out.push_str(", to the end"),
            Some(Count::Until(e)) => out.push_str(&format!(", until `{}`", self.text(e))),
            Some(Count::Terminated { term, optional }) => {
                let end = if *optional { " or the end" } else { "" };
                out.push_str(&format!(", up to {}{}", hex(term), end));
            }
        }
        out
    }

    fn checks(&mut self, m: &Member) -> String {
        let mut out = Vec::new();
        for c in m.enforced_checks() {
            let Some(cond) = condition(&c.cond, self.v) else { continue };
            out.push(match &c.kind {
                CheckKind::Bytes(b) => format!("{} == x\"{}\"", m.name, hex(b)),
                _ => value_set(&m.name, &cond).unwrap_or_else(|| self.text(&cond)),
            });
        }
        out.join(" and ")
    }

    /// The rules of member `m`, besides its size and window.
    fn rules(&mut self, m: &Member) -> Vec<(&'static str, String)> {
        let derived = match m.derived_expr() {
            None => String::new(),
            Some(e) => {
                let e = at_version(e, self.v);
                // A family's tags follow from the arms, compared on their own.
                let text = if reads_arm(&e) { "the tag of the packet held".into() } else { self.text(&e) };
                let mut text = format!("= {}", text);
                if m.lenient {
                    text.push_str(" lenient");
                }
                text
            }
        };
        let scale = m.scale.map(|s| format!("{} offset {}", s.factor, s.offset)).unwrap_or_default();
        let encoding = if m.encoding == TextEncoding::Utf8 { "" } else { m.encoding.name() };
        let checks = self.checks(m);
        vec![("derivation", derived), ("checks", checks), ("scale", scale), ("text encoding", encoding.into())]
    }

    fn arm(&mut self, a: &Arm, values: Vec<i64>) -> ArmShape {
        let kind = match (&a.ty, &a.codec) {
            (Some(ty), Some(c)) => self.value(ty, c, &a.count),
            _ => "nothing".into(),
        };
        ArmShape { name: a.name.clone(), values, default: a.default, kind }
    }

    fn describe(mut self) -> Shape {
        let p = self.p;
        let mut fields: Vec<Field> = Vec::new();
        let mut asserts = Vec::new();
        let mut positions = Vec::new();
        let mut size = String::new();
        let pad = |kind: String| Field { name: "_".into(), kind, rules: Vec::new(), union: None };
        for i in steps_in(p, self.v) {
            let (member, kind, union) = match &p.steps[i] {
                Step::OpenWindow { size: e, exact } => {
                    size = format!("{}{}", self.text(e), if *exact { " exact" } else { "" });
                    continue;
                }
                Step::CloseWindow { .. } | Step::OpenGate { .. } | Step::CloseGate { .. } => continue,
                Step::Calc { member } => {
                    // `remaining` depends on where it is read.
                    if p.members[*member].is_decode_only() {
                        let after = fields.last().map(|f| f.name.clone()).unwrap_or_default();
                        positions.push((*member, format!(" after `{}`", after)));
                    }
                    continue;
                }
                Step::Assert { index } => {
                    if let Some(c) = condition(&p.asserts[*index].cond, self.v) {
                        asserts.push(self.text(&c));
                    }
                    continue;
                }
                Step::Align { bytes } => {
                    fields.push(pad(format!("padding to {} bytes", bytes)));
                    continue;
                }
                Step::Bitfield { parts, container, .. } => {
                    let container = self.codec(container);
                    for part in parts {
                        let m = &p.members[part.member];
                        let sign = if part.signed { " signed" } else { "" };
                        let kind = format!(
                            "bits {}..{} of {}{}{}",
                            part.shift,
                            part.shift + part.width - 1,
                            container,
                            sign,
                            if m.ty == ValueType::Bool { " bool" } else { "" }
                        );
                        let rules = self.rules(m);
                        fields.push(Field { name: m.name.clone(), kind, rules, union: None });
                    }
                    if parts.is_empty() {
                        fields.push(pad(container));
                    }
                    continue;
                }
                Step::Field { member: None, ty, codec, array } => {
                    let mut kind = self.value(ty, codec, array);
                    if !size.is_empty() {
                        kind.push_str(&format!(" in {} bytes", std::mem::take(&mut size)));
                    }
                    fields.push(pad(kind));
                    continue;
                }
                Step::Field { member: Some(m), ty, codec, array } => (*m, self.value(ty, codec, array), None),
                Step::At { member, target, offset, root } => {
                    let (target, offset) = (self.nested(target), self.text(offset));
                    let kind = format!("{} at {}`{}`", target, if *root { "root " } else { "" }, offset);
                    (*member, kind, None)
                }
                Step::Switch { member, selector, arms } => {
                    let (selector, arms) = arms_at(selector, arms, self.v);
                    let kind = format!("union picked by `{}`", self.text(&selector));
                    let arms = arms.into_iter().map(|(a, vals)| self.arm(a, vals)).collect();
                    let ValueType::Union(name) = &p.members[*member].ty else { continue };
                    (*member, kind, Some(UnionShape { name: name.clone(), arms }))
                }
            };
            let mut rules = self.rules(&p.members[member]);
            rules.push(("size", std::mem::take(&mut size)));
            fields.push(Field { name: p.members[member].name.clone(), kind, rules, union });
        }
        // Calculated members, and those they read in turn.
        let mut calcs = Vec::new();
        let mut next = 0;
        while next < self.reads.len() {
            let m = self.reads[next];
            next += 1;
            let Some(e) = p.members[m].calc_expr() else { continue };
            if self.reads[..next - 1].contains(&m) {
                continue;
            }
            let at = positions.iter().find(|(x, _)| *x == m).map(|(_, s)| s.as_str()).unwrap_or("");
            let text = format!("{} = {}{}", type_name(&p.members[m].ty), self.text(e), at);
            calcs.push((p.members[m].name.clone(), text));
        }
        let params = p.params.iter().map(|x| type_name(&x.ty)).collect();
        Shape { fields, params, asserts, calcs }
    }
}

/// Packet `p` in version `v`.
pub fn shape(p: &Packet, v: u32) -> Shape {
    Describer { p, v, reads: Vec::new() }.describe()
}

/// A test of member `name` against a set of values, spelled the same however
/// the set was written: sorted, and consecutive values as a range.
fn value_set(name: &str, cond: &TExpr) -> Option<String> {
    fn collect(e: &TExpr, out: &mut BTreeSet<i64>) -> Option<()> {
        match e {
            TExpr::Logic { op: LogicOp::Or, a, b } => {
                collect(a, out)?;
                collect(b, out)
            }
            TExpr::Cmp { op: CmpOp::Eq, a, b, .. } => match (&**a, &**b) {
                (TExpr::Ref { .. }, TExpr::IntLit(v)) => {
                    out.insert(*v);
                    Some(())
                }
                _ => None,
            },
            _ => None,
        }
    }
    let mut values = BTreeSet::new();
    collect(cond, &mut values)?;
    let (lo, hi) = (*values.first()?, *values.last()?);
    if values.len() > 1 && lo.checked_add(values.len() as i64 - 1) == Some(hi) {
        return Some(format!("{} >= {} and {} <= {}", name, lo, name, hi));
    }
    let list: Vec<String> = values.iter().map(|v| v.to_string()).collect();
    Some(if list.len() == 1 { format!("{} == {}", name, lo) } else { format!("{} in {{{}}}", name, list.join(", ")) })
}
