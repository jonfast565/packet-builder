//! A Go struct with `Decode<Name>`/`Encode` functions for one packet.

use super::decode::Decoder;
use super::decode::byte_list;
use super::encode::Encoder;
use super::naming::{field_name, gofmt_widths, member_type, scalar_type};
use crate::generators::common::accessors::{category_members, first_names, float_text, int_bounds, scaled_members};
use crate::generators::common::union::variant_name;
use crate::generators::common::{
    Out, StepEmitter, magic_literal, member_category, param_var, pascal_case, string_literal,
};
use crate::ir::{Arm, Module, Packet, Union, ValueType};

/// The Go name of an arm's kind constant (`MessageBodyText`).
pub fn arm_kind(u: &str, arm: &Arm) -> String {
    format!("{}{}", u, variant_name(arm))
}

/// The Go type of an arm's field: packets by pointer, bytes as a slice.
fn arm_type(arm: &Arm) -> Option<String> {
    match (&arm.ty, arm.is_bytes()) {
        (None, _) => None,
        (Some(_), true) => Some("[]byte".into()),
        (Some(ValueType::Packet(n)), false) => Some(format!("*{}", n)),
        (Some(t), false) => Some(scalar_type(t)),
    }
}

/// A union as a struct: `Kind` says which arm's field holds the value.
pub fn emit_union(out: &mut Out, u: &Union) {
    let kind = format!("{}Kind", u.name);
    out.line(format!("// {} says which arm of a {} is in use.", kind, u.name));
    out.line(format!("type {} int", kind));
    out.line("");
    out.line("const (");
    out.push();
    for (i, arm) in u.arms.iter().enumerate() {
        if i == 0 {
            out.line(format!("{} {} = iota", arm_kind(&u.name, arm), kind));
        } else {
            out.line(arm_kind(&u.name, arm));
        }
    }
    out.pop();
    out.line(")");
    out.line("");
    out.line(format!("// {} holds one of its arms; Kind says which.", u.name));
    out.open(format!("type {} struct {{", u.name));
    let fields: Vec<(String, String)> = std::iter::once(("Kind".to_string(), kind.clone()))
        .chain(u.arms.iter().filter_map(|a| arm_type(a).map(|t| (variant_name(a), t))))
        .collect();
    let names: Vec<String> = fields.iter().map(|(n, _)| n.clone()).collect();
    let widths = gofmt_widths(&names, &vec![false; names.len()]);
    for ((name, ty), width) in fields.iter().zip(widths) {
        out.line(format!("{:<w$} {}", name, ty, w = width));
    }
    out.close("}");
}

pub fn emit_packet(out: &mut Out, module: &Module, p: &Packet, zero_copy: bool) {
    let name = &p.name;
    out.open(format!("type {} struct {{", name));
    let names: Vec<_> = p.members.iter().map(|m| field_name(&m.name)).collect();
    let commented: Vec<_> = p.members.iter().map(|m| member_category(m).is_some()).collect();
    let widths = gofmt_widths(&names, &commented);
    for ((m, name), width) in p.members.iter().zip(&names).zip(widths) {
        if let Some(cat) = member_category(m) {
            out.line(format!("// Values: {}*", cat));
        }
        out.line(format!("{:<w$} {}", name, member_type(m), w = width));
    }
    out.close("}");
    out.line("");

    out.line(format!("// New{} returns a {} whose members declared `== value` hold that value.", name, name));
    out.open(format!("func New{}() *{} {{", name, name));
    out.line(format!("p := &{}{{}}", name));
    for m in &p.members {
        match (&m.array, &m.ty, magic_literal(m)) {
            (None, ValueType::Packet(n), _) => out.line(format!("p.{} = *New{}()", field_name(&m.name), n)),
            (None, _, Some(v)) => out.line(format!("p.{} = {}", field_name(&m.name), v)),
            (Some(_), _, None) if m.magic_bytes().is_some() => {
                out.line(format!("p.{} = {}", field_name(&m.name), byte_list(m.magic_bytes().unwrap_or_default())))
            }
            _ => {}
        }
    }
    out.line("return p");
    out.close("}");
    out.line("");
    emit_category_accessors(out, module, p);
    emit_scale_accessors(out, p);

    // Parameters: `, pbp_a uint8` in signatures, `, pbp_a` in calls.
    let decl: String = p.params.iter().map(|x| format!(", {} {}", param_var(&x.name), scalar_type(&x.ty))).collect();
    let pass: String = p.params.iter().map(|x| format!(", {}", param_var(&x.name))).collect();

    out.line(format!("// Decode{} decodes a {} from the start of data. Trailing bytes are ignored.", name, name));
    out.open(format!("func Decode{}(data []byte{}) (*{}, error) {{", name, decl, name));
    out.line("pbR := NewPbReader(data)");
    out.line(format!("p := pbDecode{}(pbR{})", name, pass));
    out.open("if err := pbR.Err(); err != nil {");
    out.line("return nil, err");
    out.close("}");
    out.line("return &p, nil");
    out.close("}");
    out.line("");
    let versions = p.versions.map(|_| p.version_bounds());
    if let Some((min, latest)) = versions {
        out.line(format!("// Decode{}V decodes a {} as protocol version version ({}..{}).", name, name, min, latest));
        out.open(format!("func Decode{}V(data []byte, version int{}) (*{}, error) {{", name, decl, name));
        out.line("pbR := NewPbReader(data)");
        out.line(format!("pbR.SetVersion(int64(version), {}, {})", min, latest));
        out.open("if err := pbR.Err(); err != nil {");
        out.line("return nil, err");
        out.close("}");
        out.line(format!("p := pbDecode{}(pbR{})", name, pass));
        out.open("if err := pbR.Err(); err != nil {");
        out.line("return nil, err");
        out.close("}");
        out.line("return &p, nil");
        out.close("}");
        out.line("");
    }

    out.line(format!("// DecodeFrom reads a {} from pbR, which keeps its position.", name));
    out.open(format!("func (p *{}) DecodeFrom(pbR *PbReader{}) error {{", name, decl));
    out.line(format!("*p = pbDecode{}(pbR{})", name, pass));
    out.line("return pbR.Err()");
    out.close("}");
    out.line("");

    out.open(format!("func pbDecode{}(pbR *PbReader{}) (p {}) {{", name, decl, name));
    if p.starts_from_defaults() {
        out.line(format!("p = *New{}()", name));
    }
    out.line(format!("pbR.Enter(\"{}\")", name));
    if let Some(scope) = p.version_scope {
        out.line(format!("pbScope := pbR.EnterScope({})", scope));
    }
    if p.needs_start(false) {
        out.line("pb_start := pbR.PositionBits()");
    }
    Decoder::new(p, zero_copy).emit_steps(out);
    if p.version_scope.is_some() {
        out.line("pbR.LeaveScope(pbScope)");
    }
    out.line("pbR.Leave()");
    out.line("return p");
    out.close("}");
    out.line("");

    out.open(format!("func (p *{}) Encode({}) ([]byte, error) {{", name, decl.trim_start_matches(", ")));
    out.line("pbW := NewPbWriter()");
    out.open(format!("if err := p.EncodeTo(pbW{}); err != nil {{", pass));
    out.line("return nil, err");
    out.close("}");
    out.line("return pbW.Finish()");
    out.close("}");
    out.line("");
    if let Some((min, latest)) = versions {
        out.line(format!("// EncodeV encodes as protocol version version ({}..{}).", min, latest));
        out.open(format!("func (p *{}) EncodeV(version int{}) ([]byte, error) {{", name, decl));
        out.line("pbW := NewPbWriter()");
        out.line(format!("pbW.SetVersion(int64(version), {}, {})", min, latest));
        out.open(format!("if err := p.EncodeTo(pbW{}); err != nil {{", pass));
        out.line("return nil, err");
        out.close("}");
        out.line("return pbW.Finish()");
        out.close("}");
        out.line("");
    }

    out.open(format!("func (p *{}) EncodeTo(pbW *PbWriter{}) error {{", name, decl));
    out.line(format!("pbW.Enter(\"{}\")", name));
    if let Some(scope) = p.version_scope {
        out.line(format!("pbScope := pbW.EnterScope({})", scope));
    }
    if p.needs_start(true) {
        out.line("pb_start := pbW.PositionBits()");
    }
    let encoder = Encoder::new(p);
    encoder.emit_locals(out);
    encoder.emit_steps(out);
    if p.version_scope.is_some() {
        out.line("pbW.LeaveScope(pbScope)");
    }
    out.line("pbW.Leave()");
    out.line("return pbW.Err()");
    out.close("}");
    super::json::emit_packet_json(out, p);
    super::stream::emit_streaming(out, module, p);
}

/// The name of accessor `<Field><suffix>`, or None when a member already
/// has that name.
fn accessor_name(p: &Packet, field: &str, suffix: &str) -> Option<String> {
    let name = format!("{}{}", pascal_case(field), suffix);
    (!p.members.iter().any(|m| field_name(&m.name) == name)).then_some(name)
}

/// `<Field>Kind()` and `Set<Field>Kind()` for each member tagged with a
/// category: the raw value stays in the field; the accessors go by the
/// names the description gives its values.
fn emit_category_accessors(out: &mut Out, module: &Module, p: &Packet) {
    for (m, cat) in category_members(module, p) {
        let Some(kind) = accessor_name(p, &m.name, "Kind") else { continue };
        let Some(set) = accessor_name(p, &format!("set_{}", m.name), "Kind") else { continue };
        let field = field_name(&m.name);
        out.line(format!("// {} names the {} value in {}; ok is false when it has no name.", kind, cat.name, field));
        out.open(format!("func (p *{}) {}() (name string, ok bool) {{", p.name, kind));
        out.line(format!("switch p.{} {{", field));
        for c in first_names(cat) {
            out.line(format!("case {}:", c.literal()));
            out.line(format!("\treturn {}, true", string_literal(&c.name)));
        }
        out.line("}");
        out.line("return \"\", false");
        out.close("}");
        out.line("");
        out.line(format!(
            "// {} stores the {} value called name in {}; it returns false (and changes nothing)",
            set, cat.name, field
        ));
        out.line("// when the category has no such name.");
        out.open(format!("func (p *{}) {}(name string) bool {{", p.name, set));
        out.line("switch name {");
        for c in &cat.members {
            out.line(format!("case {}:", string_literal(&c.name)));
            out.line(format!("\tp.{} = {}", field, c.literal()));
        }
        out.line("default:");
        out.line("\treturn false");
        out.line("}");
        out.line("return true");
        out.close("}");
        out.line("");
    }
}

/// `<Field>Value()` and `Set<Field>Value()` for each member with `scale`.
fn emit_scale_accessors(out: &mut Out, p: &Packet) {
    for (m, s) in scaled_members(p) {
        let Some(get) = accessor_name(p, &m.name, "Value") else { continue };
        let Some(set) = accessor_name(p, &format!("set_{}", m.name), "Value") else { continue };
        let field = field_name(&m.name);
        let (lo, hi) = int_bounds(&m.ty);
        let (factor, offset) = (float_text(s.factor), float_text(s.offset));
        let value = if s.offset != 0.0 {
            format!("float64(p.{})*{} + {}", field, factor, offset)
        } else {
            format!("float64(p.{}) * {}", field, factor)
        };
        out.line(format!("// {} is {} as a real number.", get, field));
        out.open(format!("func (p *{}) {}() float64 {{", p.name, get));
        out.line(format!("return {}", value));
        out.close("}");
        out.line("");
        out.line(format!(
            "// {} stores the raw value nearest v in {} (ties away from zero, clamped to {}..{}; NaN stores 0).",
            set, field, lo, hi
        ));
        out.open(format!("func (p *{}) {}(v float64) {{", p.name, set));
        out.line(format!("raw := math.Round((v - {}) / {})", offset, factor));
        out.open("if math.IsNaN(raw) {");
        out.line("raw = 0");
        out.close("}");
        out.line(format!("p.{} = {}(math.Max({}, math.Min({}, raw)))", field, scalar_type(&m.ty), lo, hi));
        out.close("}");
        out.line("");
    }
}
