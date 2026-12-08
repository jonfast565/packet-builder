//! A Rust struct with `decode`/`encode` methods for one packet.

use super::decode::Decoder;
use super::decode::byte_list;
use super::encode::Encoder;
use super::naming::{Types, ident, scalar_type};
use crate::generators::common::accessors::{category_members, float_text, int_bounds, scaled_members};
use crate::generators::common::union::variant_name;
use crate::generators::common::{Out, StepEmitter, magic_literal, member_category, param_var};
use crate::ir::{Arm, Module, Packet, Union};

/// A Rust enum with one variant per arm.
pub fn emit_union(out: &mut Out, u: &Union, types: &Types) {
    let g = types.generics(&u.name);
    out.line("#[derive(Debug, Clone, PartialEq)]");
    out.open(format!("pub enum {}{} {{", u.name, g));
    for arm in &u.arms {
        let values: Vec<String> = arm.values.iter().map(|v| v.to_string()).collect();
        out.line(format!(
            "/// {}",
            if arm.default { "Any other selector value.".into() } else { format!("Selector {}.", values.join(", ")) }
        ));
        match arm_type(arm, types) {
            Some(t) => out.line(format!("{}({}),", variant_name(arm), t)),
            None => out.line(format!("{},", variant_name(arm))),
        }
    }
    out.close("}");
    out.line("");
    out.open(format!("impl{} Default for {}{} {{", g, u.name, g));
    out.open("fn default() -> Self {");
    let first = &u.arms[0];
    match arm_type(first, types) {
        Some(_) => out.line(format!("{}::{}(Default::default())", u.name, variant_name(first))),
        None => out.line(format!("{}::{}", u.name, variant_name(first))),
    }
    out.close("}");
    out.close("}");
    out.line("");
}

/// The Rust type an arm holds.
pub fn arm_type(arm: &Arm, types: &Types) -> Option<String> {
    match (&arm.ty, arm.is_bytes()) {
        (None, _) => None,
        (Some(_), true) => Some(types.bytes().into()),
        (Some(t), false) => Some(types.elem(t)),
    }
}

/// `<field>_kind()` and `set_<field>_kind()` for each open member tagged with a category:
/// the raw value stays in the field; the accessor names it when the category does.
fn emit_category_accessors(out: &mut Out, module: &Module, p: &Packet) {
    for (m, cat) in category_members(module, p) {
        let (field, kind, repr) = (ident(&m.name), ident(&cat.name), scalar_type(&cat.ty));
        let stem = field.trim_start_matches("r#");
        out.line(format!("/// The [`{}`] value in `{}`, if the category names it.", kind, field));
        out.open(format!("pub fn {}_kind(&self) -> Option<{}> {{", stem, kind));
        out.line(format!("{}::from_number(self.{} as {})", kind, field, repr));
        out.close("}");
        out.line("");
        out.line(format!("/// Store `kind` in `{}`.", field));
        out.open(format!("pub fn set_{}_kind(&mut self, kind: {}) {{", stem, kind));
        out.line(format!("self.{} = kind.number() as {};", field, scalar_type(&m.ty)));
        out.close("}");
        out.line("");
    }
}

/// `<field>_value()` and `set_<field>_value()` for each member with `scale`.
fn emit_scale_accessors(out: &mut Out, p: &Packet) {
    for (m, s) in scaled_members(p) {
        let field = ident(&m.name);
        let stem = field.trim_start_matches("r#");
        let (lo, hi) = int_bounds(&m.ty);
        let (factor, offset) = (float_text(s.factor), float_text(s.offset));
        let plus = if s.offset != 0.0 { format!(" + {}", offset) } else { String::new() };
        out.line(format!("/// `{}` as a real number: raw * {}{}.", field, factor, plus));
        out.open(format!("pub fn {}_value(&self) -> f64 {{", stem));
        out.line(format!("self.{} as f64 * {}{}", field, factor, plus));
        out.close("}");
        out.line("");
        out.line(format!(
            "/// Store the raw value nearest `value` in `{}` (ties away from zero, clamped to {}..={}; NaN stores 0).",
            field, lo, hi
        ));
        out.open(format!("pub fn set_{}_value(&mut self, value: f64) {{", stem));
        out.line(format!("let raw = ((value - {}) / {}).round();", offset, factor));
        out.line(format!(
            "self.{} = if raw.is_nan() {{ 0 }} else {{ raw.clamp({}.0, {}.0) as {} }};",
            field,
            lo,
            hi,
            scalar_type(&m.ty)
        ));
        out.close("}");
        out.line("");
    }
}

pub fn emit_packet(out: &mut Out, module: &Module, p: &Packet, types: &Types) {
    let name = &p.name;
    let g = types.generics(name);

    let magic = p.members.iter().any(|m| m.magic().is_some() || m.magic_bytes().is_some());
    out.line(if magic { "#[derive(Debug, Clone, PartialEq)]" } else { "#[derive(Debug, Clone, PartialEq, Default)]" });
    out.open(format!("pub struct {}{} {{", name, g));
    for m in &p.members {
        if let Some(cat) = member_category(m) {
            out.line(format!("/// Values from [`{}`].", ident(cat)));
        }
        out.line(format!("pub {}: {},", ident(&m.name), types.member(m)));
    }
    out.close("}");
    out.line("");

    if magic {
        // Members with `== value` start with that value.
        out.open(format!("impl{} Default for {}{} {{", g, name, g));
        out.open("fn default() -> Self {");
        out.open(format!("{} {{", name));
        for m in &p.members {
            let v = match (magic_literal(m), m.magic_bytes()) {
                (Some(v), _) => v,
                (None, Some(b)) if types.member(m).starts_with("Cow") => format!("Cow::Borrowed(&{})", byte_list(b)),
                (None, Some(b)) => format!("{}.to_vec()", byte_list(b)),
                (None, None) => "Default::default()".into(),
            };
            out.line(format!("{}: {},", ident(&m.name), v));
        }
        out.close("}");
        out.close("}");
        out.close("}");
        out.line("");
    }

    // Parameters: `, pbp_a: u8` in signatures, `, pbp_a` in calls.
    let decl: String = p.params.iter().map(|x| format!(", {}: {}", param_var(&x.name), scalar_type(&x.ty))).collect();
    let pass: String = p.params.iter().map(|x| format!(", {}", param_var(&x.name))).collect();
    let touch = |out: &mut Out| {
        for x in &p.params {
            out.line(format!("let _ = {};", param_var(&x.name)));
        }
    };

    out.open(format!("impl{} {}{} {{", g, name, g));
    emit_category_accessors(out, module, p);
    emit_scale_accessors(out, p);

    // Zero-copy values borrow the input for 'a.
    let (data_ty, reader_ty) = if g.is_empty() { ("&[u8]", "PbReader") } else { ("&'a [u8]", "PbReader<'a>") };

    // decode
    out.line("/// Decode from the start of `data`. Trailing bytes are ignored.");
    out.open(format!("pub fn decode(data: {}{}) -> Result<Self, PbError> {{", data_ty, decl));
    out.line("let mut pb_r = PbReader::new(data);");
    out.line(format!("Self::decode_from(&mut pb_r{})", pass));
    out.close("}");
    out.line("");
    let versions = p.versions.map(|_| p.version_bounds());
    if let Some((min, latest)) = versions {
        out.line(format!("/// Decode as protocol version `version` ({}..={}).", min, latest));
        out.open(format!("pub fn decode_v(data: {}, version: u32{}) -> Result<Self, PbError> {{", data_ty, decl));
        out.line("let mut pb_r = PbReader::new(data);");
        out.line(format!("pb_r.set_version(version as i64, {}, {})?;", min, latest));
        out.line(format!("Self::decode_from(&mut pb_r{})", pass));
        out.close("}");
        out.line("");
    }
    out.open(format!("pub fn decode_from(pb_r: &mut {}{}) -> Result<Self, PbError> {{", reader_ty, decl));
    touch(out);
    out.line(format!("pb_r.enter(\"{}\")?;", name));
    if let Some(scope) = p.version_scope {
        out.line(format!("let pb_scope = pb_r.enter_scope({});", scope));
    }
    out.line("let mut p = Self::default();");
    if p.needs_start(false) {
        out.line("let pb_start = pb_r.position_bits();");
    }
    Decoder::new(p, types.zero_copy).emit_steps(out);
    if p.version_scope.is_some() {
        out.line("pb_r.leave_scope(pb_scope);");
    }
    out.line("pb_r.leave();");
    out.line("Ok(p)");
    out.close("}");
    out.line("");

    // encode
    out.open(format!("pub fn encode(&self{}) -> Result<Vec<u8>, PbError> {{", decl));
    out.line("let mut pb_w = PbWriter::new();");
    out.line(format!("self.encode_to(&mut pb_w{})?;", pass));
    out.line("pb_w.finish()");
    out.close("}");
    out.line("");
    if let Some((min, latest)) = versions {
        out.line(format!("/// Encode as protocol version `version` ({}..={}).", min, latest));
        out.open(format!("pub fn encode_v(&self, version: u32{}) -> Result<Vec<u8>, PbError> {{", decl));
        out.line("let mut pb_w = PbWriter::new();");
        out.line(format!("pb_w.set_version(version as i64, {}, {})?;", min, latest));
        out.line(format!("self.encode_to(&mut pb_w{})?;", pass));
        out.line("pb_w.finish()");
        out.close("}");
        out.line("");
    }
    out.open(format!("pub fn encode_to(&self, pb_w: &mut PbWriter{}) -> Result<(), PbError> {{", decl));
    touch(out);
    out.line(format!("pb_w.enter(\"{}\")?;", name));
    if let Some(scope) = p.version_scope {
        out.line(format!("let pb_scope = pb_w.enter_scope({});", scope));
    }
    out.line("let p = self;");
    if p.needs_start(true) {
        out.line("let pb_start = pb_w.position_bits();");
    }
    let encoder = Encoder::new(p);
    encoder.emit_locals(out);
    encoder.emit_steps(out);
    if p.version_scope.is_some() {
        out.line("pb_w.leave_scope(pb_scope);");
    }
    out.line("pb_w.leave();");
    out.line("Ok(())");
    out.close("}");

    super::json::emit_packet_json(out, p);
    super::stream::emit_streaming(out, module, p, data_ty);
    out.close("}");
}
