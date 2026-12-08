//! A nested Java class with `decode`/`encode` methods for one packet, and
//! the class hierarchy of a union.

use super::decode::Decoder;
use super::decode::byte_list;
use super::encode::Encoder;
use super::naming::{
    arm_class, bytes_type, class_name, default_value, field_name, magic_static, member_type, scalar_type,
};
use crate::generators::common::accessors::{category_members, first_names, float_text, int_bounds, scaled_members};
use crate::generators::common::{Out, StepEmitter, member_category, param_var, string_literal};
use crate::ir::{Module, Packet, Union, ValueType};

/// A union as an abstract class with one final subclass per arm; arms with
/// a value hold it in `value`. Packet types are qualified with the outer
/// class, since an arm's class may share a packet's name.
pub fn emit_union(out: &mut Out, u: &Union, outer: &str, zero_copy: bool) {
    let name = class_name(&u.name);
    out.line("/** One arm of a union: the subclass says which. */");
    out.open(format!("public abstract static class {} {{", name));
    out.line(format!("public static {} pbDefault() {{", name));
    out.line(format!("    return new {}();", arm_class(&u.name, &u.arms[0], outer)));
    out.line("}");
    for arm in &u.arms {
        out.line("");
        let doc = if arm.default {
            "Any other selector value.".to_string()
        } else {
            let v: Vec<String> = arm.values.iter().map(|v| v.to_string()).collect();
            format!("Selector {}.", v.join(", "))
        };
        out.line(format!("/** {} */", doc));
        let v = arm_class(&u.name, arm, outer);
        let (ty, default) = match (&arm.ty, arm.is_bytes()) {
            (None, _) => {
                out.line(format!("public static final class {} extends {} {{}}", v, name));
                continue;
            }
            (Some(_), true) => (
                bytes_type(zero_copy).to_string(),
                if zero_copy { "java.nio.ByteBuffer.allocate(0)".to_string() } else { "new byte[0]".to_string() },
            ),
            (Some(ValueType::Packet(n)), false) => {
                let t = format!("{}.{}", outer, class_name(n));
                (t.clone(), format!("new {}()", t))
            }
            (Some(t), false) => (scalar_type(t), String::new()),
        };
        out.open(format!("public static final class {} extends {} {{", v, name));
        if default.is_empty() {
            out.line(format!("public {} value;", ty));
        } else {
            out.line(format!("public {} value = {};", ty, default));
        }
        out.line("");
        out.line(format!("public {}() {{}}", v));
        out.line("");
        out.line(format!("public {}({} value) {{", v, ty));
        out.line("    this.value = value;");
        out.line("}");
        out.close("}");
    }
    super::json::emit_union_json(out, u, outer);
    out.close("}");
}

/// `<field>Kind()` and `set<Field>Kind(String)` for each member tagged with
/// a category: the name of its value (null when unnamed), and storing the
/// value of a name (false, and nothing stored, for an unknown name).
fn emit_category_accessors(out: &mut Out, module: &Module, p: &Packet) {
    for (m, cat) in category_members(module, p) {
        let field = field_name(&m.name);
        out.line("");
        out.line(format!(
            "/** The {{@link {}}} name of {{@code {}}}, or null if it has none. */",
            class_name(&cat.name),
            field
        ));
        out.open(format!("public String {}() {{", field_name(&format!("{}_kind", m.name))));
        out.line(format!("long pbV = (long)this.{};", field));
        for c in first_names(cat) {
            out.line(format!("if (pbV == {}L) return {};", c.value, string_literal(&c.name)));
        }
        out.line("return null;");
        out.close("}");
        out.line("");
        out.line(format!(
            "/** Store the {{@link {}}} value named {{@code name}} in {{@code {}}}; false if there is none. */",
            class_name(&cat.name),
            field
        ));
        out.open(format!("public boolean {}(String name) {{", field_name(&format!("set_{}_kind", m.name))));
        for c in &cat.members {
            out.open(format!("if ({}.equals(name)) {{", string_literal(&c.name)));
            out.line(format!("this.{} = ({}){}L;", field, scalar_type(&m.ty), c.value));
            out.line("return true;");
            out.close("}");
        }
        out.line("return false;");
        out.close("}");
    }
}

/// `<field>Value()` and `set<Field>Value(double)` for each member with `scale`.
fn emit_scale_accessors(out: &mut Out, p: &Packet) {
    for (m, s) in scaled_members(p) {
        let field = field_name(&m.name);
        let (lo, hi) = int_bounds(&m.ty);
        let (factor, offset) = (float_text(s.factor), float_text(s.offset));
        let plus = if s.offset != 0.0 { format!(" + {}", offset) } else { String::new() };
        out.line("");
        out.line(format!("/** {{@code {}}} as a real number: raw * {}{}. */", field, factor, plus));
        out.open(format!("public double {}() {{", field_name(&format!("{}_value", m.name))));
        out.line(format!("return (double)this.{} * {}{};", field, factor, plus));
        out.close("}");
        out.line("");
        out.line(format!(
            "/** Store the raw value nearest {{@code value}} in {{@code {}}} (ties away from zero, clamped to {}..{}; NaN stores 0). */",
            field, lo, hi
        ));
        out.open(format!("public void {}(double value) {{", field_name(&format!("set_{}_value", m.name))));
        out.line(format!(
            "this.{} = ({})Pb.scaled((value - {}) / {}, {}L, {}L);",
            field,
            scalar_type(&m.ty),
            offset,
            factor,
            lo,
            hi
        ));
        out.close("}");
    }
}

pub fn emit_packet(out: &mut Out, module: &Module, p: &Packet, zero_copy: bool, outer: &str) {
    let name = class_name(&p.name);
    out.open(format!("public static final class {} {{", name));
    for m in &p.members {
        if let Some(cat) = member_category(m) {
            out.line(format!("/** Values from {{@link {}}}. */", class_name(cat)));
        }
        if let (Some(b), true) = (m.magic_bytes(), zero_copy && m.array.is_some() && m.ty.is_byte()) {
            out.line(format!("private static final byte[] {} = {};", magic_static(&m.name), byte_list(b)));
        }
        let decl = format!("public {} {}", member_type(m, zero_copy), field_name(&m.name));
        match default_value(m, zero_copy) {
            Some(d) => out.line(format!("{} = {};", decl, d)),
            None => out.line(format!("{};", decl)),
        }
    }
    emit_category_accessors(out, module, p);
    emit_scale_accessors(out, p);
    // Parameters: `, int pbp_a` in signatures, `, pbp_a` in calls.
    let decl: String = p.params.iter().map(|x| format!(", {} {}", scalar_type(&x.ty), param_var(&x.name))).collect();
    let pass: String = p.params.iter().map(|x| format!(", {}", param_var(&x.name))).collect();
    let own = |s: &str| s.trim_start_matches(", ").to_string();
    let versions = p.versions.map(|_| p.version_bounds());
    out.line("");
    out.line("/** Decode from the start of {@code data}. Trailing bytes are ignored. */");
    out.open(format!("public static {} decode(byte[] data{}) {{", name, decl));
    out.line(format!("return decodeFrom(new PbReader(data){});", pass));
    out.close("}");
    if let Some((min, latest)) = versions {
        out.line("");
        out.line(format!(
            "/** Decode as protocol version {{@code version}} ({}..{}); 0: the one in the data, or the latest. */",
            min, latest
        ));
        out.open(format!("public static {} decode(byte[] data{}, int version) {{", name, decl));
        out.line("PbReader pbR = new PbReader(data);");
        out.line(format!("if (version != 0) pbR.setVersion(version, {}, {});", min, latest));
        out.line(format!("return decodeFrom(pbR{});", pass));
        out.close("}");
    }
    out.line("");
    out.open(format!("public static {} decodeFrom(PbReader pbR{}) {{", name, decl));
    out.line(format!("pbR.enter(\"{}\");", p.name));
    if let Some(scope) = p.version_scope {
        out.line(format!("boolean pb_scope = pbR.enterScope({});", scope));
    }
    out.line(format!("{} p = new {}();", name, name));
    if p.needs_start(false) {
        out.line("long pb_start = pbR.positionBits();");
    }
    Decoder::new(p, zero_copy, outer).emit_steps(out);
    if p.version_scope.is_some() {
        out.line("pbR.leaveScope(pb_scope);");
    }
    out.line("pbR.leave();");
    out.line("return p;");
    out.close("}");
    out.line("");
    out.open(format!("public byte[] encode({}) {{", own(&decl)));
    out.line("PbWriter pbW = new PbWriter();");
    out.line(format!("encodeTo(pbW{});", pass));
    out.line("return pbW.finish();");
    out.close("}");
    if let Some((min, latest)) = versions {
        out.line("");
        out.line(format!("/** Encode as protocol version {{@code version}} ({}..{}); 0: the latest. */", min, latest));
        out.open(format!("public byte[] encode({}int version) {{", own(&format!("{}, ", own(&decl)))));
        out.line("PbWriter pbW = new PbWriter();");
        out.line(format!("if (version != 0) pbW.setVersion(version, {}, {});", min, latest));
        out.line(format!("encodeTo(pbW{});", pass));
        out.line("return pbW.finish();");
        out.close("}");
    }
    out.line("");
    out.open(format!("public void encodeTo(PbWriter pbW{}) {{", decl));
    out.line(format!("pbW.enter(\"{}\");", p.name));
    if let Some(scope) = p.version_scope {
        out.line(format!("boolean pb_scope = pbW.enterScope({});", scope));
    }
    out.line(format!("{} p = this;", name));
    if p.needs_start(true) {
        out.line("long pb_start = pbW.positionBits();");
    }
    let encoder = Encoder::new(p, outer);
    encoder.emit_locals(out);
    encoder.emit_steps(out);
    if p.version_scope.is_some() {
        out.line("pbW.leaveScope(pb_scope);");
    }
    out.line("pbW.leave();");
    out.close("}");
    super::json::emit_packet_json(out, p);
    super::stream::emit_streaming(out, module, p);
    out.close("}");
}
