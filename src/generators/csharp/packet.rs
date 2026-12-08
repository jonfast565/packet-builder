//! A sealed C# class with `Decode`/`Encode` methods for one packet.

use super::decode::Decoder;
use super::encode::Encoder;
use super::naming::{
    accessor_names, arm_class, bytes_type, default_value, magic_static, member_type, prop_name, scalar_type,
};
use crate::generators::common::accessors::{category_members, first_names, float_text, int_bounds, scaled_members};
use crate::generators::common::{Out, StepEmitter, member_category, param_var, string_literal};
use crate::ir::{Module, Packet, Union, ValueType};

/// A union as an abstract class with one sealed subclass per arm; arms with
/// a value hold it in `Value`. Packet types are spelled with the namespace,
/// since an arm's class may share a packet's name.
pub fn emit_union(out: &mut Out, u: &Union, ns: &str, zero_copy: bool) {
    out.line("/// <summary>One arm of a union: the subclass says which.</summary>");
    out.line(format!("public abstract class {}", u.name));
    out.open("{");
    out.line(format!("public static {} PbDefault() => new {}();", u.name, arm_class(&u.name, &u.arms[0])));
    for arm in &u.arms {
        out.line("");
        let doc = if arm.default {
            "Any other selector value.".to_string()
        } else {
            let v: Vec<String> = arm.values.iter().map(|v| v.to_string()).collect();
            format!("Selector {}.", v.join(", "))
        };
        out.line(format!("/// <summary>{}</summary>", doc));
        let v = arm_class(&u.name, arm);
        match (&arm.ty, arm.is_bytes()) {
            (None, _) => out.line(format!("public sealed class {} : {} {{ }}", v, u.name)),
            (Some(_), true) => out.line(format!(
                "public sealed class {} : {} {{ public {} Value {{ get; set; }} = Array.Empty<byte>(); }}",
                v,
                u.name,
                bytes_type(zero_copy)
            )),
            (Some(ValueType::Packet(n)), false) => out.line(format!(
                "public sealed class {} : {} {{ public global::{}.{} Value {{ get; set; }} = new global::{}.{}(); }}",
                v, u.name, ns, n, ns, n
            )),
            (Some(t), false) => out.line(format!(
                "public sealed class {} : {} {{ public {} Value {{ get; set; }} }}",
                v,
                u.name,
                scalar_type(t)
            )),
        }
    }
    super::json::emit_union_json(out, u);
    out.close("}");
}

/// `XKind()` and `SetXKind(string)` for each member tagged with a category:
/// the name of its value (null when unnamed), and storing the value of a name
/// (false, and nothing stored, for an unknown name).
fn emit_category_accessors(out: &mut Out, module: &Module, p: &Packet) {
    for (m, cat) in category_members(module, p) {
        let Some((get, set)) = accessor_names(p, m, "kind") else { continue };
        let prop = prop_name(&p.name, &m.name);
        out.line("");
        out.line(format!(
            "/// <summary>The <see cref=\"{}\"/> name of <see cref=\"{}\"/>, or null if it has none.</summary>",
            cat.name, prop
        ));
        out.line(format!("public string {}()", get));
        out.open("{");
        out.line(format!("switch (unchecked((long)this.{}))", prop));
        out.open("{");
        for c in first_names(cat) {
            out.line(format!("case {}L: return {};", c.value, string_literal(&c.name)));
        }
        out.line("default: return null;");
        out.close("}");
        out.close("}");
        out.line("");
        out.line(format!(
            "/// <summary>Store the <see cref=\"{}\"/> value named <paramref name=\"name\"/> in <see cref=\"{}\"/>; false if there is none.</summary>",
            cat.name, prop
        ));
        out.line(format!("public bool {}(string name)", set));
        out.open("{");
        out.line("switch (name)");
        out.open("{");
        for c in &cat.members {
            out.line(format!(
                "case {}: this.{} = unchecked(({}){}L); return true;",
                string_literal(&c.name),
                prop,
                scalar_type(&m.ty),
                c.value
            ));
        }
        out.line("default: return false;");
        out.close("}");
        out.close("}");
    }
}

/// `XValue()` and `SetXValue(double)` for each member with `scale`.
fn emit_scale_accessors(out: &mut Out, p: &Packet) {
    for (m, s) in scaled_members(p) {
        let Some((get, set)) = accessor_names(p, m, "value") else { continue };
        let prop = prop_name(&p.name, &m.name);
        let (lo, hi) = int_bounds(&m.ty);
        let (factor, offset) = (float_text(s.factor), float_text(s.offset));
        let plus = if s.offset != 0.0 { format!(" + {}", offset) } else { String::new() };
        out.line("");
        out.line(format!(
            "/// <summary><see cref=\"{}\"/> as a real number: raw * {}{}.</summary>",
            prop, factor, plus
        ));
        out.line(format!("public double {}() => (double)this.{} * {}{};", get, prop, factor, plus));
        out.line("");
        out.line(format!(
            "/// <summary>Store the raw value nearest <paramref name=\"value\"/> in <see cref=\"{}\"/> (ties away from zero, clamped to {}..{}; NaN stores 0).</summary>",
            prop, lo, hi
        ));
        out.line(format!(
            "public void {}(double value) => this.{} = unchecked(({})Pb.Scaled((value - {}) / {}, {}L, {}L));",
            set,
            prop,
            scalar_type(&m.ty),
            offset,
            factor,
            lo,
            hi
        ));
    }
}

pub fn emit_packet(out: &mut Out, module: &Module, p: &Packet, zero_copy: bool) {
    let name = &p.name;
    out.line(format!("public sealed class {}", name));
    out.open("{");
    for m in &p.members {
        if let Some(cat) = member_category(m) {
            out.line(format!("/// <summary>Values from <see cref=\"{}\"/>.</summary>", cat));
        }
        let ty = if m.array.is_some() && m.ty.is_byte() { bytes_type(zero_copy).into() } else { member_type(m) };
        let prop = prop_name(name, &m.name);
        if let (Some(b), true) = (m.magic_bytes(), zero_copy && m.array.is_some() && m.ty.is_byte()) {
            out.line(format!(
                "private static readonly byte[] {} = {};",
                magic_static(&prop),
                super::decode::byte_list(b)
            ));
        }
        let decl = format!("public {} {} {{ get; set; }}", ty, prop);
        match default_value(m, &prop, zero_copy) {
            Some(d) => out.line(format!("{} = {};", decl, d)),
            None => out.line(decl),
        }
    }
    emit_category_accessors(out, module, p);
    emit_scale_accessors(out, p);
    out.line("");
    out.line("/// <summary>Decode from the start of <paramref name=\"data\"/>. Trailing bytes are ignored.</summary>");
    // Parameters: `, byte pbp_a` in signatures, `, pbp_a` in calls.
    let decl: String = p.params.iter().map(|x| format!(", {} {}", scalar_type(&x.ty), param_var(&x.name))).collect();
    let pass: String = p.params.iter().map(|x| format!(", {}", param_var(&x.name))).collect();
    let versions = p.versions.map(|_| p.version_bounds());
    match versions {
        Some((min, latest)) => {
            out.line(format!(
                "/// <param name=\"version\">The protocol version ({}..{}); 0: the one in the data, or the latest.</param>",
                min, latest
            ));
            out.line(format!("public static {} Decode(byte[] data{}, int version = 0)", name, decl));
            out.open("{");
            out.line("var pbR = new PbReader(data);");
            out.line(format!("if (version != 0) pbR.SetVersion(version, {}, {});", min, latest));
            out.line(format!("return DecodeFrom(pbR{});", pass));
            out.close("}");
        }
        None => out.line(format!(
            "public static {} Decode(byte[] data{}) => DecodeFrom(new PbReader(data){});",
            name, decl, pass
        )),
    }
    out.line("");
    out.line(format!("public static {} DecodeFrom(PbReader pbR{})", name, decl));
    out.open("{");
    out.line(format!("pbR.Enter(\"{}\");", name));
    if let Some(scope) = p.version_scope {
        out.line(format!("bool pb_scope = pbR.EnterScope({});", scope));
    }
    out.line(format!("var p = new {}();", name));
    if p.needs_start(false) {
        out.line("long pb_start = pbR.PositionBits;");
    }
    Decoder::new(p, zero_copy).emit_steps(out);
    if p.version_scope.is_some() {
        out.line("pbR.LeaveScope(pb_scope);");
    }
    out.line("pbR.Leave();");
    out.line("return p;");
    out.close("}");
    out.line("");
    match versions {
        Some(_) => out.line(format!(
            "public byte[] Encode({}int version = 0)",
            format!("{}, ", decl.trim_start_matches(", ")).trim_start_matches(", ")
        )),
        None => out.line(format!("public byte[] Encode({})", decl.trim_start_matches(", "))),
    }
    out.open("{");
    out.line("var pbW = new PbWriter();");
    if let Some((min, latest)) = versions {
        out.line(format!("if (version != 0) pbW.SetVersion(version, {}, {});", min, latest));
    }
    out.line(format!("EncodeTo(pbW{});", pass));
    out.line("return pbW.Finish();");
    out.close("}");
    out.line("");
    out.line(format!("public void EncodeTo(PbWriter pbW{})", decl));
    out.open("{");
    out.line(format!("pbW.Enter(\"{}\");", name));
    if let Some(scope) = p.version_scope {
        out.line(format!("bool pb_scope = pbW.EnterScope({});", scope));
    }
    out.line("var p = this;");
    if p.needs_start(true) {
        out.line("long pb_start = pbW.PositionBits;");
    }
    let encoder = Encoder::new(p);
    encoder.emit_locals(out);
    encoder.emit_steps(out);
    if p.version_scope.is_some() {
        out.line("pbW.LeaveScope(pb_scope);");
    }
    out.line("pbW.Leave();");
    out.close("}");
    super::json::emit_packet_json(out, p);
    super::stream::emit_streaming(out, module, p);
    out.close("}");
}
