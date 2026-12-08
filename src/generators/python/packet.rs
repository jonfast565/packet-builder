//! A Python dataclass with `decode`/`encode` methods for one packet.

use super::decode::Decoder;
use super::encode::Encoder;
use super::naming::{annotation, ident};
use crate::generators::common::accessors::{category_members, first_names, float_text, int_bounds, scaled_members};
use crate::generators::common::{Out, StepEmitter, member_category, param_var};
use crate::ir::{Arm, Module, Packet, Union, ValueType};

/// The value an arm starts with.
fn arm_default(arm: &Arm) -> String {
    match (&arm.ty, arm.is_bytes()) {
        (None, _) => "None".into(),
        (Some(_), true) => "b\"\"".into(),
        (Some(ValueType::Packet(n)), false) => format!("{}()", n),
        (Some(_), false) => "0".into(),
    }
}

/// A union as a dataclass: `kind` names the arm and `value` holds its value.
pub fn emit_union(out: &mut Out, u: &Union) {
    out.line("@dataclass");
    out.open(format!("class {}:", u.name));
    let arms: Vec<String> = u.arms.iter().map(|a| a.name.clone()).collect();
    out.line(format!(
        "\"\"\"One arm of a union: `kind` is one of {}; `value` is the arm's value.\"\"\"",
        arms.join(", ")
    ));
    out.line("");
    out.line(format!("kind: str = \"{}\"", u.arms[0].name));
    out.line("value: object = None");
    out.line("");
    out.line("@staticmethod");
    out.open(format!("def pb_default() -> \"{}\":", u.name));
    out.line(format!("return {}(\"{}\", {})", u.name, u.arms[0].name, arm_default(&u.arms[0])));
    out.close("");
    super::json::emit_union_json(out, u);
    out.pop();
}

/// Whether `name` is taken by one of the packet's members.
fn is_member(p: &Packet, name: &str) -> bool {
    p.members.iter().any(|m| ident(&m.name) == name)
}

/// `<field>_kind()` and `set_<field>_kind()` for each member tagged with a
/// category: the name of the category member the value has, and back.
fn emit_category_accessors(out: &mut Out, module: &Module, p: &Packet) {
    for (m, cat) in category_members(module, p) {
        let (getter, setter) = (format!("{}_kind", m.name), format!("set_{}_kind", m.name));
        if is_member(p, &getter) || is_member(p, &setter) {
            continue;
        }
        let field = ident(&m.name);
        let names: Vec<String> = first_names(cat).iter().map(|c| format!("{}: \"{}\"", c.literal(), c.name)).collect();
        out.open(format!("def {}(self) -> Optional[str]:", getter));
        out.line(format!("\"\"\"The name of the `{}` member in `{}`, or None.\"\"\"", cat.name, field));
        out.line(format!("return {{{}}}.get(self.{})", names.join(", "), field));
        out.close("");
        let values: Vec<String> = cat.members.iter().map(|c| format!("\"{}\": {}", c.name, c.literal())).collect();
        out.open(format!("def {}(self, name: str) -> bool:", setter));
        out.line(format!(
            "\"\"\"Store the `{}` member called `name` in `{}`; False (and no change) for an unknown name.\"\"\"",
            cat.name, field
        ));
        out.line(format!("v = {{{}}}.get(name)", values.join(", ")));
        out.open("if v is None:");
        out.line("return False");
        out.pop();
        out.line(format!("self.{} = v", field));
        out.line("return True");
        out.close("");
    }
}

/// `<field>_value()` and `set_<field>_value()` for each member with `scale`.
fn emit_scale_accessors(out: &mut Out, p: &Packet) {
    for (m, s) in scaled_members(p) {
        let (getter, setter) = (format!("{}_value", m.name), format!("set_{}_value", m.name));
        if is_member(p, &getter) || is_member(p, &setter) {
            continue;
        }
        let field = ident(&m.name);
        let (lo, hi) = int_bounds(&m.ty);
        let (factor, offset) = (float_text(s.factor), float_text(s.offset));
        let plus = if s.offset != 0.0 { format!(" + {}", offset) } else { String::new() };
        out.open(format!("def {}(self) -> float:", getter));
        out.line(format!("\"\"\"`{}` as a real number: raw * {}{}.\"\"\"", field, factor, plus));
        out.line(format!("return self.{} * {}{}", field, factor, plus));
        out.close("");
        out.open(format!("def {}(self, value: float) -> None:", setter));
        out.line(format!(
            "\"\"\"Store the raw value nearest `value` in `{}` (ties away from zero, clamped to {}..{}; NaN stores 0).\"\"\"",
            field, lo, hi
        ));
        out.line(format!("self.{} = _pb_scaled((value - {}) / {}, {}, {})", field, offset, factor, lo, hi));
        out.close("");
    }
}

pub fn emit_packet(out: &mut Out, module: &Module, p: &Packet, zero_copy: bool) {
    out.line("@dataclass");
    out.open(format!("class {}:", p.name));
    if p.members.is_empty() {
        out.line("pass");
    }
    for m in &p.members {
        if let Some(cat) = member_category(m) {
            out.line(format!("# values: {}", cat));
        }
        out.line(format!("{}: {}", ident(&m.name), annotation(m)));
    }
    out.line("");
    emit_category_accessors(out, module, p);
    emit_scale_accessors(out, p);
    // Parameters: `, pbp_a` in signatures and calls.
    let pass: String = p.params.iter().map(|x| format!(", {}", param_var(&x.name))).collect();
    // Files with versions: an optional protocol version to code as.
    let versions = p.versions.map(|_| p.version_bounds());
    out.line("@classmethod");
    if let Some((min, latest)) = versions {
        out.open(format!("def decode(cls, data{}, version=None) -> \"{}\":", pass, p.name));
        out.line(format!(
            "\"\"\"Decode from the start of `data` as protocol `version` ({}..{}; default: the",
            min, latest
        ));
        out.line("version in the data, or the latest). Trailing bytes are ignored.\"\"\"");
        out.line("pb_r = PbReader(data)");
        out.open("if version is not None:");
        out.line(format!("pb_r.set_version(version, {}, {})", min, latest));
        out.pop();
        out.line(format!("return cls.decode_from(pb_r{})", pass));
    } else {
        out.open(format!("def decode(cls, data{}) -> \"{}\":", pass, p.name));
        out.line("\"\"\"Decode from the start of `data`. Trailing bytes are ignored.\"\"\"");
        out.line(format!("return cls.decode_from(PbReader(data){})", pass));
    }
    out.close("");
    out.line("@classmethod");
    out.open(format!("def decode_from(cls, pb_r{}) -> \"{}\":", pass, p.name));
    out.line(format!("pb_r.enter(\"{}\")", p.name));
    if let Some(scope) = p.version_scope {
        out.line(format!("pb_scope = pb_r.enter_scope({})", scope));
    }
    out.line("p = cls()");
    if p.needs_start(false) {
        out.line("pb_start = pb_r.position_bits()");
    }
    Decoder::new(p, zero_copy).emit_steps(out);
    if p.version_scope.is_some() {
        out.line("pb_r.leave_scope(pb_scope)");
    }
    out.line("pb_r.leave()");
    out.line("return p");
    out.close("");

    if let Some((min, latest)) = versions {
        out.open(format!("def encode(self{}, version=None) -> bytes:", pass));
        out.line("pb_w = PbWriter()");
        out.open("if version is not None:");
        out.line(format!("pb_w.set_version(version, {}, {})", min, latest));
        out.pop();
    } else {
        out.open(format!("def encode(self{}) -> bytes:", pass));
        out.line("pb_w = PbWriter()");
    }
    out.line(format!("self.encode_to(pb_w{})", pass));
    out.line("return pb_w.finish()");
    out.close("");
    out.open(format!("def encode_to(self, pb_w{}) -> None:", pass));
    out.line(format!("pb_w.enter(\"{}\")", p.name));
    if let Some(scope) = p.version_scope {
        out.line(format!("pb_scope = pb_w.enter_scope({})", scope));
    }
    out.line("p = self");
    if p.needs_start(true) {
        out.line("pb_start = pb_w.position_bits()");
    }
    let encoder = Encoder::new(p);
    encoder.emit_locals(out);
    encoder.emit_steps(out);
    if p.version_scope.is_some() {
        out.line("pb_w.leave_scope(pb_scope)");
    }
    out.line("pb_w.leave()");
    out.close("");
    super::json::emit_packet_json(out, p);
    super::stream::emit_streaming(out, module, p);
    out.pop();
}
