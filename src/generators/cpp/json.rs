//! `to_json`: every packet and union as a JSON string appended to `out`.
//! Integers are numbers, bytes are hex strings, unions are
//! `{"kind": arm, "value": ...}`.

use super::naming::{Types, ident};
use crate::generators::common::Out;
use crate::ir::{Member, Packet, Union, ValueType};

/// Statement that appends the JSON of one value of type `ty` held in `place`.
fn element(ty: &ValueType, place: &str, boxed: bool) -> String {
    match ty {
        ValueType::Bool => format!("out.append({} ? \"true\" : \"false\");", place),
        ValueType::Int { .. } => format!("pb::json_int(out, {});", place),
        ValueType::Float { width } => {
            format!("pb::json_float(out, static_cast<double>({}), {});", place, if *width == 32 { 9 } else { 17 })
        }
        ValueType::Mac => format!("pb::json_hex(out, {});", place),
        ValueType::Str => format!("pb::json_str(out, {});", place),
        ValueType::Packet(_) => format!("{}{}to_json(out);", place, if boxed { "->" } else { "." }),
        ValueType::Union(u) => format!("{}_to_json({}, out);", ident(u), place),
    }
}

/// The JSON of member `m` of packet `p`.
fn value(out: &mut Out, types: &Types, p: &Packet, m: &Member) {
    let place = format!("p.{}", ident(&m.name));
    let boxed = types.boxes.member(&p.name, &m.name);
    match &m.array {
        None => out.line(element(&m.ty, &place, boxed)),
        Some(_) if m.ty.is_byte() => out.line(format!("pb::json_hex(out, {});", place)),
        Some(_) => {
            out.line("out.push_back('[');");
            out.open(format!("for (std::size_t pb_i = 0; pb_i < {}.size(); ++pb_i) {{", place));
            out.line("if (pb_i > 0) out.push_back(',');");
            out.line(element(&m.ty, &format!("{}[pb_i]", place), false));
            out.close("}");
            out.line("out.push_back(']');");
        }
    }
}

/// `Packet::to_json(std::string&)`: the value as JSON appended to `out`.
pub fn emit_packet_json(out: &mut Out, types: &Types, p: &Packet) {
    out.open(format!("inline void {}::to_json(std::string& out) const {{", ident(&p.name)));
    if p.members.is_empty() {
        out.line("out.append(\"{}\");");
        out.close("}");
        return;
    }
    out.line("const auto& p = *this;");
    for (i, m) in p.members.iter().enumerate() {
        out.line(format!("out.append(\"{}\\\"{}\\\":\");", if i == 0 { "{" } else { "," }, m.name));
        value(out, types, p, m);
    }
    out.line("out.push_back('}');");
    out.close("}");
    out.line("");
    out.open(format!("inline std::string {}::to_json() const {{", ident(&p.name)));
    out.line("std::string out;");
    out.line("to_json(out);");
    out.line("return out;");
    out.close("}");
}

/// `<Union>_to_json(const Union&, std::string&)`.
pub fn emit_union_json(out: &mut Out, types: &Types, u: &Union) {
    let name = ident(&u.name);
    out.open(format!("inline void {}_to_json(const {}& u, std::string& out) {{", name, name));
    out.open("switch (u.index()) {");
    for (index, arm) in u.arms.iter().enumerate() {
        out.open(format!("case {}: {{", index));
        let head = format!("{{\\\"kind\\\":\\\"{}\\\",\\\"value\\\":", arm.name);
        match &arm.ty {
            None => out.line(format!("out.append(\"{}null}}\");", head)),
            Some(ty) => {
                out.line(format!("const auto& pb_v = std::get<{}>(u).value;", index));
                out.line(format!("out.append(\"{}\");", head));
                if arm.is_bytes() {
                    out.line("pb::json_hex(out, pb_v);");
                } else {
                    out.line(element(ty, "pb_v", types.boxes.member(&u.name, &arm.name)));
                }
                out.line("out.push_back('}');");
            }
        }
        out.line("break;");
        out.close("}");
    }
    out.line("default: break;");
    out.close("}");
    out.close("}");
}
