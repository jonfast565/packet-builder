//! A C++ struct with `decode`/`encode` members for one packet, and a
//! `std::variant` for each union. The structs come first and the member
//! definitions after all of them, so packets may refer to each other.

use super::decode::Decoder;
use super::encode::Encoder;
use super::naming::{Types, arm_struct, ident, int_literal, is_heap_free, scalar_type, zero_init};
use crate::generators::common::accessors::{category_members, float_text, int_bounds, scaled_members};
use crate::generators::common::{Out, StepEmitter, magic_literal, member_category, param_var};
use crate::ir::{Member, Module, Packet, Union};

/// `struct U_Arm { T value; };` for each arm, then `using U = std::variant<...>;`.
pub fn declare_union(out: &mut Out, u: &Union, types: &Types) {
    for arm in &u.arms {
        let values: Vec<String> = arm.values.iter().map(|v| v.to_string()).collect();
        out.line(format!(
            "/// {}",
            if arm.default { "Any other selector value.".into() } else { format!("Selector {}.", values.join(", ")) }
        ));
        match types.arm_value(&u.name, arm) {
            Some(t) => out.line(format!("struct {} {{ {} value{}; }};", arm_struct(&u.name, arm), t, zero_init(&t))),
            None => out.line(format!("struct {} {{}};", arm_struct(&u.name, arm))),
        }
    }
    let arms: Vec<String> = u.arms.iter().map(|a| arm_struct(&u.name, a)).collect();
    out.line("/// One alternative per arm, in declaration order; the first is the default.");
    out.line(format!("using {} = std::variant<{}>;", ident(&u.name), arms.join(", ")));
}

/// `, std::uint8_t pbp_a`: the parameters in signatures.
fn param_decl(p: &Packet, unused: bool) -> String {
    let attr = if unused { "[[maybe_unused]] " } else { "" };
    p.params.iter().map(|x| format!(", {}{} {}", attr, scalar_type(&x.ty), param_var(&x.name))).collect()
}

/// `, pbp_a`: the parameters in calls.
fn param_pass(p: &Packet) -> String {
    p.params.iter().map(|x| format!(", {}", param_var(&x.name))).collect()
}

/// `<field>_kind()` and `set_<field>_kind()` for each open member tagged with a category:
/// the raw value stays in the field; the accessor names it when the category does.
fn emit_category_accessors(out: &mut Out, module: &Module, p: &Packet) {
    for (m, cat) in category_members(module, p) {
        let (field, kind) = (ident(&m.name), ident(&cat.name));
        let stem = field.trim_end_matches('_');
        let (getter, setter) = (format!("{}_kind", stem), format!("set_{}_kind", stem));
        if p.members.iter().any(|x| ident(&x.name) == getter || ident(&x.name) == setter) {
            continue;
        }
        out.line(format!("/// The `{}` value in `{}`, if the category names it.", kind, field));
        out.line(format!(
            "[[nodiscard]] constexpr std::optional<{0}> {1}() const noexcept {{ return {0}_from_number(static_cast<{2}>({3})); }}",
            kind,
            getter,
            scalar_type(&cat.ty),
            field
        ));
        out.line(format!("/// Store `pb_kind` in `{}`.", field));
        out.line(format!(
            "constexpr void {}({} pb_kind) noexcept {{ {} = static_cast<{}>(number(pb_kind)); }}",
            setter,
            kind,
            field,
            scalar_type(&m.ty)
        ));
    }
}

/// `<field>_value()` and `set_<field>_value()` for each member with `scale`.
fn emit_scale_accessors(out: &mut Out, p: &Packet) {
    for (m, s) in scaled_members(p) {
        let field = ident(&m.name);
        let stem = field.trim_end_matches('_');
        let (getter, setter) = (format!("{}_value", stem), format!("set_{}_value", stem));
        if p.members.iter().any(|x| ident(&x.name) == getter || ident(&x.name) == setter) {
            continue;
        }
        let (lo, hi) = int_bounds(&m.ty);
        let (factor, offset) = (float_text(s.factor), float_text(s.offset));
        let plus = if s.offset != 0.0 { format!(" + {}", offset) } else { String::new() };
        out.line(format!("/// `{}` as a real number: raw * {}{}.", field, factor, plus));
        out.line(format!(
            "[[nodiscard]] double {}() const noexcept {{ return static_cast<double>({}) * {}{}; }}",
            getter, field, factor, plus
        ));
        out.line(format!(
            "/// Store the raw value nearest `value` in `{}` (ties away from zero, clamped to {}..={}; NaN stores 0).",
            field, lo, hi
        ));
        out.open(format!("void {}(double value) noexcept {{", setter));
        out.line(format!("const double raw = std::round((value - {}) / {});", offset, factor));
        out.line(format!(
            "{} = std::isnan(raw) ? 0 : static_cast<{}>(std::clamp(raw, {}.0, {}.0));",
            field,
            scalar_type(&m.ty),
            lo,
            hi
        ));
        out.close("}");
    }
}

/// The name of the array holding member `m`'s default bytes, for byte
/// buffers that are views.
fn magic_var(p: &Packet, m: &Member) -> String {
    format!("pb_magic_{}_{}", p.name, m.name)
}

/// The initializer of a byte buffer member declared `== x"..."`, or None.
fn magic_bytes_init(p: &Packet, m: &Member, ty: &str) -> Option<String> {
    let b = m.magic_bytes().filter(|_| m.array.is_some() && m.ty.is_byte())?;
    let items: Vec<String> = b.iter().map(|x| format!("std::byte{{0x{:02x}}}", x)).collect();
    Some(if ty.starts_with("std::array") {
        format!("{{{{{}}}}}", items.join(", "))
    } else if ty.starts_with("std::span") {
        format!("{{{}}}", magic_var(p, m))
    } else {
        format!("{{{}}}", items.join(", "))
    })
}

/// The struct: members with their defaults, and the declarations of the methods.
pub fn declare_packet(out: &mut Out, module: &Module, p: &Packet, types: &Types) {
    let name = ident(&p.name);
    let ne = if is_heap_free(module, p, types) { " noexcept" } else { "" };
    // Views default to bytes that live as long as the program.
    for m in &p.members {
        if let Some(b) = m.magic_bytes().filter(|_| types.member(p, m).starts_with("std::span")) {
            let items: Vec<String> = b.iter().map(|x| format!("std::byte{{0x{:02x}}}", x)).collect();
            out.line(format!(
                "inline constexpr std::array<std::byte, {}> {}{{{{{}}}}};",
                b.len(),
                magic_var(p, m),
                items.join(", ")
            ));
        }
    }
    out.open(format!("struct {} {{", name));
    for m in &p.members {
        if let Some(cat) = member_category(m) {
            out.line(format!("/// Values from `{}`.", ident(cat)));
        }
        let ty = types.member(p, m);
        // Members with `== value` start with that value.
        let init = match (magic_literal(m), magic_bytes_init(p, m, &ty)) {
            (Some(v), _) => format!(" = {}", int_literal(&v, &m.ty)),
            (None, Some(b)) => b,
            (None, None) => zero_init(&ty).to_string(),
        };
        out.line(format!("{} {}{};", ty, ident(&m.name), init));
    }
    if !p.members.is_empty() {
        out.line("");
    }
    emit_category_accessors(out, module, p);
    emit_scale_accessors(out, p);
    let decl = param_decl(p, false);
    out.line("/// Decode from the start of `data`. Trailing bytes are ignored.");
    out.line(format!(
        "[[nodiscard]] static pb::Result<{}> decode(std::span<const std::byte> data{}){};",
        name, decl, ne
    ));
    out.line(format!("[[nodiscard]] static pb::Result<{}> decode_from(pb::Reader& pb_r{}){};", name, decl, ne));
    if let Some((min, latest)) = p.versions.map(|_| p.version_bounds()) {
        out.line(format!("/// Decode as protocol version `version` ({}..={}).", min, latest));
        out.line(format!(
            "[[nodiscard]] static pb::Result<{}> decode_v(std::span<const std::byte> data, std::uint32_t version{}){};",
            name, decl, ne
        ));
    }
    out.line("/// Encode into `pb_w` and place what `at` fields hold; a full buffer is a `range` error.");
    out.line(format!("[[nodiscard]] pb::Status encode(pb::Writer& pb_w{}) const;", decl));
    out.line("/// Encode into a new buffer.");
    out.line(format!(
        "[[nodiscard]] pb::Result<std::vector<std::byte>> encode({}) const;",
        decl.trim_start_matches(", ")
    ));
    out.line(format!("[[nodiscard]] pb::Status encode_to(pb::Writer& pb_w{}) const{};", decl, ne));
    if let Some((min, latest)) = p.versions.map(|_| p.version_bounds()) {
        out.line(format!("/// Encode as protocol version `version` ({}..={}).", min, latest));
        out.line(format!(
            "[[nodiscard]] pb::Result<std::vector<std::byte>> encode_v(std::uint32_t version{}) const;",
            decl
        ));
    }
    out.line(
        "/// The value as JSON appended to `out`: numbers, bytes as hex strings, unions as {\"kind\", \"value\"}.",
    );
    out.line("void to_json(std::string& out) const;");
    out.line("[[nodiscard]] std::string to_json() const;");
    super::stream::declare(out, module, p, ne);
    out.close("};");
}

/// The definitions of the struct's methods.
pub fn define_packet(out: &mut Out, module: &Module, p: &Packet, types: &Types) {
    let name = ident(&p.name);
    let ne = if is_heap_free(module, p, types) { " noexcept" } else { "" };
    let (decl, pass) = (param_decl(p, true), param_pass(p));
    let versions = p.versions.map(|_| p.version_bounds());

    out.open(format!("inline pb::Result<{0}> {0}::decode(std::span<const std::byte> data{1}){2} {{", name, decl, ne));
    out.line("pb::Reader pb_r(data);");
    out.line(format!("return decode_from(pb_r{});", pass));
    out.close("}");
    out.line("");
    if let Some((min, latest)) = versions {
        out.open(format!(
            "inline pb::Result<{0}> {0}::decode_v(std::span<const std::byte> data, std::uint32_t version{1}){2} {{",
            name, decl, ne
        ));
        out.line("pb::Reader pb_r(data);");
        out.line(super::decode::status(format!("pb_r.set_version(version, {}, {})", min, latest)));
        out.line(format!("return decode_from(pb_r{});", pass));
        out.close("}");
        out.line("");
    }
    out.open(format!("inline pb::Result<{0}> {0}::decode_from(pb::Reader& pb_r{1}){2} {{", name, decl, ne));
    out.line(super::decode::status("pb_r.enter(\"".to_string() + &p.name + "\")"));
    if let Some(scope) = p.version_scope {
        out.line(format!("const bool pb_scope = pb_r.enter_scope({});", scope));
    }
    out.line(format!("{} p;", name));
    if p.needs_start(false) {
        out.line("[[maybe_unused]] const std::size_t pb_start = pb_r.position_bits();");
    }
    Decoder::new(p, types).emit_steps(out);
    if p.version_scope.is_some() {
        out.line("pb_r.leave_scope(pb_scope);");
    }
    out.line("pb_r.leave();");
    out.line(format!("return pb::Result<{}>(std::move(p));", name));
    out.close("}");
    out.line("");

    out.open(format!("inline pb::Status {}::encode(pb::Writer& pb_w{}) const {{", name, decl));
    out.line(super::decode::status(format!("encode_to(pb_w{})", pass)));
    out.line("return pb_w.finish();");
    out.close("}");
    out.line("");
    out.open(format!(
        "inline pb::Result<std::vector<std::byte>> {}::encode({}) const {{",
        name,
        decl.trim_start_matches(", ")
    ));
    out.line("pb::GrowingWriter pb_w;");
    out.line(super::decode::status(format!("encode(pb_w{})", pass)));
    out.line("return pb_w.take();");
    out.close("}");
    out.line("");
    if let Some((min, latest)) = versions {
        out.open(format!(
            "inline pb::Result<std::vector<std::byte>> {}::encode_v(std::uint32_t version{}) const {{",
            name, decl
        ));
        out.line("pb::GrowingWriter pb_w;");
        out.line(super::decode::status(format!("pb_w.set_version(version, {}, {})", min, latest)));
        out.line(super::decode::status(format!("encode(pb_w{})", pass)));
        out.line("return pb_w.take();");
        out.close("}");
        out.line("");
    }
    out.open(format!("inline pb::Status {}::encode_to(pb::Writer& pb_w{}) const{} {{", name, decl, ne));
    out.line(super::decode::status("pb_w.enter(\"".to_string() + &p.name + "\")"));
    if let Some(scope) = p.version_scope {
        out.line(format!("const bool pb_scope = pb_w.enter_scope({});", scope));
    }
    out.line("[[maybe_unused]] const auto& p = *this;");
    if p.needs_start(true) {
        out.line("[[maybe_unused]] const std::size_t pb_start = pb_w.position_bits();");
    }
    let encoder = Encoder::new(p, types);
    encoder.emit_locals(out);
    encoder.emit_steps(out);
    if p.version_scope.is_some() {
        out.line("pb_w.leave_scope(pb_scope);");
    }
    out.line("pb_w.leave();");
    out.line("return pb_w.status();");
    out.close("}");
    out.line("");
    super::json::emit_packet_json(out, types, p);
    super::stream::define(out, module, p, ne);
}
