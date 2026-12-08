//! A Swift struct with `decode`/`encode` methods for one packet.

use super::decode::Decoder;
use super::decode::byte_list;
use super::encode::Encoder;
use super::naming::{Types, accessor_names, case_name, default_value, ident, member_default, scalar_type};
use crate::generators::common::accessors::{category_members, first_names, float_text, int_bounds, scaled_members};
use crate::generators::common::{Out, StepEmitter, magic_literal, member_category, param_var};
use crate::ir::{Module, Packet, Union};

/// A Swift enum with one case per arm.
pub fn emit_union(out: &mut Out, u: &Union, types: &Types) {
    out.open(format!("public enum {}: Equatable {{", u.name));
    for arm in &u.arms {
        let values: Vec<String> = arm.values.iter().map(|v| v.to_string()).collect();
        out.line(format!(
            "/// {}",
            if arm.default { "Any other selector value.".into() } else { format!("Selector {}.", values.join(", ")) }
        ));
        match types.arm(arm) {
            Some(t) => out.line(format!("case {}({})", case_name(arm), t)),
            None => out.line(format!("case {}", case_name(arm))),
        }
    }
    out.line("");
    out.line("/// The first arm, holding its zero value.");
    out.open("public init() {");
    let first = &u.arms[0];
    match (&first.ty, first.is_bytes()) {
        (None, _) => out.line(format!("self = .{}", case_name(first))),
        (Some(_), true) => out.line(format!("self = .{}([])", case_name(first))),
        (Some(t), false) => out.line(format!("self = .{}({})", case_name(first), default_value(t))),
    }
    out.close("}");
    super::json::emit_union_json(out, u);
    out.close("}");
}

pub fn emit_packet(out: &mut Out, module: &Module, p: &Packet, types: &Types) {
    let name = &p.name;

    if types.borrowing.contains(name) {
        out.line("/// Byte buffers are slices sharing the decoded input's storage.");
    }
    out.open(format!("public struct {}: Equatable {{", name));
    for m in &p.members {
        if let Some(cat) = member_category(m) {
            out.line(format!("/// Values from `{}`.", ident(cat)));
        }
        let v = match (magic_literal(m), m.magic_bytes()) {
            (Some(v), _) => v,
            // Shares the static's storage until changed.
            (None, Some(_)) => format!("{}.{}", name, magic_static(&m.name)),
            (None, None) => member_default(m),
        };
        out.line(format!("public var {}: {} = {}", ident(&m.name), types.member(m), v));
    }
    if !p.members.is_empty() {
        out.line("");
    }
    for m in &p.members {
        if let (None, Some(b)) = (magic_literal(m), m.magic_bytes()) {
            out.line(format!("static let {}: {} = {}", magic_static(&m.name), types.member(m), byte_list(b)));
        }
    }
    out.line("public init() {}");
    out.line("");
    emit_category_accessors(out, module, p);
    emit_scale_accessors(out, p);

    // Parameters: `, _ pbp_a: UInt8` in signatures, `, pbp_a` in calls.
    let decl: String = p.params.iter().map(|x| format!(", _ {}: {}", param_var(&x.name), scalar_type(&x.ty))).collect();
    let first_decl = decl.strip_prefix(", ").unwrap_or("").to_string();
    let pass: String = p.params.iter().map(|x| format!(", {}", param_var(&x.name))).collect();

    // decode
    out.line("/// Decode from the start of `data`. Trailing bytes are ignored.");
    out.open(format!("public static func decode(_ data: [UInt8]{}) throws -> {} {{", decl, name));
    out.line("let pbR = PbReader(data)");
    out.line(format!("return try {}.decodeFrom(pbR{})", name, pass));
    out.close("}");
    out.line("");
    let versions = p.versions.map(|_| p.version_bounds());
    if let Some((min, latest)) = versions {
        out.line(format!("/// Decode as protocol version `version` ({}...{}).", min, latest));
        out.open(format!("public static func decode(_ data: [UInt8], version: Int{}) throws -> {} {{", decl, name));
        out.line("let pbR = PbReader(data)");
        out.line(format!("try pbR.setVersion(Int64(version), {}, {})", min, latest));
        out.line(format!("return try {}.decodeFrom(pbR{})", name, pass));
        out.close("}");
        out.line("");
    }
    out.open(format!("public static func decodeFrom(_ pbR: PbReader{}) throws -> {} {{", decl, name));
    out.line(format!("try pbR.enter(\"{}\")", name));
    if let Some(scope) = p.version_scope {
        out.line(format!("let pbScope = pbR.enterScope({})", scope));
    }
    out.line(format!("var p = {}()", name));
    if p.needs_start(false) {
        out.line("let pb_start = pbR.positionBits()");
    }
    Decoder::new(p, types.zero_copy).emit_steps(out);
    if p.version_scope.is_some() {
        out.line("pbR.leaveScope(pbScope)");
    }
    out.line("pbR.leave()");
    out.line("return p");
    out.close("}");
    out.line("");

    // encode
    out.open(format!("public func encode({}) throws -> [UInt8] {{", first_decl));
    out.line("let pbW = PbWriter()");
    out.line(format!("try encodeTo(pbW{})", pass));
    out.line("return try pbW.finish()");
    out.close("}");
    out.line("");
    if let Some((min, latest)) = versions {
        out.line(format!("/// Encode as protocol version `version` ({}...{}).", min, latest));
        out.open(format!("public func encode(version: Int{}) throws -> [UInt8] {{", decl));
        out.line("let pbW = PbWriter()");
        out.line(format!("try pbW.setVersion(Int64(version), {}, {})", min, latest));
        out.line(format!("try encodeTo(pbW{})", pass));
        out.line("return try pbW.finish()");
        out.close("}");
        out.line("");
    }
    out.open(format!("public func encodeTo(_ pbW: PbWriter{}) throws {{", decl));
    out.line(format!("try pbW.enter(\"{}\")", name));
    if let Some(scope) = p.version_scope {
        out.line(format!("let pbScope = pbW.enterScope({})", scope));
    }
    out.line("let p = self");
    if p.needs_start(true) {
        out.line("let pb_start = pbW.positionBits()");
    }
    let encoder = Encoder::new(p);
    encoder.emit_locals(out);
    encoder.emit_steps(out);
    out.line("_ = p");
    if p.version_scope.is_some() {
        out.line("pbW.leaveScope(pbScope)");
    }
    out.line("pbW.leave()");
    out.close("}");

    super::json::emit_packet_json(out, p);
    super::stream::emit_streaming(out, module, p);
    out.close("}");
}

/// The static holding member `name`'s magic bytes, its default.
fn magic_static(name: &str) -> String {
    format!("pbMagic_{}", name)
}

/// `<field>Kind` and `setFieldKind(_:)` for each member tagged with a
/// category: the name of the value (nil when it has none), and storing the
/// value of a name (false for unknown names).
fn emit_category_accessors(out: &mut Out, module: &Module, p: &Packet) {
    for (m, cat) in category_members(module, p) {
        let Some((get, set)) = accessor_names(p, m, "Kind") else { continue };
        let field = format!("self.{}", ident(&m.name));
        out.line(format!("/// The `{}` name of `{}`, or nil when the value has none.", cat.name, m.name));
        out.open(format!("public var {}: String? {{", get));
        out.line(format!("switch pbI({}) {{", field));
        for c in first_names(cat) {
            out.line(format!("case {}: return \"{}\"", int_case(c.value), c.name));
        }
        out.line("default: return nil");
        out.line("}");
        out.close("}");
        out.line("");
        out.line(format!(
            "/// Store the `{}` value called `name`; false (and no change) for an unknown name.",
            cat.name
        ));
        out.line("@discardableResult");
        out.open(format!("public mutating func {}(_ name: String) -> Bool {{", set));
        out.line("switch name {");
        for c in &cat.members {
            out.line(format!(
                "case \"{}\": {} = {}(truncatingIfNeeded: {} as Int64)",
                c.name,
                field,
                scalar_type(&m.ty),
                int_case(c.value)
            ));
        }
        out.line("default: return false");
        out.line("}");
        out.line("return true");
        out.close("}");
        out.line("");
    }
}

/// An Int64 literal usable as a `case` pattern.
fn int_case(v: i64) -> String {
    if v == i64::MIN { "Int64.min".into() } else { v.to_string() }
}

/// `<field>Value()` and `setFieldValue(_:)` for each member with `scale`.
fn emit_scale_accessors(out: &mut Out, p: &Packet) {
    for (m, s) in scaled_members(p) {
        let Some((get, set)) = accessor_names(p, m, "Value") else { continue };
        let field = format!("self.{}", ident(&m.name));
        let (lo, hi) = int_bounds(&m.ty);
        let (factor, offset) = (float_text(s.factor), float_text(s.offset));
        let plus = if s.offset != 0.0 { format!(" + {}", offset) } else { String::new() };
        out.line(format!("/// `{}` as a real number: raw * {}{}.", m.name, factor, plus));
        out.open(format!("public func {}() -> Double {{", get));
        out.line(format!("return Double({}) * {}{}", field, factor, plus));
        out.close("}");
        out.line("");
        out.line(format!(
            "/// Store the raw value nearest `value` in `{}` (ties away from zero, clamped to {}...{}; NaN stores 0).",
            m.name, lo, hi
        ));
        out.open(format!("public mutating func {}(_ value: Double) {{", set));
        out.line(format!("let raw = ((value - {}) / {}).rounded()", offset, factor));
        out.line(format!(
            "{} = raw.isNaN ? 0 : {}(Swift.min(Swift.max(raw, {}.0), {}.0))",
            field,
            scalar_type(&m.ty),
            lo,
            hi
        ));
        out.close("}");
        out.line("");
    }
}
