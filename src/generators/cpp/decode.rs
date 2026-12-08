//! C++ decoder statements. A fallible read is `if (auto pb_a = read) store;
//! else return pb_a.error();`, so every error leaves the function at once.

use super::expr::store_value;
use super::naming::{Cpp, Types, arm_struct, i64_literal, ident, scalar_type};
use crate::generators::common::{Dialect, Mode, Out, PREFIX_LEN, Scope, StepEmitter, mark_var, mask, string_literal};
use crate::ir::{Arm, BitPart, Codec, Count, Mark, Member, Packet, PacketRef, StrMode, TExpr, TextEncoding, ValueType};

/// `, a, b`: the arguments for nested packet `r`.
pub fn call_args(scope: &Scope<'_, Cpp>, r: &PacketRef) -> String {
    scope.args(r, store_value).iter().map(|a| format!(", {}", a)).collect()
}

/// `if (auto pb_s = call; !pb_s) return pb_s.error();`
pub fn status(call: impl AsRef<str>) -> String {
    format!("if (auto pb_s = {}; !pb_s) return pb_s.error();", call.as_ref())
}

/// A local array holding a terminator, passed to the runtime as bytes.
pub fn term_decl(term: &[u8]) -> String {
    let items: Vec<String> = term.iter().map(|b| format!("std::byte{{0x{:02x}}}", b)).collect();
    format!("constexpr std::array<std::byte, {}> pb_term{{{{{}}}}};", term.len(), items.join(", "))
}

/// The call that reads one element of `codec`, and the value it gives
/// (`*pb_a` holds the call's result).
fn read_call(scope: &Scope<'_, Cpp>, codec: &Codec, ty: &ValueType) -> (String, String) {
    let st = scalar_type(ty);
    let width = match ty {
        ValueType::Int { width, .. } => *width,
        _ => 0,
    };
    let int = |call: String| {
        let value = if *ty == ValueType::Bool {
            "*pb_a != 0".to_string()
        } else if ty.is_signed() {
            format!("static_cast<{}>(pb::sext(*pb_a, {}))", st, width)
        } else {
            format!("static_cast<{}>(*pb_a)", st)
        };
        (call, value)
    };
    match codec {
        Codec::Bytes { nbytes, endian } => int(format!("pb_r.read_uint({}, {})", nbytes, Cpp::little(endian))),
        Codec::Bits { width } => int(format!("pb_r.read_bits({})", width)),
        Codec::Float { width: 16, endian } => {
            (format!("pb_r.read_uint(2, {})", Cpp::little(endian)), "pb::f16_to_f32(*pb_a)".into())
        }
        Codec::Float { width: 32, endian } => (
            format!("pb_r.read_uint(4, {})", Cpp::little(endian)),
            "std::bit_cast<float>(static_cast<std::uint32_t>(*pb_a))".into(),
        ),
        Codec::Float { endian, .. } => {
            (format!("pb_r.read_uint(8, {})", Cpp::little(endian)), "std::bit_cast<double>(*pb_a)".into())
        }
        Codec::Mac => ("pb_r.read_mac()".into(), "*pb_a".into()),
        Codec::Varint(k) => int(format!("pb_r.read_varint({})", k.id())),
        Codec::Packet(r) => {
            (format!("{}::decode_from(pb_r{})", ident(&r.name), call_args(scope, r)), "std::move(*pb_a)".into())
        }
        Codec::Str(_) => unreachable!("strings are handled by Decoder::string"),
    }
}

/// Reads one element and stores it with `sink` (a statement taking the value).
fn read_elem(scope: &Scope<'_, Cpp>, out: &mut Out, codec: &Codec, ty: &ValueType, sink: impl Fn(String) -> String) {
    let (call, value) = read_call(scope, codec, ty);
    out.line(format!("if (auto pb_a = {}) {} else return pb_a.error();", call, sink(value)));
}

pub struct Decoder<'a> {
    scope: Scope<'a, Cpp>,
    types: &'a Types,
}

impl<'a> Decoder<'a> {
    pub fn new(packet: &'a Packet, types: &'a Types) -> Self {
        Decoder { scope: Scope::new(packet, Mode::Decode), types }
    }

    /// Bytes read from the input as a member's value: a view, a copy or a fixed array.
    fn buffer(&self, m: &Member, bytes: &str) -> String {
        match (self.types.inline_len(m), self.types.zero_copy) {
            (Some(n), _) => format!("pb::to_array<{}>({})", n, bytes),
            (None, true) => bytes.to_string(),
            (None, false) => format!("pb::to_vector({})", bytes),
        }
    }

    /// Where the member's value is stored: boxed members are assigned through the box.
    fn target(&self, m: &Member) -> String {
        format!("p.{}", ident(&m.name))
    }

    /// Statements that decode `arm` (number `index`) of union member `field`.
    fn arm(&self, out: &mut Out, field: &str, u: &str, index: usize, arm: &Arm) {
        let st = arm_struct(u, arm);
        let set = |value: String| format!("{}.emplace<{}>({}{{{}}});", field, index, st, value);
        let bytes = |v: &str| if self.types.zero_copy { v.to_string() } else { format!("pb::to_vector({})", v) };
        match (&arm.ty, &arm.codec, &arm.count) {
            (None, ..) => out.line(format!("{}.emplace<{}>();", field, index)),
            (Some(_), _, Some(Count::Expr(e))) => {
                let call = format!("pb_r.read_counted({})", self.scope.expr(e));
                out.line(format!("if (auto pb_a = {}) {} else return pb_a.error();", call, set(bytes("*pb_a"))));
            }
            (Some(_), _, Some(_)) => {
                out.line(format!(
                    "if (auto pb_a = pb_r.read_rest()) {} else return pb_a.error();",
                    set(bytes("*pb_a"))
                ));
            }
            (Some(ty), Some(codec), None) => read_elem(&self.scope, out, codec, ty, set),
            _ => out.line(format!("{}.emplace<{}>();", field, index)),
        }
    }

    /// The raw bytes of text `m`, as `pb_t`.
    fn read_text_bytes(&self, out: &mut Out, mode: &StrMode, array: Option<&Count>) {
        let call = match (mode, array) {
            (StrMode::CString, _) => "pb_r.read_cstring()".to_string(),
            (StrMode::Terminated { term, optional }, _) => {
                out.line(term_decl(term));
                format!("pb_r.read_until(pb_term, {})", optional)
            }
            (StrMode::Prefixed { prefix, .. }, _) => {
                out.line("std::uint64_t pb_len = 0;");
                read_elem(&self.scope, out, prefix, &PREFIX_LEN, |v| format!("pb_len = {};", v));
                "pb_r.read_counted(static_cast<std::int64_t>(pb_len))".to_string()
            }
            (_, Some(Count::Expr(e))) => format!("pb_r.read_counted({})", self.scope.expr(e)),
            _ => "pb_r.read_rest()".to_string(),
        };
        out.line(format!("auto pb_t = {};", call));
        out.line("if (!pb_t) return pb_t.error();");
    }

    /// Reads bytes up to the end of the input or until the `until` condition holds.
    fn until(&self, out: &mut Out, m: &Member, ty: &ValueType, codec: &Codec, cond: &TExpr) {
        let target = self.target(m);
        let stop = format!("const bool pb_stop = {};", self.scope.expr(cond));
        if ty.is_byte() {
            // The elements are consecutive input bytes: one slice in the end.
            out.open("{");
            out.line("const std::size_t pb_from = pb_r.position_bits() / 8;");
            out.open("while (pb_r.remaining_bits() > 0) {");
            out.line("pb_r.at_index(pb_r.position_bits() / 8 - pb_from);");
            out.line(format!("[[maybe_unused]] {} pb_last = 0;", scalar_type(ty)));
            read_elem(&self.scope, out, codec, ty, |v| format!("pb_last = {};", v));
            out.line(stop);
            out.line("if (pb_stop) break;");
            out.close("}");
            let sink = format!("{} = {};", target, self.buffer(m, "*pb_a"));
            out.line(format!("if (auto pb_a = pb_r.slice_since(pb_from)) {} else return pb_a.error();", sink));
            out.close("}");
            return;
        }
        out.open("while (pb_r.remaining_bits() > 0) {");
        out.line(format!("pb_r.at_index({}.size());", target));
        out.line(format!("{} pb_last{{}};", scalar_type(ty)));
        read_elem(&self.scope, out, codec, ty, |v| format!("pb_last = {};", v));
        out.line(stop);
        out.line(format!("{}.push_back(std::move(pb_last));", target));
        out.line("if (pb_stop) break;");
        out.close("}");
    }
}

impl StepEmitter for Decoder<'_> {
    fn packet(&self) -> &Packet {
        self.scope.packet
    }

    fn check(&self, out: &mut Out, cond: &TExpr, message: &str) {
        out.line(format!(
            "if (!({})) return pb_r.error(pb::ErrorKind::Constraint, {});",
            self.scope.expr(cond),
            string_literal(message)
        ));
    }

    fn locate(&self, out: &mut Out, field: &str) {
        out.line(format!("pb_r.at(\"{}\");", field));
    }

    fn switch(&self, out: &mut Out, m: &Member, selector: &TExpr, arms: &[Arm]) {
        let ValueType::Union(u) = &m.ty else { return };
        let field = self.target(m);
        out.open("{");
        out.line(format!("const std::int64_t pb_sel = {};", self.scope.expr(selector)));
        out.open("switch (pb_sel) {");
        for (index, arm) in arms.iter().enumerate().filter(|(_, a)| !a.default) {
            let labels: Vec<String> = arm.values.iter().map(|v| format!("case {}:", i64_literal(*v))).collect();
            out.open(format!("{} {{", labels.join(" ")));
            self.arm(out, &field, u, index, arm);
            out.line("break;");
            out.close("}");
        }
        out.open("default: {");
        match arms.iter().enumerate().find(|(_, a)| a.default) {
            Some((index, arm)) => {
                self.arm(out, &field, u, index, arm);
                out.line("break;");
            }
            None => {
                out.line(format!("return pb_r.error(pb::ErrorKind::Invalid, \"no arm of `{}` for \", pb_sel);", m.name))
            }
        }
        out.close("}");
        out.close("}");
        out.close("}");
    }

    fn open_window(&self, out: &mut Out, id: usize, size: Option<&TExpr>) {
        let size = size.map(|e| self.scope.expr(e)).unwrap_or_else(|| "0".into());
        out.line(format!("auto pb_win{} = pb_r.push_limit({});", id, size));
        out.line(format!("if (!pb_win{}) return pb_win{}.error();", id, id));
    }

    fn close_window(&self, out: &mut Out, id: usize, _sized: bool, exact: bool) {
        out.line(status(format!("pb_r.pop_limit(*pb_win{}, {})", id, exact)));
    }

    fn mark(&self, out: &mut Out, mark: Mark) {
        out.line(format!("[[maybe_unused]] const std::size_t {} = pb_r.position_bits();", mark_var(mark)));
    }

    fn set_mark(&self, out: &mut Out, mark: Mark) {
        out.line(format!("{} = pb_r.position_bits();", mark_var(mark)));
    }

    fn declare_mark(&self, out: &mut Out, mark: Mark) {
        out.line(format!("[[maybe_unused]] std::size_t {} = pb_r.position_bits();", mark_var(mark)));
    }

    fn verify(&self, out: &mut Out, m: &Member, value: &TExpr) {
        out.line(format!(
            "if (static_cast<std::int64_t>(p.{}) != {}) return pb_r.error(pb::ErrorKind::Mismatch, {});",
            ident(&m.name),
            self.scope.expr(value),
            string_literal(&format!("`{}` does not match the value computed from the data", m.name))
        ));
    }

    fn at(&self, out: &mut Out, m: &Member, target: &PacketRef, offset: &TExpr, root: bool) {
        out.open("{");
        let from = if root { "0" } else { "pb_start" };
        out.line(format!("auto pb_j = pb_r.jump({}, {});", from, self.scope.expr(offset)));
        out.line("if (!pb_j) return pb_j.error();");
        let call = format!("{}::decode_from(pb_r{})", ident(&target.name), call_args(&self.scope, target));
        out.line(format!("if (auto pb_a = {}) {} = std::move(*pb_a); else return pb_a.error();", call, self.target(m)));
        out.line("pb_r.jump_back(*pb_j);");
        out.close("}");
    }

    fn align(&self, out: &mut Out, bytes: u64) {
        out.line(status(format!("pb_r.skip_bits(pb::pad(pb_r.position_bits() - pb_start, {}))", bytes * 8)));
    }

    fn calc(&self, out: &mut Out, m: &Member, e: &TExpr) {
        out.line(format!("p.{} = {};", ident(&m.name), store_value(self.scope.expr(e), &m.ty)));
    }

    fn string(&self, out: &mut Out, m: &Member, mode: &StrMode, array: Option<&Count>) {
        let padded = *mode == StrMode::Padded;
        out.open("{");
        self.read_text_bytes(out, mode, array);
        if m.encoding == TextEncoding::Utf8 {
            out.line(format!("auto pb_s = pb_r.utf8_view(*pb_t, {});", padded));
            out.line("if (!pb_s) return pb_s.error();");
            let value = if self.types.borrows_text(m) { "*pb_s" } else { "std::string(*pb_s)" };
            out.line(format!("{} = {};", self.target(m), value));
        } else {
            out.line(format!("auto pb_s = pb_r.text(*pb_t, {}, {});", m.encoding.id(), padded));
            out.line("if (!pb_s) return pb_s.error();");
            out.line(format!("{} = std::move(*pb_s);", self.target(m)));
        }
        out.close("}");
    }

    fn padding(&self, out: &mut Out, codec: &Codec, array: Option<&Count>) {
        let bits = codec.bits();
        match array {
            None => out.line(status(format!("pb_r.skip_bits({})", bits))),
            Some(Count::Expr(e)) => {
                out.open("{");
                out.line(format!("auto pb_n = pb_r.count({}, {});", self.scope.expr(e), bits));
                out.line("if (!pb_n) return pb_n.error();");
                out.line(status(format!("pb_r.skip_bits(*pb_n * {})", bits)));
                out.close("}");
            }
            Some(Count::Remaining) => out.line(status("pb_r.skip_bits(pb_r.remaining_bits())")),
            // Padding cannot use `until` or `term` (rejected by the analysis).
            Some(Count::Until(_) | Count::Terminated { .. }) => {}
        }
    }

    fn scalar(&self, out: &mut Out, m: &Member, ty: &ValueType, codec: &Codec) {
        let target = self.target(m);
        // A re-declaration narrower than the member (`@3 count uint32`).
        let narrow = &m.ty != ty && matches!(m.ty, ValueType::Int { .. });
        let mst = scalar_type(&m.ty);
        read_elem(&self.scope, out, codec, ty, |v| {
            if narrow { format!("{} = static_cast<{}>({});", target, mst, v) } else { format!("{} = {};", target, v) }
        });
    }

    fn open_gate(&self, out: &mut Out, cond: &TExpr) {
        out.open(format!("if ({}) {{", self.scope.expr(cond)));
    }

    fn close_gate(&self, out: &mut Out) {
        out.close("}");
    }

    fn adopt_version(&self, out: &mut Out, m: &Member) {
        let (min, latest) = self.scope.packet.version_bounds();
        out.line(status(format!(
            "pb_r.set_version(static_cast<std::int64_t>(p.{}), {}, {})",
            ident(&m.name),
            min,
            latest
        )));
    }

    fn array(&self, out: &mut Out, m: &Member, ty: &ValueType, codec: &Codec, count: &Count) {
        let target = self.target(m);
        let ebits = codec.min_elem_bits();
        match count {
            Count::Terminated { term, optional } => {
                out.open("{");
                out.line(term_decl(term));
                let sink = format!("{} = {};", target, self.buffer(m, "*pb_a"));
                out.line(format!(
                    "if (auto pb_a = pb_r.read_until(pb_term, {})) {} else return pb_a.error();",
                    optional, sink
                ));
                out.close("}");
            }
            Count::Until(cond) => self.until(out, m, ty, codec, cond),
            Count::Expr(e) if ty.is_byte() => {
                let sink = format!("{} = {};", target, self.buffer(m, "*pb_a"));
                out.line(format!(
                    "if (auto pb_a = pb_r.read_counted({})) {} else return pb_a.error();",
                    self.scope.expr(e),
                    sink
                ));
            }
            Count::Remaining if ty.is_byte() => {
                let sink = format!("{} = {};", target, self.buffer(m, "*pb_a"));
                out.line(format!("if (auto pb_a = pb_r.read_rest()) {} else return pb_a.error();", sink));
            }
            Count::Expr(e) => {
                out.open("{");
                out.line(format!("auto pb_n = pb_r.count({}, {});", self.scope.expr(e), ebits));
                out.line("if (!pb_n) return pb_n.error();");
                let inline = self.types.inline_len(m).is_some();
                if !inline {
                    out.line(format!("{}.reserve(*pb_n);", target));
                }
                out.open("for (std::size_t pb_i = 0; pb_i < *pb_n; ++pb_i) {");
                out.line("pb_r.at_index(pb_i);");
                read_elem(&self.scope, out, codec, ty, |v| {
                    if inline { format!("{}[pb_i] = {};", target, v) } else { format!("{}.push_back({});", target, v) }
                });
                out.close("}");
                out.close("}");
            }
            Count::Remaining => {
                out.open("while (pb_r.remaining_bits() > 0) {");
                out.line(format!("pb_r.at_index({}.size());", target));
                read_elem(&self.scope, out, codec, ty, |v| format!("{}.push_back({});", target, v));
                out.close("}");
            }
        }
    }

    fn bitfield(&self, out: &mut Out, container: &Codec, container_width: u32, parts: &[BitPart]) {
        out.open("{");
        out.line("std::uint64_t pb_c = 0;");
        let call = match container {
            Codec::Bytes { nbytes, endian } => format!("pb_r.read_uint({}, {})", nbytes, Cpp::little(endian)),
            _ => format!("pb_r.read_bits({})", container_width),
        };
        out.line(format!("if (auto pb_a = {}) pb_c = *pb_a; else return pb_a.error();", call));
        for part in parts {
            let m = self.scope.member(part.member);
            let st = scalar_type(&m.ty);
            let bits = format!("((pb_c >> {}) & 0x{:x}ULL)", part.shift, mask(part.width));
            let value = if m.ty == ValueType::Bool {
                format!("{} != 0", bits)
            } else if part.signed {
                format!("static_cast<{}>(pb::sext({}, {}))", st, bits, part.width)
            } else {
                format!("static_cast<{}>({})", st, bits)
            };
            out.line(format!("p.{} = {};", ident(&m.name), value));
        }
        out.close("}");
    }
}
