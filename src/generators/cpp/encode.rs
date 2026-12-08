//! C++ encoder statements. Writes cannot fail one by one (a writer remembers
//! that it ran out of room), so only checks and nested packets are tested.

use super::decode::{call_args, status, term_decl};
use super::expr::store_value;
use super::naming::{Cpp, Types, ident, scalar_type};
use crate::generators::common::union::{C_LOGIC, arm_test, mismatch_message, uses_selector};
use crate::generators::common::{Dialect, Mode, Out, PREFIX_LEN, Scope, StepEmitter, mark_var, mask, string_literal};
use crate::ir::{Arm, BitPart, Codec, Count, Mark, Member, Packet, PacketRef, StrMode, TExpr, TextEncoding, ValueType};

/// Statements that write one element held in `v`; `arrow` when `v` is a box.
fn write_elem(scope: &Scope<'_, Cpp>, out: &mut Out, codec: &Codec, ty: &ValueType, v: &str, arrow: bool) {
    if let ValueType::Int { width, signed } = ty
        && ty.needs_range_check()
    {
        if *signed {
            out.line(status(format!("pb_w.check_i(static_cast<std::int64_t>({}), {})", v, width)));
        } else {
            out.line(status(format!("pb_w.check_u(static_cast<std::uint64_t>({}), {})", v, width)));
        }
    }
    let wide = format!("static_cast<std::uint64_t>({})", v);
    match codec {
        Codec::Bytes { nbytes, endian } => {
            out.line(format!("pb_w.write_uint({}, {}, {});", wide, nbytes, Cpp::little(endian)))
        }
        Codec::Bits { width } => out.line(format!("pb_w.write_bits({}, {});", wide, width)),
        Codec::Float { width: 16, endian } => {
            out.line(format!("pb_w.write_uint(pb::f32_to_f16({}), 2, {});", v, Cpp::little(endian)))
        }
        Codec::Float { width: 32, endian } => {
            out.line(format!("pb_w.write_uint(std::bit_cast<std::uint32_t>({}), 4, {});", v, Cpp::little(endian)))
        }
        Codec::Float { endian, .. } => {
            out.line(format!("pb_w.write_uint(std::bit_cast<std::uint64_t>({}), 8, {});", v, Cpp::little(endian)))
        }
        Codec::Mac => out.line(format!("pb_w.write_bytes({});", v)),
        Codec::Varint(k) => out.line(status(format!("pb_w.write_varint({}, {})", k.id(), wide))),
        Codec::Packet(r) => {
            let dot = if arrow { "->" } else { "." };
            out.line(status(format!("{}{}encode_to(pb_w{})", v, dot, call_args(scope, r))))
        }
        Codec::Str(_) => unreachable!("strings are handled by Encoder::string"),
    }
}

pub struct Encoder<'a> {
    pub scope: Scope<'a, Cpp>,
    types: &'a Types,
}

impl<'a> Encoder<'a> {
    pub fn new(packet: &'a Packet, types: &'a Types) -> Self {
        Encoder { scope: Scope::new(packet, Mode::Encode), types }
    }

    fn boxed(&self, m: &Member) -> bool {
        self.types.boxes.member(&self.scope.packet.name, &m.name)
    }

    fn place(&self, m: &Member) -> String {
        format!("p.{}", ident(&m.name))
    }

    /// Check that `len` elements are what the count expression `e` says (unless it
    /// depends on bytes not written yet).
    fn check_count(&self, out: &mut Out, len: &str, e: &TExpr) {
        if !self.packet().depends_on_wire(e) {
            out.line(status(format!("pb_w.check_len({}, {})", len, self.scope.expr(e))));
        }
    }
}

impl StepEmitter for Encoder<'_> {
    fn packet(&self) -> &Packet {
        self.scope.packet
    }

    fn check(&self, out: &mut Out, cond: &TExpr, message: &str) {
        out.line(format!(
            "if (!({})) return pb_w.error(pb::ErrorKind::Constraint, {});",
            self.scope.expr(cond),
            string_literal(message)
        ));
    }

    fn encoding(&self) -> bool {
        true
    }

    fn locate(&self, out: &mut Out, field: &str) {
        out.line(format!("pb_w.at(\"{}\");", field));
    }

    fn switch(&self, out: &mut Out, m: &Member, selector: &TExpr, arms: &[Arm]) {
        let ValueType::Union(u) = &m.ty else { return };
        let field = self.place(m);
        out.open("{");
        if uses_selector(arms) {
            out.line(format!("[[maybe_unused]] const std::int64_t pb_sel = {};", self.scope.expr(selector)));
        }
        out.open(format!("switch ({}.index()) {{", field));
        for (index, arm) in arms.iter().enumerate() {
            out.open(format!("case {}: {{", index));
            if arm.ty.is_some() {
                out.line(format!("const auto& pb_v = std::get<{}>({}).value;", index, field));
            }
            if let Some(test) = arm_test(arm, arms, "pb_sel", &C_LOGIC) {
                out.line(format!(
                    "if (!({})) return pb_w.error(pb::ErrorKind::Mismatch, {});",
                    test,
                    string_literal(&mismatch_message(&m.name, arm))
                ));
            }
            match (&arm.ty, &arm.codec, &arm.count) {
                (Some(_), _, Some(count)) => {
                    if let Count::Expr(e) = count {
                        self.check_count(out, "pb_v.size()", e);
                    }
                    out.line("pb_w.write_bytes(pb_v);");
                }
                (Some(ty), Some(codec), None) => {
                    let boxed = self.types.boxes.member(u, &arm.name);
                    write_elem(&self.scope, out, codec, ty, "pb_v", boxed);
                }
                _ => {}
            }
            out.line("break;");
            out.close("}");
        }
        out.line("default: break;");
        out.close("}");
        out.close("}");
    }

    fn at(&self, out: &mut Out, m: &Member, target: &PacketRef, offset: &TExpr, root: bool) {
        out.open("{");
        let from = if root { "0" } else { "pb_start" };
        out.line(format!("auto pb_sub = pb_w.sub({}, {}, {});", from, self.scope.expr(offset), root));
        out.line("if (!pb_sub) return pb_sub.error();");
        let dot = if self.boxed(m) { "->" } else { "." };
        out.line(status(format!("{}{}encode_to(*pb_sub{})", self.place(m), dot, call_args(&self.scope, target))));
        out.line("pb_w.place(std::move(*pb_sub));");
        out.close("}");
    }

    fn open_window(&self, out: &mut Out, id: usize, size: Option<&TExpr>) {
        if let Some(e) = size {
            out.line(format!("const std::size_t pb_win{} = pb_w.position_bits();", id));
            out.line(format!("const std::int64_t pb_wsz{} = {};", id, self.scope.expr(e)));
        }
    }

    fn close_window(&self, out: &mut Out, id: usize, sized: bool, exact: bool) {
        if sized {
            out.line(status(format!("pb_w.end_window(pb_win{}, pb_wsz{}, {})", id, id, exact)));
        }
    }

    fn mark(&self, out: &mut Out, mark: Mark) {
        out.line(format!("[[maybe_unused]] const std::size_t {} = pb_w.position_bits();", mark_var(mark)));
    }

    fn set_mark(&self, out: &mut Out, mark: Mark) {
        out.line(format!("{} = pb_w.position_bits();", mark_var(mark)));
    }

    fn declare_mark(&self, out: &mut Out, mark: Mark) {
        out.line(format!("[[maybe_unused]] std::size_t {} = pb_w.position_bits();", mark_var(mark)));
    }

    fn define_local(&self, out: &mut Out, m: &Member, value: &TExpr) {
        if m.is_derived() {
            out.line(format!("[[maybe_unused]] const std::int64_t pbc_{} = {};", m.name, self.scope.expr(value)));
        } else {
            out.line(format!(
                "[[maybe_unused]] const {} pbc_{} = {};",
                scalar_type(&m.ty),
                m.name,
                store_value(self.scope.expr(value), &m.ty)
            ));
        }
    }

    fn write_derived(&self, out: &mut Out, m: &Member, codec: &Codec, at: Option<Mark>) {
        let v = format!("pbc_{}", m.name);
        if let ValueType::Int { width, signed } = &m.ty {
            if *signed {
                out.line(status(format!("pb_w.check_i({}, {})", v, width)));
            } else {
                out.line(status(format!("pb_w.check_u(static_cast<std::uint64_t>({}), {})", v, width)));
            }
        }
        let wide = format!("static_cast<std::uint64_t>({})", v);
        match (codec, at) {
            (Codec::Bytes { nbytes, endian }, None) => {
                out.line(format!("pb_w.write_uint({}, {}, {});", wide, nbytes, Cpp::little(endian)))
            }
            (Codec::Bytes { nbytes, endian }, Some(at)) => {
                out.line(format!("pb_w.patch_uint({}, {}, {}, {});", mark_var(at), wide, nbytes, Cpp::little(endian)))
            }
            (Codec::Bits { width }, None) => out.line(format!("pb_w.write_bits({}, {});", wide, width)),
            (Codec::Bits { width }, Some(at)) => {
                out.line(format!("pb_w.patch_bits({}, {}, {});", mark_var(at), wide, width))
            }
            // Varints are never patched (rejected by the analysis).
            (Codec::Varint(k), None) => out.line(status(format!("pb_w.write_varint({}, {})", k.id(), wide))),
            _ => unreachable!("derived fields are integers"),
        }
    }

    fn align(&self, out: &mut Out, bytes: u64) {
        out.line(format!("pb_w.write_zero_bits(pb::pad(pb_w.position_bits() - pb_start, {}));", bytes * 8));
    }

    fn string(&self, out: &mut Out, m: &Member, mode: &StrMode, array: Option<&Count>) {
        out.open("{");
        let text = self.place(m);
        if m.encoding == TextEncoding::Utf8 {
            out.line(format!("const pb::Bytes pb_b = pb::bytes_of({});", text));
            out.line(status("pb_w.check_utf8(pb_b)"));
        } else {
            out.line(format!("auto pb_e = pb_w.text({}, {});", text, m.encoding.id()));
            out.line("if (!pb_e) return pb_e.error();");
            out.line("const pb::Bytes pb_b = *pb_e;");
        }
        match (mode, array) {
            (StrMode::CString, _) => {
                out.line(status("pb_w.check_no_nul(pb_b)"));
                out.line("pb_w.write_bytes(pb_b);");
                out.line("pb_w.write_uint(0, 1, false);");
            }
            (StrMode::Terminated { term, .. }, _) => {
                out.line(term_decl(term));
                out.line(status("pb_w.check_no_term(pb_b, pb_term)"));
                out.line("pb_w.write_bytes(pb_b);");
                out.line("pb_w.write_bytes(pb_term);");
            }
            (StrMode::Prefixed { prefix, width }, _) => {
                out.line(status(format!("pb_w.check_u(pb_b.size(), {})", width)));
                write_elem(&self.scope, out, prefix, &PREFIX_LEN, "pb_b.size()", false);
                out.line("pb_w.write_bytes(pb_b);");
            }
            (StrMode::Padded, Some(Count::Expr(e))) => {
                out.line(format!("const std::int64_t pb_n = {};", self.scope.expr(e)));
                out.line(status("pb_w.check_fits(pb_b.size(), pb_n)"));
                out.line("pb_w.write_bytes(pb_b);");
                out.line("pb_w.write_zero_bits((static_cast<std::size_t>(pb_n) - pb_b.size()) * 8);");
            }
            (_, Some(Count::Expr(e))) => {
                self.check_count(out, "pb_b.size()", e);
                out.line("pb_w.write_bytes(pb_b);");
            }
            _ => out.line("pb_w.write_bytes(pb_b);"),
        }
        out.close("}");
    }

    fn padding(&self, out: &mut Out, codec: &Codec, array: Option<&Count>) {
        let bits = codec.bits();
        match array {
            None => out.line(format!("pb_w.write_zero_bits({});", bits)),
            Some(Count::Expr(e)) => out.line(format!(
                "pb_w.write_zero_bits(static_cast<std::size_t>(std::max<std::int64_t>({}, 0)) * {});",
                self.scope.expr(e),
                bits
            )),
            Some(Count::Remaining | Count::Until(_) | Count::Terminated { .. }) => {}
        }
    }

    fn scalar(&self, out: &mut Out, m: &Member, ty: &ValueType, codec: &Codec) {
        write_elem(&self.scope, out, codec, ty, &self.place(m), self.boxed(m));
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
            "pb_w.adopt_version(static_cast<std::int64_t>({}), {}, {})",
            self.place(m),
            min,
            latest
        )));
    }

    fn array(&self, out: &mut Out, m: &Member, ty: &ValueType, codec: &Codec, count: &Count) {
        let place = self.place(m);
        if let Count::Expr(e) = count {
            self.check_count(out, &format!("{}.size()", place), e);
        }
        if let Count::Terminated { term, .. } = count {
            out.open("{");
            out.line(term_decl(term));
            out.line(status(format!("pb_w.check_no_term({}, pb_term)", place)));
            out.line(format!("pb_w.write_bytes({});", place));
            out.line("pb_w.write_bytes(pb_term);");
            out.close("}");
            return;
        }
        if ty.is_byte() {
            out.line(format!("pb_w.write_bytes({});", place));
            return;
        }
        out.open(format!("for (std::size_t pb_i = 0; pb_i < {}.size(); ++pb_i) {{", place));
        out.line("pb_w.at_index(pb_i);");
        out.line(format!("const auto& pb_v = {}[pb_i];", place));
        write_elem(&self.scope, out, codec, ty, "pb_v", false);
        out.close("}");
    }

    fn bitfield(&self, out: &mut Out, container: &Codec, container_width: u32, parts: &[BitPart]) {
        out.open("{");
        out.line("std::uint64_t pb_c = 0;");
        for part in parts {
            let m = self.scope.member(part.member);
            let place = self.place(m);
            if m.ty == ValueType::Bool {
                // A bool always fits its bit.
            } else if part.signed {
                out.line(status(format!("pb_w.check_i(static_cast<std::int64_t>({}), {})", place, part.width)));
            } else {
                out.line(status(format!("pb_w.check_u(static_cast<std::uint64_t>({}), {})", place, part.width)));
            }
            out.line(format!(
                "pb_c |= (static_cast<std::uint64_t>({}) & 0x{:x}ULL) << {};",
                place,
                mask(part.width),
                part.shift
            ));
        }
        match container {
            Codec::Bytes { nbytes, endian } => {
                out.line(format!("pb_w.write_uint(pb_c, {}, {});", nbytes, Cpp::little(endian)))
            }
            _ => out.line(format!("pb_w.write_bits(pb_c, {});", container_width)),
        }
        out.close("}");
    }
}
