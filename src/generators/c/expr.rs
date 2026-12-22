//! C spelling of expressions.

use super::naming::{C, helper_suffix, len_ident, scalar_type};
use crate::generators::common::union::held_arm;
use crate::generators::common::{Dialect, ExprLang, Mode, Scope};
use crate::ir::{AggOp, ArithOp, Checksum, Func, NestedField, Ty, UnaryOp, ValueType, storage_for};

impl Scope<'_, C> {
    /// The element count of array member `member`.
    fn len_field(&self, member: usize) -> String {
        format!("p->{}", len_ident(self.packet, self.member(member)))
    }
}

/// Number `field` of the packet reached by `value` (`p->h.`, `pb_last->`), as an i64, an f64 or a bool.
fn read_field(value: &str, field: &NestedField, ty: Ty) -> String {
    let place = format!("{}{}", value, super::naming::ident(&field.name));
    match ty {
        Ty::Bool => place,
        Ty::Float => format!("((double){})", place),
        Ty::Int => format!("((int64_t){})", place),
    }
}

impl ExprLang for Scope<'_, C> {
    fn int_lit(&self, v: i64) -> String {
        if v == i64::MIN {
            "(-INT64_C(9223372036854775807) - 1)".into()
        } else if v < 0 {
            format!("(-INT64_C({}))", -v)
        } else {
            format!("INT64_C({})", v)
        }
    }

    fn member_ref(&self, member: usize, ty: Ty) -> String {
        if ty == Ty::Bool {
            // A `bool` member.
            return self.place(member);
        }
        let t = if ty == Ty::Float { "double" } else { "int64_t" };
        format!("(({}){})", t, self.place(member))
    }

    fn index(&self, member: usize, index: String, ty: Ty) -> String {
        let t = if ty == Ty::Float { "double" } else { "int64_t" };
        let m = &self.packet.members[member];
        format!(
            "(({})pb_at_{}({}, {}, {}))",
            t,
            helper_suffix(&m.ty),
            self.place(member),
            self.len_field(member),
            index
        )
    }

    fn aggregate(&self, member: usize, op: AggOp, ty: Ty) -> String {
        let m = &self.packet.members[member];
        let f = match (op, ty) {
            (AggOp::Sum, Ty::Float) => "sumf",
            (AggOp::Product, Ty::Float) => "prodf",
            (AggOp::Sum, _) => "sum",
            (AggOp::Product, _) => "prod",
        };
        format!("pb_{}_{}({}, {})", f, helper_suffix(&m.ty), self.place(member), self.len_field(member))
    }

    fn arith(&self, op: ArithOp, a: String, b: String, ty: Ty) -> String {
        if ty == Ty::Float {
            return match op {
                ArithOp::Add => format!("({} + {})", a, b),
                ArithOp::Sub => format!("({} - {})", a, b),
                ArithOp::Mul => format!("({} * {})", a, b),
                ArithOp::Div => format!("({} / {})", a, b),
                ArithOp::Pow => format!("pow({}, {})", a, b),
                _ => unreachable!("integer-only operator on floats"),
            };
        }
        let f = match op {
            ArithOp::Add => "pb_add",
            ArithOp::Sub => "pb_sub",
            ArithOp::Mul => "pb_mul",
            ArithOp::Div => "pb_div",
            ArithOp::Pow => "pb_pow",
            ArithOp::Mod => "pb_mod",
            ArithOp::Shl => "pb_shl",
            ArithOp::Shr => "pb_shr",
            ArithOp::BitAnd => return format!("({} & {})", a, b),
            ArithOp::BitOr => return format!("({} | {})", a, b),
            ArithOp::BitXor => return format!("({} ^ {})", a, b),
        };
        format!("{}({}, {})", f, a, b)
    }

    fn unary(&self, op: UnaryOp, e: String, ty: Ty) -> String {
        match (op, ty) {
            (UnaryOp::Neg, Ty::Float) => format!("(-{})", e),
            (UnaryOp::Neg, _) => format!("pb_neg({})", e),
            (UnaryOp::BitNot, _) => format!("(~{})", e),
            (UnaryOp::Not, _) => format!("(!{})", e),
        }
    }

    fn guard(&self, cond: String, then: String, other: String, _ty: Ty) -> String {
        format!("({} ? {} : {})", cond, then, other)
    }

    fn call(&self, func: Func, args: Vec<String>, ty: Ty) -> String {
        let s = if ty == Ty::Float { "f" } else { "i" };
        match func {
            Func::Sqrt => format!("sqrt({})", args[0]),
            Func::Min => format!("pb_min_{}({}, {})", s, args[0], args[1]),
            Func::Max => format!("pb_max_{}({}, {})", s, args[0], args[1]),
        }
    }

    fn len(&self, member: usize) -> String {
        format!("((int64_t){})", self.len_field(member))
    }

    fn size(&self, from: &str, to: &str) -> String {
        format!("((int64_t)(({} - {}) / 8))", to, from)
    }

    fn stored(&self, member: usize) -> String {
        format!("((int64_t){})", self.field(self.member(member)))
    }

    fn holds(&self, member: usize, arm: &str) -> String {
        let ValueType::Union(u) = &self.member(member).ty else { unreachable!("holds needs a union") };
        let (_, a) = held_arm(self.packet, member, arm);
        format!("({}.kind == {})", self.field(self.member(member)), super::packet::arm_kind(u, a))
    }

    fn version(&self) -> String {
        let latest = self.packet.version_bounds().1;
        match self.mode {
            Mode::Decode => format!("pb_version_or(&pb_r->tr, {})", latest),
            Mode::Encode => format!("pb_version_or(&pb_w->tr, {})", latest),
        }
    }

    fn remaining(&self) -> String {
        "pb_remaining_bytes(pb_r)".into()
    }

    fn checksum(&self, algo: Checksum, from: &str, to: &str, hole: Option<(&str, &str)>) -> String {
        let (f, rw) =
            if self.mode == Mode::Encode { ("pb_writer_checksum", "pb_w") } else { ("pb_reader_checksum", "pb_r") };
        let (hf, ht) = hole.unwrap_or(("0", "0"));
        format!("((int64_t){}({}, {}, {}, {}, {}, {}))", f, rw, algo.id(), from, to, hf, ht)
    }

    fn last(&self, field: Option<&NestedField>, ty: Ty) -> String {
        if let Some(field) = field {
            return read_field("pb_last->", field, ty);
        }
        let t = if ty == Ty::Float { "double" } else { "int64_t" };
        format!("(({})*pb_last)", t)
    }

    fn nested(&self, member: usize, field: &NestedField, ty: Ty) -> String {
        read_field(&format!("{}.", self.place(member)), field, ty)
    }

    fn param(&self, index: usize) -> String {
        format!("((int64_t){})", self.param_var(index))
    }

    fn convert(&self, e: String, from: Ty, to: Ty) -> String {
        match (from, to) {
            (Ty::Bool, Ty::Int) => format!("((int64_t)({}))", e),
            (Ty::Bool, Ty::Float) | (Ty::Int, Ty::Float) => format!("((double)({}))", e),
            (Ty::Float, Ty::Int) => format!("pb_ftoi({})", e),
            (Ty::Int, Ty::Bool) | (Ty::Float, Ty::Bool) => format!("(({}) != 0)", e),
            _ => e,
        }
    }
}

pub fn store_value(expr: String, ty: &ValueType) -> String {
    match ty {
        ValueType::Int { width, signed } => {
            let st = scalar_type(ty);
            if *width == storage_for(*width) {
                format!("({})({})", st, expr)
            } else {
                format!("({})pb_trunc({}, {}, {})", st, expr, width, C::flag(*signed))
            }
        }
        _ => format!("({})({})", scalar_type(ty), expr),
    }
}
