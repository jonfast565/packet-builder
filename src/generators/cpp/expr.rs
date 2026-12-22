//! C++ spelling of expressions: integers are `std::int64_t`, floats `double`,
//! and arithmetic goes through the runtime's wrapping helpers.

use super::naming::{Cpp, i64_literal, ident, scalar_type};
use crate::generators::common::union::held_arm;
use crate::generators::common::{ExprLang, Mode, Scope};
use crate::ir::{AggOp, ArithOp, Checksum, Func, NestedField, Ty, UnaryOp, ValueType, storage_for};

fn rep(ty: Ty) -> &'static str {
    if ty == Ty::Float { "double" } else { "std::int64_t" }
}

/// Number `field` of the packet `value`, as an i64, an f64 or a bool.
fn read_field(value: &str, field: &NestedField, ty: Ty) -> String {
    let place = format!("{}.{}", value, ident(&field.name));
    match ty {
        Ty::Bool => place,
        Ty::Float => format!("static_cast<double>({})", place),
        Ty::Int => format!("static_cast<std::int64_t>({})", place),
    }
}

impl ExprLang for Scope<'_, Cpp> {
    fn int_lit(&self, v: i64) -> String {
        format!("static_cast<std::int64_t>({})", i64_literal(v))
    }

    fn float_lit(&self, v: f64) -> String {
        format!("double{{{:?}}}", v)
    }

    fn nested(&self, member: usize, field: &NestedField, ty: Ty) -> String {
        read_field(&self.place(member), field, ty)
    }

    fn param(&self, index: usize) -> String {
        format!("static_cast<std::int64_t>({})", self.param_var(index))
    }

    fn member_ref(&self, member: usize, ty: Ty) -> String {
        if ty == Ty::Bool {
            // A `bool` member.
            return self.place(member);
        }
        format!("static_cast<{}>({})", rep(ty), self.place(member))
    }

    fn index(&self, member: usize, index: String, ty: Ty) -> String {
        format!("pb::elem<{}>({}, {})", rep(ty), self.place(member), index)
    }

    fn aggregate(&self, member: usize, op: AggOp, ty: Ty) -> String {
        let f = if op == AggOp::Sum { "sum" } else { "product" };
        format!("pb::{}<{}>({})", f, rep(ty), self.place(member))
    }

    fn arith(&self, op: ArithOp, a: String, b: String, ty: Ty) -> String {
        if ty == Ty::Float {
            return match op {
                ArithOp::Add => format!("({} + {})", a, b),
                ArithOp::Sub => format!("({} - {})", a, b),
                ArithOp::Mul => format!("({} * {})", a, b),
                ArithOp::Div => format!("({} / {})", a, b),
                ArithOp::Pow => format!("std::pow({}, {})", a, b),
                _ => unreachable!("integer-only operator on floats"),
            };
        }
        let helper = |name: &str| format!("pb::{}({}, {})", name, a, b);
        match op {
            ArithOp::Add => helper("wadd"),
            ArithOp::Sub => helper("wsub"),
            ArithOp::Mul => helper("wmul"),
            ArithOp::Div => helper("wdiv"),
            ArithOp::Pow => helper("wpow"),
            ArithOp::Mod => helper("wmod"),
            ArithOp::Shl => helper("wshl"),
            ArithOp::Shr => helper("wshr"),
            ArithOp::BitAnd => format!("({} & {})", a, b),
            ArithOp::BitOr => format!("({} | {})", a, b),
            ArithOp::BitXor => format!("({} ^ {})", a, b),
        }
    }

    fn unary(&self, op: UnaryOp, e: String, ty: Ty) -> String {
        match (op, ty) {
            (UnaryOp::Neg, Ty::Float) => format!("(-{})", e),
            (UnaryOp::Neg, _) => format!("pb::wneg({})", e),
            (UnaryOp::BitNot, _) => format!("(~{})", e),
            (UnaryOp::Not, _) => format!("(!{})", e),
        }
    }

    fn guard(&self, cond: String, then: String, other: String, _ty: Ty) -> String {
        format!("({} ? {} : {})", cond, then, other)
    }

    fn call(&self, func: Func, args: Vec<String>, ty: Ty) -> String {
        let float = ty == Ty::Float;
        match func {
            Func::Sqrt => format!("std::sqrt({})", args[0]),
            Func::Min if float => format!("std::fmin({}, {})", args[0], args[1]),
            Func::Max if float => format!("std::fmax({}, {})", args[0], args[1]),
            Func::Min => format!("std::min<std::int64_t>({}, {})", args[0], args[1]),
            Func::Max => format!("std::max<std::int64_t>({}, {})", args[0], args[1]),
        }
    }

    fn last(&self, field: Option<&NestedField>, ty: Ty) -> String {
        if let Some(field) = field {
            return read_field("pb_last", field, ty);
        }
        format!("static_cast<{}>(pb_last)", rep(ty))
    }

    fn len(&self, member: usize) -> String {
        format!("static_cast<std::int64_t>({}.size())", self.place(member))
    }

    fn size(&self, from: &str, to: &str) -> String {
        format!("static_cast<std::int64_t>(({} - {}) / 8)", to, from)
    }

    fn stored(&self, member: usize) -> String {
        format!("static_cast<std::int64_t>({})", self.field(self.member(member)))
    }

    fn holds(&self, member: usize, arm: &str) -> String {
        let (index, _) = held_arm(self.packet, member, arm);
        format!("({}.index() == {})", self.field(self.member(member)), index)
    }

    fn version(&self) -> String {
        let latest = self.packet.version_bounds().1;
        match self.mode {
            Mode::Decode => format!("pb_r.version_or({})", latest),
            Mode::Encode => format!("pb_w.version_or({})", latest),
        }
    }

    fn remaining(&self) -> String {
        "pb_r.remaining_bytes()".into()
    }

    fn checksum(&self, algo: Checksum, from: &str, to: &str, hole: Option<(&str, &str)>) -> String {
        let rw = if self.mode == Mode::Encode { "pb_w" } else { "pb_r" };
        let (hf, ht) = hole.unwrap_or(("0", "0"));
        format!("static_cast<std::int64_t>({}.checksum({}, {}, {}, {}, {}))", rw, algo.id(), from, to, hf, ht)
    }

    fn convert(&self, e: String, from: Ty, to: Ty) -> String {
        match (from, to) {
            (Ty::Bool, Ty::Int) => format!("static_cast<std::int64_t>({})", e),
            (Ty::Bool, Ty::Float) => format!("static_cast<double>({})", e),
            (Ty::Int, Ty::Float) => format!("static_cast<double>({})", e),
            (Ty::Float, Ty::Int) => format!("static_cast<std::int64_t>({})", e),
            (Ty::Int, Ty::Bool) => format!("({} != 0)", e),
            (Ty::Float, Ty::Bool) => format!("({} != 0.0)", e),
            _ => e,
        }
    }
}

/// Convert an int64/double expression to a member's storage type.
pub fn store_value(expr: String, ty: &ValueType) -> String {
    match ty {
        ValueType::Int { width, signed } => {
            let st = scalar_type(ty);
            if *width == storage_for(*width) {
                format!("static_cast<{}>({})", st, expr)
            } else {
                format!("static_cast<{}>(pb::trunc({}, {}, {}))", st, expr, width, signed)
            }
        }
        ValueType::Float { .. } => format!("static_cast<{}>({})", scalar_type(ty), expr),
        _ => expr,
    }
}
