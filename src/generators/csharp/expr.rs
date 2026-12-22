//! C# spelling of expressions.

use super::naming::{CSharp, scalar_type};
use crate::generators::common::Mode;
use crate::generators::common::union::held_arm;
use crate::generators::common::{ExprLang, Scope};
use crate::ir::{AggOp, ArithOp, Checksum, Func, NestedField, Ty, UnaryOp, ValueType, storage_for};

/// Number `field` of the packet `value`, as an i64, an f64 or a bool.
fn read_field(value: &str, field: &NestedField, ty: Ty) -> String {
    let place = format!("{}.{}", value, super::naming::prop_name(&field.packet, &field.name));
    match ty {
        Ty::Bool => place,
        Ty::Float => format!("((double){})", place),
        Ty::Int => format!("((long){})", place),
    }
}

impl ExprLang for Scope<'_, CSharp> {
    fn int_lit(&self, v: i64) -> String {
        format!("({}L)", v)
    }

    fn float_lit(&self, v: f64) -> String {
        format!("({:?}d)", v)
    }

    fn member_ref(&self, member: usize, ty: Ty) -> String {
        if ty == Ty::Bool {
            // A `bool` member.
            return self.place(member);
        }
        let t = if ty == Ty::Float { "double" } else { "long" };
        format!("(({}){})", t, self.place(member))
    }

    fn index(&self, member: usize, index: String, ty: Ty) -> String {
        let t = if ty == Ty::Float { "double" } else { "long" };
        format!("(({})Pb.At({}, {}))", t, self.place(member), index)
    }

    fn aggregate(&self, member: usize, op: AggOp, ty: Ty) -> String {
        let place = self.place(member);
        match (op, ty) {
            (AggOp::Sum, Ty::Float) => format!("Pb.Seq({}).Aggregate(0.0d, (pbA, pbV) => pbA + (double)pbV)", place),
            (AggOp::Product, Ty::Float) => {
                format!("Pb.Seq({}).Aggregate(1.0d, (pbA, pbV) => pbA * (double)pbV)", place)
            }
            (AggOp::Sum, _) => format!("Pb.Seq({}).Aggregate(0L, (pbA, pbV) => unchecked(pbA + (long)pbV))", place),
            (AggOp::Product, _) => format!("Pb.Seq({}).Aggregate(1L, (pbA, pbV) => unchecked(pbA * (long)pbV))", place),
        }
    }

    fn arith(&self, op: ArithOp, a: String, b: String, ty: Ty) -> String {
        match (op, ty) {
            (ArithOp::Add, _) => format!("({} + {})", a, b),
            (ArithOp::Sub, _) => format!("({} - {})", a, b),
            (ArithOp::Mul, _) => format!("({} * {})", a, b),
            (ArithOp::Div, Ty::Float) => format!("({} / {})", a, b),
            (ArithOp::Div, _) => format!("Pb.Div({}, {})", a, b),
            (ArithOp::Pow, Ty::Float) => format!("Math.Pow({}, {})", a, b),
            (ArithOp::Pow, _) => format!("Pb.Pow({}, {})", a, b),
            (ArithOp::Mod, _) => format!("Pb.Mod({}, {})", a, b),
            (ArithOp::Shl, _) => format!("Pb.Shl({}, {})", a, b),
            (ArithOp::Shr, _) => format!("Pb.Shr({}, {})", a, b),
            (ArithOp::BitAnd, _) => format!("({} & {})", a, b),
            (ArithOp::BitOr, _) => format!("({} | {})", a, b),
            (ArithOp::BitXor, _) => format!("({} ^ {})", a, b),
        }
    }

    fn unary(&self, op: UnaryOp, e: String, ty: Ty) -> String {
        match (op, ty) {
            (UnaryOp::Neg, Ty::Float) => format!("(-{})", e),
            (UnaryOp::Neg, _) => format!("unchecked(-{})", e),
            (UnaryOp::BitNot, _) => format!("(~{})", e),
            (UnaryOp::Not, _) => format!("(!{})", e),
        }
    }

    fn guard(&self, cond: String, then: String, other: String, _ty: Ty) -> String {
        format!("({} ? {} : {})", cond, then, other)
    }

    fn call(&self, func: Func, args: Vec<String>, _ty: Ty) -> String {
        match func {
            Func::Sqrt => format!("Math.Sqrt({})", args[0]),
            Func::Min => format!("Math.Min({}, {})", args[0], args[1]),
            Func::Max => format!("Math.Max({}, {})", args[0], args[1]),
        }
    }

    fn len(&self, member: usize) -> String {
        match self.member(member).ty {
            ValueType::Str => format!("((long)System.Text.Encoding.UTF8.GetByteCount({}))", self.place(member)),
            _ => format!("((long){}.Length)", self.place(member)),
        }
    }

    fn size(&self, from: &str, to: &str) -> String {
        format!("(({} - {}) / 8)", to, from)
    }

    fn stored(&self, member: usize) -> String {
        format!("((long){})", self.field(self.member(member)))
    }

    fn holds(&self, member: usize, arm: &str) -> String {
        let ValueType::Union(u) = &self.member(member).ty else { unreachable!("holds needs a union") };
        let (_, a) = held_arm(self.packet, member, arm);
        format!("({} is {}.{})", self.field(self.member(member)), u, super::naming::arm_class(u, a))
    }

    fn version(&self) -> String {
        let latest = self.packet.version_bounds().1;
        match self.mode {
            Mode::Decode => format!("pbR.VersionOr({})", latest),
            Mode::Encode => format!("pbW.VersionOr({})", latest),
        }
    }

    fn remaining(&self) -> String {
        "pbR.RemainingBytes".into()
    }

    fn checksum(&self, algo: Checksum, from: &str, to: &str, hole: Option<(&str, &str)>) -> String {
        let rw = if self.mode == Mode::Encode { "pbW" } else { "pbR" };
        let (hf, ht) = hole.unwrap_or(("0", "0"));
        format!("unchecked((long){}.Checksum({}, {}, {}, {}, {}))", rw, algo.id(), from, to, hf, ht)
    }

    fn last(&self, field: Option<&NestedField>, ty: Ty) -> String {
        if let Some(field) = field {
            return read_field("pbLast", field, ty);
        }
        let t = if ty == Ty::Float { "double" } else { "long" };
        format!("(({})pbLast)", t)
    }

    fn nested(&self, member: usize, field: &NestedField, ty: Ty) -> String {
        read_field(&self.place(member), field, ty)
    }

    fn param(&self, index: usize) -> String {
        format!("((long){})", self.param_var(index))
    }

    fn convert(&self, e: String, from: Ty, to: Ty) -> String {
        match (from, to) {
            (Ty::Bool, Ty::Int) => format!("({} ? 1L : 0L)", e),
            (Ty::Bool, Ty::Float) => format!("({} ? 1.0d : 0.0d)", e),
            (Ty::Int, Ty::Float) => format!("((double)({}))", e),
            (Ty::Float, Ty::Int) => format!("Pb.FtoI({})", e),
            (Ty::Int, Ty::Bool) => format!("({} != 0L)", e),
            (Ty::Float, Ty::Bool) => format!("({} != 0.0d)", e),
            _ => e,
        }
    }
}

/// Convert a long/double expression to a member's storage type. `unchecked`
/// gives wrapping semantics even for constant expressions.
pub fn store_value(expr: String, ty: &ValueType) -> String {
    match ty {
        ValueType::Int { width, signed } => {
            let st = scalar_type(ty);
            if *width == storage_for(*width) {
                format!("unchecked(({})({}))", st, expr)
            } else {
                format!("unchecked(({})Pb.Trunc({}, {}, {}))", st, expr, width, signed)
            }
        }
        ValueType::Bool => expr,
        _ => format!("unchecked(({})({}))", scalar_type(ty), expr),
    }
}
