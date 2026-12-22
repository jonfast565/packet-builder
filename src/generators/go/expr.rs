//! Go spelling of expressions.

use super::naming::{Go, scalar_type};
use crate::generators::common::union::held_arm;
use crate::generators::common::{ExprLang, Mode, Scope};
use crate::ir::{AggOp, ArithOp, Checksum, Func, NestedField, TExpr, Ty, UnaryOp, ValueType, storage_for};

/// Number `field` of the packet `value`, as an i64, an f64 or a bool.
fn read_field(value: &str, field: &NestedField, ty: Ty) -> String {
    let place = format!("{}.{}", value, super::naming::field_name(&field.name));
    match ty {
        Ty::Bool => place,
        Ty::Float => format!("float64({})", place),
        Ty::Int => format!("int64({})", place),
    }
}

impl ExprLang for Scope<'_, Go> {
    fn int_lit(&self, v: i64) -> String {
        format!("int64({})", v)
    }

    fn float_lit(&self, v: f64) -> String {
        format!("float64({:?})", v)
    }

    fn member_ref(&self, member: usize, ty: Ty) -> String {
        if ty == Ty::Bool {
            // A `bool` member.
            return self.place(member);
        }
        let t = if ty == Ty::Float { "float64" } else { "int64" };
        format!("{}({})", t, self.place(member))
    }

    fn index(&self, member: usize, index: String, ty: Ty) -> String {
        let t = if ty == Ty::Float { "float64" } else { "int64" };
        format!("{}(pbAt({}, {}))", t, self.place(member), index)
    }

    fn aggregate(&self, member: usize, op: AggOp, ty: Ty) -> String {
        let f = match (op, ty) {
            (AggOp::Sum, Ty::Float) => "pbSumF",
            (AggOp::Product, Ty::Float) => "pbProdF",
            (AggOp::Sum, _) => "pbSum",
            (AggOp::Product, _) => "pbProd",
        };
        format!("{}({})", f, self.place(member))
    }

    fn arith(&self, op: ArithOp, a: String, b: String, ty: Ty) -> String {
        match (op, ty) {
            (ArithOp::Add, _) => format!("({} + {})", a, b),
            (ArithOp::Sub, _) => format!("({} - {})", a, b),
            (ArithOp::Mul, _) => format!("({} * {})", a, b),
            (ArithOp::Div, Ty::Float) => format!("pbFDiv({}, {})", a, b),
            (ArithOp::Div, _) => format!("pbDiv({}, {})", a, b),
            (ArithOp::Pow, Ty::Float) => format!("math.Pow({}, {})", a, b),
            (ArithOp::Pow, _) => format!("pbPow({}, {})", a, b),
            (ArithOp::Mod, _) => format!("pbMod({}, {})", a, b),
            (ArithOp::Shl, _) => format!("pbShl({}, {})", a, b),
            (ArithOp::Shr, _) => format!("pbShr({}, {})", a, b),
            (ArithOp::BitAnd, _) => format!("({} & {})", a, b),
            (ArithOp::BitOr, _) => format!("({} | {})", a, b),
            (ArithOp::BitXor, _) => format!("({} ^ {})", a, b),
        }
    }

    fn unary(&self, op: UnaryOp, e: String, _ty: Ty) -> String {
        match op {
            UnaryOp::Neg => format!("(-{})", e),
            UnaryOp::BitNot => format!("(^{})", e),
            UnaryOp::Not => format!("(!{})", e),
        }
    }

    fn guard(&self, cond: String, then: String, other: String, _ty: Ty) -> String {
        format!("pbIf({}, {}, {})", cond, then, other)
    }

    fn call(&self, func: Func, args: Vec<String>, _ty: Ty) -> String {
        match func {
            Func::Sqrt => format!("math.Sqrt({})", args[0]),
            Func::Min => format!("pbMin({}, {})", args[0], args[1]),
            Func::Max => format!("pbMax({}, {})", args[0], args[1]),
        }
    }

    fn len(&self, member: usize) -> String {
        format!("int64(len({}))", self.place(member))
    }

    fn size(&self, from: &str, to: &str) -> String {
        format!("pbSize({}, {})", from, to)
    }

    fn stored(&self, member: usize) -> String {
        format!("int64({})", self.field(self.member(member)))
    }

    fn holds(&self, member: usize, arm: &str) -> String {
        let ValueType::Union(u) = &self.member(member).ty else { unreachable!("holds needs a union") };
        let (_, a) = held_arm(self.packet, member, arm);
        format!("({}.Kind == {})", self.field(self.member(member)), super::packet::arm_kind(u, a))
    }

    fn version(&self) -> String {
        let latest = self.packet.version_bounds().1;
        match self.mode {
            Mode::Decode => format!("pbR.VersionOr({})", latest),
            Mode::Encode => format!("pbW.VersionOr({})", latest),
        }
    }

    fn remaining(&self) -> String {
        "pbR.RemainingBytes()".into()
    }

    fn checksum(&self, algo: Checksum, from: &str, to: &str, hole: Option<(&str, &str)>) -> String {
        let rw = if self.mode == Mode::Encode { "pbW" } else { "pbR" };
        let (hf, ht) = hole.unwrap_or(("0", "0"));
        format!("int64({}.Checksum({}, {}, {}, {}, {}))", rw, algo.id(), from, to, hf, ht)
    }

    fn last(&self, field: Option<&NestedField>, ty: Ty) -> String {
        if let Some(field) = field {
            return read_field("pbLast", field, ty);
        }
        let t = if ty == Ty::Float { "float64" } else { "int64" };
        format!("{}(pbLast)", t)
    }

    fn nested(&self, member: usize, field: &NestedField, ty: Ty) -> String {
        read_field(&self.place(member), field, ty)
    }

    fn param(&self, index: usize) -> String {
        format!("int64({})", self.param_var(index))
    }

    fn convert(&self, e: String, from: Ty, to: Ty) -> String {
        match (from, to) {
            (Ty::Bool, Ty::Int) => format!("pbB2I({})", e),
            (Ty::Bool, Ty::Float) => format!("float64(pbB2I({}))", e),
            (Ty::Int, Ty::Float) => format!("float64({})", e),
            (Ty::Float, Ty::Int) => format!("int64({})", e),
            (Ty::Int, Ty::Bool) => format!("({} != 0)", e),
            (Ty::Float, Ty::Bool) => format!("({} != 0)", e),
            _ => e,
        }
    }
}

/// Convert an int64/float64 expression to a member's storage type. Constant
/// expressions go through pbVal so that Go does not reject overflowing
/// constant conversions at compile time.
pub fn store_value(expr: &TExpr, code: String, ty: &ValueType) -> String {
    let mut deps = Vec::new();
    expr.deps(&mut deps);
    let code = if deps.is_empty() { format!("pbVal({})", code) } else { code };
    match ty {
        ValueType::Int { width, signed } => {
            let st = scalar_type(ty);
            if *width == storage_for(*width) {
                format!("{}({})", st, code)
            } else {
                format!("{}(pbTrunc({}, {}, {}))", st, code, width, signed)
            }
        }
        // Boolean expressions are stored as they are.
        ValueType::Bool => code,
        _ => format!("{}({})", scalar_type(ty), code),
    }
}

/// `e` without parentheses around the whole of it (gofmt drops them after `if`).
pub fn unparen(e: &str) -> &str {
    let Some(inner) = e.strip_prefix('(').and_then(|x| x.strip_suffix(')')) else { return e };
    // Only when the first `(` closes at the very end.
    let mut depth = 0i32;
    for (i, c) in e.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 && i != e.len() - 1 {
                    return e;
                }
            }
            _ => {}
        }
    }
    inner
}
