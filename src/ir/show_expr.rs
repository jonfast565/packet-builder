//! Expressions written back as description-language text, for reports
//! (`layout`, `doc`, `diff`). The text names members, parameters and fields
//! instead of holding their indices, so two modules' expressions can be
//! compared by it.

use super::expr::{AggOp, ArithOp, CmpOp, Func, LogicOp, Mark, TExpr, UnaryOp};
use super::model::{Packet, Step};

/// How tightly an operator binds, loosest first (see the README).
mod prec {
    pub const GUARD: u8 = 0;
    pub const OR: u8 = 1;
    pub const AND: u8 = 2;
    pub const NOT: u8 = 3;
    pub const CMP: u8 = 4;
    pub const UNARY: u8 = 11;
    pub const POW: u8 = 12;
    pub const PRIMARY: u8 = 13;
}

fn arith(op: ArithOp) -> (&'static str, u8) {
    match op {
        ArithOp::BitOr => ("|", 5),
        ArithOp::BitXor => ("xor", 6),
        ArithOp::BitAnd => ("&", 7),
        ArithOp::Shl => ("<<", 8),
        ArithOp::Shr => (">>", 8),
        ArithOp::Add => ("+", 9),
        ArithOp::Sub => ("-", 9),
        ArithOp::Mul => ("*", 10),
        ArithOp::Div => ("/", 10),
        ArithOp::Mod => ("%", 10),
        ArithOp::Pow => ("^", prec::POW),
    }
}

fn cmp(op: CmpOp) -> &'static str {
    match op {
        CmpOp::Gt => ">",
        CmpOp::Gte => ">=",
        CmpOp::Lt => "<",
        CmpOp::Lte => "<=",
        CmpOp::Eq => "==",
        CmpOp::Ne => "!=",
    }
}

/// `x == 1 or x == 2 or ...`: the member compared and the values, when `e`
/// is such a chain.
fn one_of(e: &TExpr) -> Option<(&TExpr, Vec<i64>)> {
    match e {
        TExpr::Logic { op: LogicOp::Or, a, b } => {
            let ((x, mut vals), (y, more)) = (one_of(a)?, one_of(b)?);
            vals.extend(more);
            (x == y).then_some((x, vals))
        }
        TExpr::Cmp { op: CmpOp::Eq, a, b } => match (a.as_ref(), b.as_ref()) {
            (TExpr::Ref { .. }, TExpr::IntLit(v)) => Some((a, vec![*v])),
            _ => None,
        },
        _ => None,
    }
}

impl Packet {
    /// `e`, an expression of this packet, as description-language text.
    pub fn show(&self, e: &TExpr) -> String {
        self.shown(e).0
    }

    /// The field step `i` is about: its own, or for the ends of a window or
    /// gate, the field inside.
    pub fn step_name(&self, i: usize) -> &str {
        match self.steps.get(i) {
            Some(Step::Field { member: Some(m), .. } | Step::Switch { member: m, .. } | Step::At { member: m, .. }) => {
                &self.members[*m].name
            }
            Some(Step::Bitfield { name, .. }) => name,
            Some(Step::OpenWindow { .. } | Step::OpenGate { .. }) => self.step_name(i + 1),
            Some(Step::CloseWindow { open, .. } | Step::CloseGate { open }) => self.step_name(open + 1),
            _ => "_",
        }
    }

    fn range(&self, from: Mark, to: Mark) -> String {
        let name = |m: Mark| match m {
            Mark::PacketStart => "start",
            Mark::PacketEnd => "end",
            Mark::Before(i) | Mark::After(i) => self.step_name(i),
        };
        match (from, to) {
            (Mark::PacketStart, Mark::PacketEnd) => "self".into(),
            (a, b) if name(a) == name(b) => name(a).into(),
            (a, b) => format!("{}..{}", name(a), name(b)),
        }
    }

    /// `e` in parentheses unless it binds at least as tightly as `least`.
    fn within(&self, e: &TExpr, least: u8) -> String {
        let (text, p) = self.shown(e);
        if p < least { format!("({})", text) } else { text }
    }

    fn shown(&self, e: &TExpr) -> (String, u8) {
        let name = |m: &usize| self.members[*m].name.as_str();
        let text = match e {
            TExpr::IntLit(v) => return (v.to_string(), if *v < 0 { prec::UNARY } else { prec::PRIMARY }),
            TExpr::FloatLit(v) => return (format!("{:?}", v), if *v < 0.0 { prec::UNARY } else { prec::PRIMARY }),
            TExpr::Ref { member, .. } | TExpr::Stored { member } => name(member).to_string(),
            TExpr::Index { member, index, .. } => format!("{}[{}]", name(member), self.show(index)),
            TExpr::Aggregate { member, op, .. } => {
                let f = if *op == AggOp::Sum { "sumof" } else { "productof" };
                format!("{} {}", f, name(member))
            }
            TExpr::Arith { op, a, b, .. } => {
                let (sym, p) = arith(*op);
                // `^` takes a primary on both sides; the others group left.
                let left = if *op == ArithOp::Pow { p + 1 } else { p };
                return (format!("{} {} {}", self.within(a, left), sym, self.within(b, p + 1)), p);
            }
            TExpr::Cmp { op, a, b } => {
                let side = |e| self.within(e, prec::CMP + 1);
                return (format!("{} {} {}", side(a), cmp(*op), side(b)), prec::CMP);
            }
            TExpr::Logic { op, a, b } => {
                if let Some((x, vals)) = one_of(e) {
                    let vals: Vec<String> = vals.iter().map(|v| v.to_string()).collect();
                    return (format!("{} in {{{}}}", self.show(x), vals.join(", ")), prec::CMP);
                }
                let (sym, p) = if *op == LogicOp::And { ("and", prec::AND) } else { ("or", prec::OR) };
                return (format!("{} {} {}", self.within(a, p), sym, self.within(b, p + 1)), p);
            }
            TExpr::Guard { cond, then, other, .. } => {
                let text = format!("when {} then {} otherwise {}", self.show(cond), self.show(then), self.show(other));
                return (text, prec::GUARD);
            }
            TExpr::Call { func, args, .. } => {
                let f = match func {
                    Func::Sqrt => "sqrt",
                    Func::Min => "min",
                    Func::Max => "max",
                };
                let args: Vec<String> = args.iter().map(|a| self.show(a)).collect();
                format!("{}({})", f, args.join(", "))
            }
            // Conversions are implied by the operand types.
            TExpr::Convert { e, .. } => return self.shown(e),
            TExpr::Unary { op, e, .. } => {
                return match op {
                    UnaryOp::Neg => (format!("-{}", self.within(e, prec::POW)), prec::UNARY),
                    UnaryOp::BitNot => (format!("~{}", self.within(e, prec::UNARY)), prec::UNARY),
                    UnaryOp::Not => (format!("not {}", self.within(e, prec::NOT)), prec::NOT),
                };
            }
            TExpr::Len { member } => format!("len({})", name(member)),
            TExpr::Size { from: Mark::PacketStart, to: Mark::Before(i) } => format!("offsetof({})", self.step_name(*i)),
            TExpr::Size { from, to } => format!("sizeof({})", self.range(*from, *to)),
            TExpr::Checksum { algo, from, to, .. } => format!("{}({})", algo.name(), self.range(*from, *to)),
            TExpr::Last { field: Some(f), .. } => format!("last.{}", f.name),
            TExpr::Nested { member, field, .. } => format!("{}.{}", name(member), field.name),
            TExpr::Last { field: None, .. } => "last".into(),
            TExpr::Remaining => "remaining".into(),
            TExpr::Version => "version".into(),
            TExpr::Holds { member, arm } => format!("{} holds {}", name(member), arm),
            TExpr::Param { index } => self.params[*index].name.clone(),
        };
        (text, prec::PRIMARY)
    }
}
