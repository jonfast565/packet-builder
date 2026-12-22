//! Type-checking of source expressions into [`TExpr`].

use super::context::Ctx;
use super::types::field_value_type;
use crate::ast::{ExprNode, FieldRange, PacketItem, Span};
use crate::errors::Diagnostic;
use crate::ir::expr::{
    AggOp, ArithOp, Checksum, CmpOp, Func, LogicOp, Mark, NestedField, TExpr, Ty, UnaryOp, coerce, numeric_join,
};
use crate::ir::model::ValueType;

impl<'a> Ctx<'a> {
    pub fn check_expr(&mut self, e: &ExprNode, span: Span) -> Option<TExpr> {
        match self.typecheck(e) {
            Ok(t) => Some(t),
            Err(msg) => {
                self.diags.push(Diagnostic::new(msg, span));
                None
            }
        }
    }

    fn lookup(&self, name: &str) -> Result<usize, String> {
        self.names.get(name).copied().ok_or_else(|| {
            if self.consts.category(name).is_some() {
                format!("`{}` is a category of constants; name one of them, as in `{}.member`", name, name)
            } else if self.packet.name.is_empty() {
                format!("unknown constant `{}` (a constant may only use constants declared before it)", name)
            } else {
                format!("unknown field `{}` in packet `{}`", name, self.packet.name)
            }
        })
    }

    fn scalar_ty(&self, vt: &ValueType, name: &str) -> Result<Ty, String> {
        match vt {
            ValueType::Int { .. } => Ok(Ty::Int),
            ValueType::Float { .. } => Ok(Ty::Float),
            ValueType::Bool => Ok(Ty::Bool),
            ValueType::Mac => Err(format!("`{}` is a mac address and cannot be used in an expression", name)),
            ValueType::Packet(_) => Err(format!("`{}` is a nested packet and cannot be used in an expression", name)),
            ValueType::Str => Err(format!("`{}` is a string and cannot be used in an expression", name)),
            ValueType::Union(_) => Err(format!("`{}` is a union and cannot be used in an expression", name)),
        }
    }

    fn typecheck(&self, e: &ExprNode) -> Result<TExpr, String> {
        use ExprNode::*;
        Ok(match e {
            NoExpr => return Err("empty expression".into()),
            UnsignedInteger64Value(v) => TExpr::IntLit(*v as i64),
            Float64Value(v) => TExpr::FloatLit(*v),
            StringValue(_) => return Err("string literals are not supported in expressions".into()),
            BytesValue(_) => {
                return Err("byte strings (`x\"...\"`) are only allowed in `==` checks on byte buffers".into());
            }
            ValueReference(name, None) if name == "last" && self.last.is_some() => match &self.last {
                Some(ValueType::Int { .. }) => TExpr::Last { field: None, ty: Ty::Int },
                Some(ValueType::Float { .. }) => TExpr::Last { field: None, ty: Ty::Float },
                Some(ValueType::Packet(n)) => {
                    return Err(format!("`last` is a `{}`; name one of its fields, as in `last.kind`", n));
                }
                _ => return Err("`last` cannot be used in an expression here".into()),
            },
            QualifiedReference(group, field) if group == "last" && self.last.is_some() => {
                let Some(ValueType::Packet(n)) = &self.last else {
                    return Err("`last` is not a packet, so it has no fields".into());
                };
                let sig = self.sigs.get(n).ok_or_else(|| format!("unknown packet `{}`", n))?;
                let mty =
                    sig.fields.get(field).ok_or_else(|| format!("`{}` has no single-valued field `{}`", n, field))?;
                let ty = self.scalar_ty(mty, field)?;
                let of = NestedField { packet: n.clone(), name: field.clone(), ty: mty.clone() };
                TExpr::Last { field: Some(of), ty }
            }
            ValueReference(name, None) if name == super::versions::BUILTIN => TExpr::Version,
            // `version` is the protocol version, unless a field or parameter
            // has that name.
            ValueReference(name, None)
                if name == super::versions::VERSION
                    && self.consts.latest.is_some()
                    && !self.names.contains_key(name)
                    && self.param(name).is_none() =>
            {
                TExpr::Version
            }
            ValueReference(name, None) if !self.names.contains_key(name) && self.param(name).is_some() => {
                self.param(name).expect("checked")
            }
            ValueReference(name, None) if !self.names.contains_key(name) && self.consts.single(name).is_some() => {
                self.consts.value_expr(self.consts.single(name).expect("checked"))
            }
            // A field of a nested packet; a category of that name wins.
            QualifiedReference(group, name)
                if self.consts.category(group).is_none() && self.names.contains_key(group) =>
            {
                self.nested_field(group, name)?
            }
            QualifiedReference(group, name) => self.consts.value_expr(self.consts.member(group, name)?),
            Holds(name, arm) => {
                let member = self.lookup(name)?;
                if !matches!(self.members[member].ty, ValueType::Union(_)) {
                    return Err(format!("`{}` is not a union", name));
                }
                TExpr::Holds { member, arm: arm.clone() }
            }
            Stored(name) => TExpr::Stored { member: self.lookup(name)? },
            ValueReference(name, None) if name == "remaining" && !self.names.contains_key(name) => {
                if !self.allow_remaining {
                    return Err(
                        "`remaining` can only be used in a calculated field (`calc n uint32 = remaining`)".into()
                    );
                }
                TExpr::Remaining
            }
            ValueReference(name, index) => {
                let idx = self.lookup(name)?;
                let m = &self.members[idx];
                let ty = self.scalar_ty(&m.ty, name)?;
                let is_array = self.is_array(idx);
                match index {
                    None => {
                        if is_array {
                            return Err(format!(
                                "`{}` is an array; index it (`{}[i]`) or use `sumof {}`",
                                name, name, name
                            ));
                        }
                        TExpr::Ref { member: idx, ty }
                    }
                    Some(ix) => {
                        if !is_array {
                            return Err(format!("`{}` is not an array and cannot be indexed", name));
                        }
                        let ix = coerce(self.typecheck(ix)?, Ty::Int);
                        TExpr::Index { member: idx, index: Box::new(ix), ty }
                    }
                }
            }
            AggregateSum(name) | AggregateProduct(name) => {
                let idx = self.lookup(name)?;
                if !self.is_array(idx) {
                    return Err(format!("`{}` is not an array", name));
                }
                let ty = self.scalar_ty(&self.members[idx].ty, name)?;
                let op = if matches!(e, AggregateSum(_)) { AggOp::Sum } else { AggOp::Product };
                TExpr::Aggregate { member: idx, op, ty }
            }
            Call(fname, args) => {
                let args = args.iter().map(|a| self.typecheck(a)).collect::<Result<Vec<_>, _>>()?;
                match fname.as_str() {
                    "sqrt" => {
                        if args.len() != 1 {
                            return Err("sqrt takes exactly one argument".into());
                        }
                        let a = coerce(args.into_iter().next().unwrap(), Ty::Float);
                        TExpr::Call { func: Func::Sqrt, args: vec![a], ty: Ty::Float }
                    }
                    "min" | "max" => {
                        if args.len() != 2 {
                            return Err(format!("{} takes exactly two arguments", fname));
                        }
                        let mut it = args.into_iter();
                        let (a, b) = (it.next().unwrap(), it.next().unwrap());
                        let ty = numeric_join(a.ty(), b.ty());
                        let func = if fname == "min" { Func::Min } else { Func::Max };
                        TExpr::Call { func, args: vec![coerce(a, ty), coerce(b, ty)], ty }
                    }
                    other => return Err(format!("unknown function `{}`", other)),
                }
            }
            RangeCall(name, range) => self.range_call(name, range)?,
            GuardExpression(c, t, o) => {
                let cond = coerce(self.typecheck(c)?, Ty::Bool);
                let (t, o) = (self.typecheck(t)?, self.typecheck(o)?);
                let ty = if t.ty() == Ty::Bool && o.ty() == Ty::Bool { Ty::Bool } else { numeric_join(t.ty(), o.ty()) };
                TExpr::Guard { cond: Box::new(cond), then: Box::new(coerce(t, ty)), other: Box::new(coerce(o, ty)), ty }
            }
            Plus(a, b)
            | Minus(a, b)
            | Mult(a, b)
            | Div(a, b)
            | Pow(a, b)
            | Mod(a, b)
            | Shl(a, b)
            | Shr(a, b)
            | BitAnd(a, b)
            | BitOr(a, b)
            | BitXor(a, b) => {
                let (a, b) = (self.typecheck(a)?, self.typecheck(b)?);
                let ty = numeric_join(a.ty(), b.ty());
                let op = match e {
                    Plus(..) => ArithOp::Add,
                    Minus(..) => ArithOp::Sub,
                    Mult(..) => ArithOp::Mul,
                    Div(..) => ArithOp::Div,
                    Pow(..) => ArithOp::Pow,
                    Mod(..) => ArithOp::Mod,
                    Shl(..) => ArithOp::Shl,
                    Shr(..) => ArithOp::Shr,
                    BitAnd(..) => ArithOp::BitAnd,
                    BitOr(..) => ArithOp::BitOr,
                    _ => ArithOp::BitXor,
                };
                if op.int_only() && ty == Ty::Float {
                    return Err(format!("`{}` needs integer operands", arith_symbol(op)));
                }
                TExpr::Arith { op, a: Box::new(coerce(a, ty)), b: Box::new(coerce(b, ty)), ty }
            }
            Neg(a) | BitNot(a) => {
                let a = self.typecheck(a)?;
                let ty = numeric_join(a.ty(), Ty::Int);
                let op = if matches!(e, Neg(_)) { UnaryOp::Neg } else { UnaryOp::BitNot };
                if op == UnaryOp::BitNot && ty == Ty::Float {
                    return Err("`~` needs an integer operand".into());
                }
                TExpr::Unary { op, e: Box::new(coerce(a, ty)), ty }
            }
            Not(a) => {
                TExpr::Unary { op: UnaryOp::Not, e: Box::new(coerce(self.typecheck(a)?, Ty::Bool)), ty: Ty::Bool }
            }
            Gt(a, b) | Gte(a, b) | Lt(a, b) | Lte(a, b) | Equals(a, b) | NotEquals(a, b) => {
                let (a, b) = (self.typecheck(a)?, self.typecheck(b)?);
                let ty = numeric_join(a.ty(), b.ty());
                let op = match e {
                    Gt(..) => CmpOp::Gt,
                    Gte(..) => CmpOp::Gte,
                    Lt(..) => CmpOp::Lt,
                    Lte(..) => CmpOp::Lte,
                    Equals(..) => CmpOp::Eq,
                    _ => CmpOp::Ne,
                };
                TExpr::Cmp { op, a: Box::new(coerce(a, ty)), b: Box::new(coerce(b, ty)) }
            }
            And(a, b) | Or(a, b) => {
                let a = coerce(self.typecheck(a)?, Ty::Bool);
                let b = coerce(self.typecheck(b)?, Ty::Bool);
                let op = if matches!(e, And(..)) { LogicOp::And } else { LogicOp::Or };
                TExpr::Logic { op, a: Box::new(a), b: Box::new(b) }
            }
        })
    }

    /// `h.length`: a number in nested packet `h`, which is decoded in place
    /// before the expression is evaluated.
    fn nested_field(&self, name: &str, field: &str) -> Result<TExpr, String> {
        let member = self.lookup(name)?;
        let ValueType::Packet(packet) = &self.members[member].ty else {
            return Err(format!("`{}` is not a nested packet, so `{}.{}` means nothing", name, name, field));
        };
        if self.is_array(member) {
            return Err(format!("`{}` is an array; `{}.{}` needs a single nested packet", name, name, field));
        }
        let elsewhere = |it: &PacketItem| matches!(it, PacketItem::Field(f) if f.id == name && f.at.is_some());
        if self.packet.items.iter().any(elsewhere) {
            return Err(format!("`{}` is stored elsewhere (`at`), so `{}.{}` cannot be used", name, name, field));
        }
        if super::params::holds(self.sigs, packet, &self.packet.name) {
            return Err(format!("`{}` can hold this packet again, so `{}.{}` cannot be used", name, name, field));
        }
        let sig = self.sigs.get(packet).ok_or_else(|| format!("unknown packet `{}`", packet))?;
        let ty = sig.fields.get(field).ok_or_else(|| format!("`{}` has no single-valued field `{}`", packet, field))?;
        if sig.computed.contains(field) {
            return Err(format!(
                "`{}.{}` is derived or calculated, so its value is not known yet when `{}` is encoded",
                packet, field, self.packet.name
            ));
        }
        let of = NestedField { packet: packet.clone(), name: field.to_string(), ty: ty.clone() };
        Ok(TExpr::Nested { member, ty: self.scalar_ty(ty, field)?, field: of })
    }

    /// `len(x)`, `sizeof(...)`, `offsetof(f)` and checksums.
    fn range_call(&self, name: &str, range: &FieldRange) -> Result<TExpr, String> {
        if name == "len" {
            let FieldRange::Fields(field, None) = range else {
                return Err("len takes one field: `len(items)`".into());
            };
            let idx = self.lookup(field)?;
            let m = &self.members[idx];
            if !self.is_array(idx) && m.ty != ValueType::Str {
                return Err(format!("`{}` is not an array or a string, so it has no length", field));
            }
            return Ok(TExpr::Len { member: idx });
        }
        let algo = Checksum::from_name(name);
        if algo.is_none() && name != "sizeof" && name != "offsetof" {
            return Err(format!("unknown function `{}`", name));
        }
        if !self.allow_wire {
            return Err(format!(
                "`{}` depends on the encoded bytes, so it can only be used to derive a field (`name uint16 = {}(...)`)",
                name, name
            ));
        }
        // A field declared again for other versions is somewhere else in
        // each: one expression per version.
        if let (Some(latest), FieldRange::Fields(a, b)) = (self.consts.latest, range) {
            let (a_items, b_items) = (self.wire_items(a), b.as_ref().map(|b| self.wire_items(b)).unwrap_or_default());
            if a_items.len() > 1 || b_items.len() > 1 {
                return self.range_call_per_version(name, algo, a, b.as_deref(), &a_items, &b_items, latest);
            }
        }
        let (from, to) = match range {
            FieldRange::Whole => (Mark::PacketStart, Mark::PacketEnd),
            FieldRange::Fields(a, b) => {
                let first = self.wire_item(a)?;
                let last = match b {
                    Some(b) => self.wire_item(b)?,
                    None => first,
                };
                if last < first {
                    return Err(format!(
                        "`{}` comes after `{}`; write the range in wire order",
                        a,
                        b.as_deref().unwrap_or("")
                    ));
                }
                (Mark::Before(first), Mark::After(last))
            }
        };
        Ok(match (name, algo) {
            ("offsetof", _) => match range {
                FieldRange::Fields(_, None) => TExpr::Size { from: Mark::PacketStart, to: from },
                _ => return Err("offsetof takes one field: `offsetof(payload)`".into()),
            },
            ("sizeof", _) => TExpr::Size { from, to },
            (_, Some(algo)) => TExpr::Checksum { algo, from, to, hole: None },
            _ => unreachable!("checked above"),
        })
    }

    /// `sizeof`, `offsetof` or a checksum over a field declared again for
    /// other versions: for each version, the declarations it has.
    #[allow(clippy::too_many_arguments)]
    fn range_call_per_version(
        &self,
        name: &str,
        algo: Option<Checksum>,
        a: &str,
        b: Option<&str>,
        a_items: &[(usize, (u32, u32))],
        b_items: &[(usize, (u32, u32))],
        latest: u32,
    ) -> Result<TExpr, String> {
        let at = |items: &[(usize, (u32, u32))], v: u32| {
            items.iter().find(|(_, (f, t))| *f <= v && v <= *t).map(|(i, _)| *i)
        };
        let mut segs: Vec<(super::versions::VRange, TExpr)> = Vec::new();
        for v in 1..=latest {
            let first = at(a_items, v);
            let last = match b {
                Some(_) => at(b_items, v),
                None => first,
            };
            let e = match (first, last) {
                (Some(f), Some(l)) => {
                    if l < f {
                        return Err(format!(
                            "`{}` comes after `{}`; write the range in wire order",
                            a,
                            b.unwrap_or("")
                        ));
                    }
                    let (from, to) = (Mark::Before(f), Mark::After(l));
                    match (name, algo) {
                        ("offsetof", _) if b.is_none() => TExpr::Size { from: Mark::PacketStart, to: from },
                        ("offsetof", _) => return Err("offsetof takes one field: `offsetof(payload)`".into()),
                        ("sizeof", _) => TExpr::Size { from, to },
                        (_, Some(algo)) => TExpr::Checksum { algo, from, to, hole: None },
                        _ => unreachable!("checked by range_call"),
                    }
                }
                // A single field version `v` lacks takes no bytes.
                (None, None) if b.is_none() && name == "sizeof" => TExpr::IntLit(0),
                _ => {
                    let missing = if first.is_none() { a } else { b.unwrap_or(a) };
                    return Err(format!(
                        "`{}` does not exist in version {}, so `{}` cannot reach it",
                        missing, v, name
                    ));
                }
            };
            match segs.last_mut() {
                Some((r, last)) if *last == e => r.to = v,
                _ => segs.push((super::versions::VRange { from: v, to: v }, e)),
            }
        }
        let (last, rest) = segs.split_last().expect("at least one version");
        Ok(rest.iter().rev().fold(last.1.clone(), |other, (r, e)| TExpr::Guard {
            cond: Box::new(super::versions::version_test(*r, latest)),
            then: Box::new(e.clone()),
            other: Box::new(other),
            ty: Ty::Int,
        }))
    }

    /// Every declaration of a field on the wire, with the versions it is in.
    fn wire_items(&self, name: &str) -> Vec<(usize, (u32, u32))> {
        let latest = self.consts.latest.unwrap_or(1);
        self.packet
            .items
            .iter()
            .enumerate()
            .filter(|(_, it)| match it {
                PacketItem::Field(f) => f.id == name && name != "_",
                PacketItem::Bitfield(b) => b.id == name,
                PacketItem::Switch(sw) => sw.id == name,
                _ => false,
            })
            .map(|(i, _)| {
                let r = self.packet.versions.get(i).copied().flatten();
                (i, r.map(|r| (r.from.unwrap_or(1), r.to.unwrap_or(latest))).unwrap_or((1, latest)))
            })
            .collect()
    }

    /// The source item of a field that is on the wire (marks refer to items
    /// until the layout pass maps them to steps).
    fn wire_item(&self, name: &str) -> Result<usize, String> {
        self.packet
            .items
            .iter()
            .position(|it| match it {
                PacketItem::Field(f) => f.id == name && name != "_",
                PacketItem::Bitfield(b) => b.id == name,
                PacketItem::Switch(sw) => sw.id == name,
                _ => false,
            })
            .ok_or_else(|| {
                if self.names.contains_key(name) {
                    format!("`{}` is not a field on the wire (a bitfield member or a calculated field)", name)
                } else {
                    format!("unknown field `{}` in packet `{}`", name, self.packet.name)
                }
            })
    }

    /// Arrays are known after pass 2; before that, look at the source.
    pub fn is_array(&self, idx: usize) -> bool {
        if self.members[idx].array.is_some() {
            return true;
        }
        let name = &self.members[idx].name;
        self.packet.items.iter().any(
            |it| matches!(it, PacketItem::Field(f) if &f.id == name && f.array.is_some() && field_value_type(f) != ValueType::Str),
        )
    }
}

fn arith_symbol(op: ArithOp) -> &'static str {
    match op {
        ArithOp::Add => "+",
        ArithOp::Sub => "-",
        ArithOp::Mul => "*",
        ArithOp::Div => "/",
        ArithOp::Pow => "^",
        ArithOp::Mod => "%",
        ArithOp::Shl => "<<",
        ArithOp::Shr => ">>",
        ArithOp::BitAnd => "&",
        ArithOp::BitOr => "|",
        ArithOp::BitXor => "xor",
    }
}
