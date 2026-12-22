//! Renames references to family members and constants (`Name.Member`,
//! `Name.X`, or unqualified inside the block) to their mangled names.

use super::{Renamer, Scope, mangle};
use crate::ast::{
    ArmExpr, ArrayLength, ConstDecl, ConstKind, Constraint, ExprNode, PacketExpr, PacketItem, Span, SubsetPick,
    TypeNode,
};
use crate::errors::Diagnostic;

impl Renamer<'_> {
    fn scope(&self) -> Option<(&str, &Scope)> {
        self.inside.map(|f| (f, &self.families[f]))
    }

    fn packet_name(&mut self, name: &mut String, span: Span) {
        if let Some((fam, member)) = name.split_once('.') {
            match self.families.get(fam) {
                Some(s) if s.members.contains(member) => *name = mangle(fam, member),
                Some(_) => {
                    self.diags.push(Diagnostic::new(format!("family `{}` has no packet `{}`", fam, member), span))
                }
                None => self.diags.push(Diagnostic::new(format!("unknown family `{}` in `{}`", fam, name), span)),
            }
        } else if let Some((fam, s)) = self.scope()
            && s.members.contains(name.as_str())
        {
            *name = mangle(fam, name);
        }
    }

    fn category(&mut self, name: &mut String, span: Span) {
        if let Some((fam, cat)) = name.split_once('.') {
            match self.families.get(fam) {
                Some(s) if s.categories.contains(cat) => *name = mangle(fam, cat),
                Some(_) => {
                    self.diags.push(Diagnostic::new(format!("family `{}` has no category `{}`", fam, cat), span))
                }
                None => self.diags.push(Diagnostic::new(format!("unknown family `{}` in `{}`", fam, name), span)),
            }
        } else if let Some((fam, s)) = self.scope()
            && s.categories.contains(name.as_str())
        {
            *name = mangle(fam, name);
        }
    }

    fn ty(&mut self, t: &mut TypeNode, span: Span) {
        if let TypeNode::Packet(name) = t {
            self.packet_name(name, span);
        }
    }

    pub(super) fn expr(&mut self, e: &mut ExprNode, span: Span) {
        use ExprNode::*;
        match e {
            QualifiedReference(group, name) => {
                if let Some((fam, cat)) = group.split_once('.') {
                    match self.families.get(fam) {
                        Some(s) if s.categories.contains(cat) => *group = mangle(fam, cat),
                        Some(_) => self
                            .diags
                            .push(Diagnostic::new(format!("family `{}` has no category `{}`", fam, cat), span)),
                        None => self.diags.push(Diagnostic::new(format!("unknown family `{}`", fam), span)),
                    }
                } else if let Some(s) = self.families.get(group.as_str()) {
                    if s.singles.contains(name.as_str()) {
                        *e = ValueReference(mangle(group, name), None);
                    } else {
                        self.diags
                            .push(Diagnostic::new(format!("family `{}` has no constant `{}`", group, name), span));
                    }
                } else if let Some((fam, s)) = self.scope()
                    && s.categories.contains(group.as_str())
                {
                    *group = mangle(fam, group);
                }
            }
            ValueReference(name, index) => {
                if let Some(ix) = index {
                    self.expr(ix, span);
                } else if let Some((fam, s)) = self.scope()
                    && s.singles.contains(name.as_str())
                    && !self.locals.contains(name.as_str())
                {
                    *name = mangle(fam, name);
                }
            }
            Call(_, args) => args.iter_mut().for_each(|a| self.expr(a, span)),
            GuardExpression(a, b, c) => {
                self.expr(a, span);
                self.expr(b, span);
                self.expr(c, span);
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
            | BitXor(a, b)
            | Gt(a, b)
            | Gte(a, b)
            | Lt(a, b)
            | Lte(a, b)
            | Equals(a, b)
            | NotEquals(a, b)
            | And(a, b)
            | Or(a, b) => {
                self.expr(a, span);
                self.expr(b, span);
            }
            Neg(a) | BitNot(a) | Not(a) => self.expr(a, span),
            NoExpr
            | UnsignedInteger64Value(_)
            | Float64Value(_)
            | StringValue(_)
            | BytesValue(_)
            | RangeCall(..)
            | AggregateSum(_)
            | AggregateProduct(_)
            | Holds(..)
            | Stored(_) => {}
        }
    }

    fn constraint(&mut self, c: &mut Constraint, span: Span) {
        match c {
            Constraint::Equals(e) => self.expr(e, span),
            Constraint::Range(a, b) => {
                self.expr(a, span);
                self.expr(b, span);
            }
            Constraint::OneOf(list) => list.iter_mut().for_each(|e| self.expr(e, span)),
            Constraint::Versioned(list) => {
                for (e, c) in list {
                    self.expr(e, span);
                    self.constraint(c, span);
                }
            }
        }
    }

    fn array(&mut self, a: &mut Option<ArrayLength>, span: Span) {
        if let Some(ArrayLength::Expr(e)) = a {
            self.expr(e, span);
        }
    }

    pub(super) fn arm(&mut self, arm: &mut ArmExpr) {
        let span = arm.span;
        let by_version = arm.by_version.iter_mut().flat_map(|(_, _, vs)| vs);
        for v in arm.values.iter_mut().flatten().chain(by_version) {
            self.expr(&mut v.lo, span);
            v.hi.iter_mut().for_each(|hi| self.expr(hi, span));
        }
        if let Some((t, a, _)) = &mut arm.ty {
            self.ty(t, span);
            self.array(a, span);
        }
        arm.args.iter_mut().for_each(|a| self.expr(a, span));
    }

    pub(super) fn packet(&mut self, p: &mut PacketExpr) {
        self.locals = p.params.iter().map(|x| x.name.clone()).collect();
        for it in &p.items {
            match it {
                PacketItem::Field(f) => drop(self.locals.insert(f.id.clone())),
                PacketItem::Bitfield(b) => self.locals.extend(b.members.iter().map(|m| m.name.clone())),
                PacketItem::Calculated(c) => drop(self.locals.insert(c.name.clone())),
                PacketItem::Switch(s) => drop(self.locals.insert(s.id.clone())),
                _ => {}
            }
        }
        for it in &mut p.items {
            match it {
                PacketItem::Field(f) => {
                    let span = f.span;
                    self.ty(&mut f.expr, span);
                    self.array(&mut f.array, span);
                    if let Some((c, s)) = &mut f.category {
                        self.category(c, *s);
                    }
                    for e in [&mut f.derive, &mut f.placeholder, &mut f.until].into_iter().flatten() {
                        self.expr(e, span);
                    }
                    if let Some(w) = &mut f.window {
                        self.expr(&mut w.size, span);
                    }
                    f.args.iter_mut().for_each(|a| self.expr(a, span));
                    if let Some(at) = &mut f.at {
                        self.expr(&mut at.offset, span);
                    }
                    if let Some(c) = &mut f.rules.constraint {
                        self.constraint(c, span);
                    }
                }
                PacketItem::Bitfield(b) => {
                    for m in &mut b.members {
                        if let Some((c, s)) = &mut m.category {
                            self.category(c, *s);
                        }
                        if let Some(c) = &mut m.rules.constraint {
                            self.constraint(c, m.span);
                        }
                    }
                }
                PacketItem::Calculated(c) => self.expr(&mut c.expr, c.span),
                PacketItem::Assert(a) => self.expr(&mut a.expr, a.span),
                PacketItem::Switch(s) => {
                    self.expr(&mut s.selector, s.span);
                    s.arms.iter_mut().for_each(|a| self.arm(a));
                    if let Some(w) = &mut s.window {
                        self.expr(&mut w.size, s.span);
                    }
                }
                PacketItem::Override(o) => {
                    for e in [&mut o.derive, &mut o.placeholder].into_iter().flatten() {
                        self.expr(e, o.span);
                    }
                    if let Some(c) = &mut o.rules.constraint {
                        self.constraint(c, o.span);
                    }
                }
                PacketItem::Align(..) => {}
            }
        }
        self.locals.clear();
    }

    pub(super) fn constant(&mut self, c: &mut ConstDecl) {
        match &mut c.kind {
            ConstKind::Single(item) => self.expr(&mut item.value, item.span),
            ConstKind::Group(items) => items.iter_mut().for_each(|i| self.expr(&mut i.value, i.span)),
            ConstKind::Subset { parent, pick } => {
                self.category(parent, c.span);
                if let SubsetPick::Range(lo, hi) = pick {
                    self.expr(lo, c.span);
                    self.expr(hi, c.span);
                }
            }
        }
    }
}
