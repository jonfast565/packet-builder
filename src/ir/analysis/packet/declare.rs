//! Passes 1–3: declare the members, resolve array counts, type-check
//! calculated fields and assertions.

use super::PacketBuilder;
use crate::ast::{ExprNode, PacketItem, TypeNode};
use crate::errors::Diagnostic;
use crate::ir::analysis::types::{field_value_type, value_type};
use crate::ir::analysis::versions::VERSION;
use crate::ir::expr::{TExpr, Ty, coerce};
use crate::ir::model::{Assertion, Count, MemberKind, ValueType};

impl<'a> PacketBuilder<'a> {
    /// Pass 1: declare every member so expressions can refer to any of them.
    pub(super) fn declare_members(&mut self) {
        let ctx = &mut self.ctx;
        let versioned = ctx.consts.latest.is_some();
        for (i, item) in self.p.items.iter().enumerate() {
            // A re-declaration for other versions (`@3 count uint32`).
            let gated = versioned && self.p.versions.get(i).is_some_and(Option::is_some);
            match item {
                PacketItem::Field(f) if gated && ctx.names.contains_key(&f.id) => {
                    let ty = field_value_type(f);
                    if f.array.is_some() && ctx.members[ctx.names[&f.id]].ty != ty {
                        ctx.diags.push(Diagnostic::new(
                            format!("the elements of `{}` cannot change type between versions (its length can)", f.id),
                            f.span,
                        ));
                        continue;
                    }
                    ctx.redeclare(&f.id, ty, f.span);
                    continue;
                }
                PacketItem::Switch(sw) if gated && ctx.names.contains_key(&sw.id) => continue,
                PacketItem::Bitfield(b) if gated => {
                    for m in b.members.iter().filter(|m| m.name != "_") {
                        let ty = m.value_type();
                        if let Some(&idx) = ctx.names.get(&m.name) {
                            if ctx.members[idx].ty.storage_bits() != ty.storage_bits() {
                                ctx.diags.push(Diagnostic::new(
                                    format!(
                                        "`{}` may move within its bitfield between versions, but not change its storage size",
                                        m.name
                                    ),
                                    m.span,
                                ));
                                continue;
                            }
                            ctx.redeclare(&m.name, ty, m.span);
                        } else {
                            ctx.declare(&m.name, ty, MemberKind::BitfieldPart, m.span);
                            ctx.tag(&m.name, &m.category);
                            ctx.scale(&m.name, &m.scale, false);
                            ctx.rules(&m.name, &m.rules, false, false, m.span);
                        }
                    }
                    continue;
                }
                _ => {}
            }
            match item {
                PacketItem::Field(f) => {
                    if f.id == "_" {
                        ctx.rules("_", &f.rules, false, false, f.span);
                        continue;
                    }
                    // `ver uint8 = version` carries the version in-band (unless
                    // `version` names a field or parameter of this packet).
                    let shadowed = ctx.params.iter().any(|x| x.name == VERSION)
                        || self.p.items.iter().any(|it| matches!(it, PacketItem::Field(g) if g.id == VERSION));
                    if versioned
                        && !shadowed
                        && matches!(&f.derive, Some(ExprNode::ValueReference(n, None)) if n == VERSION)
                    {
                        self.version_member = Some(ctx.members.len());
                    }
                    if f.expr == TypeNode::Bool && (f.array.is_some() || f.derive.is_some()) {
                        let what = if f.array.is_some() { "an array" } else { "derived (`= expr`)" };
                        ctx.diags.push(
                            Diagnostic::new(format!("bool field `{}` cannot be {}", f.id, what), f.span)
                                .with_note("use `uint8` here, or a `calc` field for a computed flag"),
                        );
                    }
                    ctx.declare(&f.id, field_value_type(f), MemberKind::Stored, f.span);
                    ctx.tag(&f.id, &f.category);
                    ctx.scale(&f.id, &f.scale, f.array.is_some());
                    ctx.rules(&f.id, &f.rules, f.array.is_some(), f.derive.is_some(), f.span);
                    ctx.text_encoding(f);
                }
                PacketItem::Bitfield(b) => {
                    for m in &b.members {
                        if m.name == "_" {
                            ctx.rules("_", &m.rules, false, false, m.span);
                            continue;
                        }
                        ctx.declare(&m.name, m.value_type(), MemberKind::BitfieldPart, m.span);
                        ctx.tag(&m.name, &m.category);
                        ctx.scale(&m.name, &m.scale, false);
                        ctx.rules(&m.name, &m.rules, false, false, m.span);
                    }
                }
                PacketItem::Calculated(c) => {
                    let ty = match &c.data_type {
                        TypeNode::MacAddress
                        | TypeNode::Bytes
                        | TypeNode::Packet(_)
                        | TypeNode::Str
                        | TypeNode::CStr
                        | TypeNode::PrefixedStr { .. } => {
                            ctx.diags.push(Diagnostic::new(
                                format!("calculated field `{}` must have a numeric type", c.name),
                                c.span,
                            ));
                            ValueType::Int { width: 64, signed: true }
                        }
                        t => value_type(t),
                    };
                    ctx.declare(&c.name, ty, MemberKind::Calculated(TExpr::IntLit(0)), c.span);
                }
                PacketItem::Switch(sw) => {
                    let name = format!("{}{}", self.p.name, pascal(&sw.id));
                    ctx.declare(&sw.id, ValueType::Union(name), MemberKind::Stored, sw.span);
                }
                PacketItem::Align(..) | PacketItem::Assert(_) | PacketItem::Override(_) => {}
            }
        }
        ctx.check_param_names();
    }

    /// Pass 2: array counts (need the full name table).
    pub(super) fn resolve_counts(&mut self) {
        let ctx = &mut self.ctx;
        for item in &self.p.items {
            if let PacketItem::Field(f) = item {
                let count = ctx.field_count(f);
                if let Some(&idx) = ctx.names.get(&f.id)
                    && f.id != "_"
                    && field_value_type(f) != ValueType::Str
                    && ctx.members[idx].array.is_none()
                {
                    ctx.members[idx].array = count.clone();
                }
                // A fixed-size buffer must be as long as its magic sequence.
                if let (Some(&idx), Some(Count::Expr(e))) = (ctx.names.get(&f.id), &count)
                    && let (Some(n), Some(magic)) = (e.const_int(), ctx.members[idx].magic_bytes())
                    && n != magic.len() as i64
                {
                    let msg = format!("`{}` holds {} byte(s), but its magic sequence has {}", f.id, n, magic.len());
                    ctx.diags.push(Diagnostic::new(msg, f.span));
                }
                self.field_counts.push(count);
            }
        }
    }

    /// Pass 3: calculated field expressions and assertions.
    pub(super) fn resolve_calcs(&mut self) {
        let ctx = &mut self.ctx;
        for item in &self.p.items {
            if let PacketItem::Assert(a) = item
                && let Some(t) = ctx.check_expr(&a.expr, a.span)
            {
                let message = a.message.clone().unwrap_or_else(|| format!("assertion failed: {}", a.source));
                self.asserts.push((Assertion { cond: coerce(t, Ty::Bool), message }, a.span));
                self.asserts_scheduled.push(false);
            }
            ctx.allow_remaining = matches!(item, PacketItem::Calculated(_));
            if let PacketItem::Calculated(c) = item
                && let Some(t) = ctx.check_expr(&c.expr, c.span)
            {
                let idx = ctx.names[&c.name];
                let target = match ctx.members[idx].ty {
                    ValueType::Float { .. } => Ty::Float,
                    ValueType::Bool => Ty::Bool,
                    _ => Ty::Int,
                };
                ctx.members[idx].kind = MemberKind::Calculated(coerce(t, target));
            }
        }
        ctx.allow_remaining = false;
    }
}

/// `snake_case` → `PascalCase` for union type names.
fn pascal(name: &str) -> String {
    name.split('_').filter(|w| !w.is_empty()).map(|w| w[..1].to_uppercase() + &w[1..]).collect()
}
