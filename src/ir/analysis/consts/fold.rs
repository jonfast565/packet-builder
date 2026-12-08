//! Folding `const` declarations into values: types, named ranges and
//! versioned constants.

use std::collections::HashMap;

use super::{ConstTable, value_label};
use crate::ast::{ConstDecl, ConstItem, ExprNode, PacketExpr, SubsetPick, TypeNode};
use crate::errors::Diagnostic;
use crate::ir::analysis::context::Ctx;
use crate::ir::analysis::params::Sigs;
use crate::ir::analysis::types::{type_label, value_type};
use crate::ir::analysis::versions::{VRange, resolve_ends};
use crate::ir::model::{Category, ConstVersion, Constant, ValueType};

impl ConstTable {
    /// A named range: the parent's members it picks, as a category of the
    /// parent's type. The parent must be declared before it.
    pub(super) fn subset(
        &self,
        decl: &ConstDecl,
        parent: &str,
        pick: &SubsetPick,
        scope: &PacketExpr,
        diags: &mut Vec<Diagnostic>,
    ) -> Option<Category> {
        if !decl.name.starts_with(|c: char| c.is_ascii_uppercase()) {
            diags.push(Diagnostic::new(
                format!("category `{}` must start with an uppercase letter", decl.name),
                decl.span,
            ));
        }
        let Some(from) = self.category(parent) else {
            diags.push(
                Diagnostic::new(format!("unknown category `{}`", parent), decl.span)
                    .with_note("a named range takes the members of a category declared before it"),
            );
            return None;
        };
        let members: Vec<Constant> = match pick {
            SubsetPick::Range(lo, hi) => {
                let end = |value: &ExprNode, which: &str, diags: &mut Vec<Diagnostic>| {
                    let item = ConstItem {
                        versions: None,
                        name: format!("{} ({} end)", decl.name, which),
                        value: value.clone(),
                        note: None,
                        radix: crate::ast::Radix::Dec,
                        span: decl.span,
                    };
                    self.fold(&item, &ValueType::Int { width: 64, signed: true }, scope, diags).map(|c| c.value)
                };
                let (lo, hi) = (end(lo, "low", diags)?, end(hi, "high", diags)?);
                from.members.iter().filter(|m| (lo..=hi).contains(&m.value)).cloned().collect()
            }
            SubsetPick::Names(names) => {
                let mut picked = Vec::new();
                for (name, span) in names {
                    match from.members.iter().find(|m| &m.name == name) {
                        Some(m) if picked.iter().any(|p: &Constant| p.name == m.name) => diags.push(Diagnostic::new(
                            format!("`{}` is named more than once in `{}`", name, decl.name),
                            *span,
                        )),
                        Some(m) => picked.push(m.clone()),
                        None => diags
                            .push(Diagnostic::new(format!("category `{}` has no constant `{}`", parent, name), *span)),
                    }
                }
                picked
            }
        };
        if members.is_empty() {
            diags.push(Diagnostic::new(format!("`{}` takes none of `{}`'s members", decl.name, parent), decl.span));
            return None;
        }
        Some(Category {
            name: decl.name.clone(),
            ty: from.ty.clone(),
            members,
            flags: from.flags,
            parent: Some(from.name.clone()),
        })
    }

    /// The declared type, which must be an integer type.
    pub(super) fn const_type(&self, decl: &ConstDecl, diags: &mut Vec<Diagnostic>) -> Option<ValueType> {
        match decl.ty {
            TypeNode::Bytes | TypeNode::Char | TypeNode::DateTime => {}
            ref t if t.integer_info().is_some() => return Some(value_type(t)),
            _ => {}
        }
        diags.push(Diagnostic::new(
            format!("constant `{}` must have an integer type, not {}", decl.name, type_label(&decl.ty)),
            decl.span,
        ));
        None
    }

    /// Evaluate one value; it may use the constants declared before it.
    pub(super) fn fold(
        &self,
        item: &ConstItem,
        ty: &ValueType,
        scope: &PacketExpr,
        diags: &mut Vec<Diagnostic>,
    ) -> Option<Constant> {
        let done = HashMap::new();
        let sigs = Sigs::new();
        let mut ctx = Ctx::new(scope, &done, &sigs, self);
        let value = ctx.check_expr(&item.value, item.span);
        diags.append(&mut ctx.diags);
        let value = value?.const_int();
        let Some(value) = value else {
            diags.push(Diagnostic::new(
                format!("the value of `{}` must be a constant integer expression", item.name),
                item.span,
            ));
            return None;
        };
        if !ty.holds(value) {
            diags.push(Diagnostic::new(
                format!("the value {} of `{}` does not fit its type {}", value, item.name, value_label(ty)),
                item.span,
            ));
            return None;
        }
        Some(Constant {
            name: item.name.clone(),
            ty: ty.clone(),
            value,
            radix: item.radix,
            note: item.note.clone(),
            versions: Vec::new(),
        })
    }

    /// One constant from its declarations for different versions: the
    /// value of each range, and the latest one's (or, when the constant no
    /// longer exists, the last one's) as `value`.
    pub(super) fn fold_versions(
        &self,
        items: &[(&ConstItem, Option<crate::ast::VersionRange>)],
        ty: &ValueType,
        scope: &PacketExpr,
        what: &str,
        diags: &mut Vec<Diagnostic>,
    ) -> Option<Constant> {
        let latest = self.latest.expect("versioned");
        let decls: Vec<_> = items.iter().map(|(i, r)| (*r, i.span)).collect();
        let ranges: Vec<VRange> = resolve_ends(&decls, latest, what, diags);
        let mut versions = Vec::new();
        for ((item, _), r) in items.iter().zip(&ranges) {
            let c = self.fold(item, ty, scope, diags)?;
            versions.push(ConstVersion { from: r.from, to: r.to, value: c.value, radix: c.radix });
        }
        versions.sort_by_key(|v| v.from);
        let current = versions.iter().find(|v| v.to >= latest).or(versions.last()).cloned()?;
        let first = items[0].0;
        let note = items.iter().rev().find_map(|(i, _)| i.note.clone());
        Some(Constant {
            name: first.name.clone(),
            ty: ty.clone(),
            value: current.value,
            radix: current.radix,
            note,
            versions,
        })
    }
}
