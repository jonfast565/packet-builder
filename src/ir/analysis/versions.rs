//! Protocol versions (`version 3`, `@2..` before a declaration): resolves
//! every range and rewrites the parse tree so that the other passes only see
//!
//! - a resolved range on the items laid out for some versions only (the
//!   lay-out pass wraps their steps in a gate);
//! - one derivation and one set of checks per field name, as guard chains
//!   over `version` (a re-declaration, or an override such as
//!   `@3 retries = 5`, changes them for its versions);
//! - guards instead of ranges on `calc` and `assert`.
//!
//! A file without `version` is returned unchanged.
//!
//! Ranges, version tests and the entry points are here; `normalize` rewrites
//! one packet (merging re-declarations and overrides).

mod normalize;

use std::borrow::Cow;

use normalize::normalize_packet;

use super::family::Domain;
use crate::ast::{ExprNode, PacketExprList, PacketItem, Span, VersionRange};
use crate::errors::Diagnostic;
use crate::ir::expr::{CmpOp, LogicOp, TExpr};

/// The builtin naming the version being decoded or encoded. A field or
/// parameter called `version` takes precedence over it in its packet.
pub(super) const VERSION: &str = "version";

/// The same builtin in expressions analysis builds: users cannot write the
/// name, so no field can hide it.
pub(super) const BUILTIN: &str = "@version";

/// An inclusive range of versions, both ends known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VRange {
    pub from: u32,
    pub to: u32,
}

/// `version`, as an expression.
fn version() -> ExprNode {
    ExprNode::ValueReference(BUILTIN.into(), None)
}

fn lit(v: u32) -> Box<ExprNode> {
    Box::new(ExprNode::UnsignedInteger64Value(v as u64))
}

/// `version` is in `r` (`true` for every version).
pub(super) fn in_range(r: VRange, latest: u32) -> ExprNode {
    let lo = (r.from > 1).then(|| ExprNode::Gte(Box::new(version()), lit(r.from)));
    let hi = (r.to < latest).then(|| ExprNode::Lte(Box::new(version()), lit(r.to)));
    match (lo, hi) {
        (Some(a), Some(b)) => ExprNode::And(Box::new(a), Box::new(b)),
        (Some(a), None) | (None, Some(a)) => a,
        (None, None) => ExprNode::Equals(lit(0), lit(0)),
    }
}

/// `version` is in `r`, as a typed expression (`true` for every version).
pub fn version_test(r: VRange, latest: u32) -> TExpr {
    let cmp = |op, v: u32| TExpr::Cmp { op, a: Box::new(TExpr::Version), b: Box::new(TExpr::IntLit(v as i64)) };
    let lo = (r.from > 1).then(|| cmp(CmpOp::Gte, r.from));
    let hi = (r.to < latest).then(|| cmp(CmpOp::Lte, r.to));
    match (lo, hi) {
        (Some(a), Some(b)) => TExpr::Logic { op: LogicOp::And, a: Box::new(a), b: Box::new(b) },
        (Some(a), None) | (None, Some(a)) => a,
        (None, None) => TExpr::Cmp { op: CmpOp::Eq, a: Box::new(TExpr::IntLit(0)), b: Box::new(TExpr::IntLit(0)) },
    }
}

/// The value of `e` at version `v`, when it uses nothing but constants
/// and `version` (booleans are 0 or 1).
pub fn value_at(e: &TExpr, v: u32) -> Option<i64> {
    Some(match e {
        TExpr::Version => v as i64,
        TExpr::Guard { cond, then, other, .. } => {
            if value_at(cond, v)? != 0 {
                value_at(then, v)?
            } else {
                value_at(other, v)?
            }
        }
        TExpr::Cmp { op, a, b } => {
            let (a, b) = (value_at(a, v)?, value_at(b, v)?);
            let r = match op {
                CmpOp::Gt => a > b,
                CmpOp::Gte => a >= b,
                CmpOp::Lt => a < b,
                CmpOp::Lte => a <= b,
                CmpOp::Eq => a == b,
                CmpOp::Ne => a != b,
            };
            r as i64
        }
        TExpr::Logic { op, a, b } => {
            let (a, b) = (value_at(a, v)? != 0, value_at(b, v)? != 0);
            (if *op == LogicOp::And { a && b } else { a || b }) as i64
        }
        TExpr::Convert { e, .. } => value_at(e, v)?,
        TExpr::Arith { op, a, b, ty: crate::ir::expr::Ty::Int } => op.apply(value_at(a, v)?, value_at(b, v)?),
        other => other.const_int()?,
    })
}

/// `when version in r1 then e1 otherwise when ... otherwise last`: one value
/// per range (ranges in increasing order, covering what matters).
pub(super) fn chain(segments: &[(VRange, ExprNode)], latest: u32) -> ExprNode {
    let (last, rest) = segments.split_last().expect("at least one segment");
    rest.iter().rev().fold(last.1.clone(), |other, (r, e)| {
        ExprNode::GuardExpression(Box::new(in_range(*r, latest)), Box::new(e.clone()), Box::new(other))
    })
}

/// Resolves the ends of `@range`s for one name: an open start is 1, an open
/// end runs until the next declaration's start (or the latest version).
/// `decls` are (range, span) in source order; returns them in that order.
pub(super) fn resolve_ends(
    decls: &[(Option<VersionRange>, Span)],
    latest: u32,
    what: &str,
    diags: &mut Vec<Diagnostic>,
) -> Vec<VRange> {
    let mut out: Vec<VRange> = Vec::with_capacity(decls.len());
    let mut order: Vec<usize> = (0..decls.len()).collect();
    let start = |i: usize| decls[i].0.and_then(|r| r.from).unwrap_or(1);
    order.sort_by_key(|&i| start(i));
    let mut resolved = vec![VRange { from: 1, to: latest }; decls.len()];
    for (k, &i) in order.iter().enumerate() {
        let (range, span) = decls[i];
        if let Some(r) = range
            && r.from.is_none()
            && r.to.is_none()
        {
            diags.push(Diagnostic::new("a version range needs a version (`@2`, `@2..`, `@..3`, `@2..3`)", r.span));
        }
        let from = start(i);
        let to = match range.and_then(|r| r.to) {
            Some(t) => t,
            None => order.get(k + 1).map(|&j| start(j).saturating_sub(1)).unwrap_or(latest),
        };
        if from < 1 || from > latest || to > latest || from > to {
            diags.push(
                Diagnostic::new(
                    format!("{} is declared for versions {}..{}, outside 1..{}", what, from, to, latest),
                    range.map(|r| r.span).unwrap_or(span),
                )
                .with_note(format!("this file declares `version {}`", latest)),
            );
        }
        resolved[i] = VRange { from, to };
    }
    for w in order.windows(2) {
        let (a, b) = (resolved[w[0]], resolved[w[1]]);
        if a.to >= b.from {
            diags.push(Diagnostic::new(
                format!("{} is declared twice for version {}", what, b.from.max(a.from)),
                decls[w[1]].1,
            ));
        }
    }
    out.extend(resolved);
    out
}

/// The latest version, and whether the file uses versions at all.
pub(super) fn latest(list: &PacketExprList) -> Option<u32> {
    list.version.map(|(n, _)| n)
}

/// Every `@range` written in a file without `version`.
/// `versioned` says which declarations have versions (those of families
/// with versions of their own).
fn stray_ranges(list: &PacketExprList, versioned: &dyn Fn(&str) -> bool, diags: &mut Vec<Diagnostic>) {
    let mut spans = Vec::new();
    for p in list.packets.iter().filter(|p| !versioned(&p.name)) {
        spans.extend(p.versions.iter().flatten().map(|r| r.span));
        for it in &p.items {
            if let PacketItem::Switch(sw) = it {
                spans.extend(sw.arms.iter().filter_map(|a| a.versions).map(|r| r.span));
            }
        }
    }
    for c in list.constants.iter().filter(|c| !versioned(&c.name)) {
        spans.extend(c.versions.map(|r| r.span));
        if let crate::ast::ConstKind::Group(items) = &c.kind {
            spans.extend(items.iter().filter_map(|i| i.versions).map(|r| r.span));
        }
    }
    for p in list.packets.iter().filter(|p| !versioned(&p.name)) {
        for it in &p.items {
            if let PacketItem::Override(o) = it {
                spans.push(o.span);
            }
        }
    }
    if let Some(span) = spans.first() {
        diags.push(
            Diagnostic::new("version ranges need a `version N` declaration at the top of the file", *span)
                .with_note("e.g. `version 3`: the protocol has versions 1..3"),
        );
    }
}

pub(super) fn normalize<'l>(
    list: &'l PacketExprList,
    domains: &[Domain],
    diags: &mut Vec<Diagnostic>,
) -> Cow<'l, PacketExprList> {
    if !domains.is_empty() {
        return normalize_domains(list, domains, diags);
    }
    let Some(latest) = latest(list) else {
        stray_ranges(list, &|_| false, diags);
        return Cow::Borrowed(list);
    };
    if latest == 0 {
        diags.push(Diagnostic::new("`version` must be at least 1", list.version.expect("versioned").1));
        return Cow::Borrowed(list);
    }
    let mut out = list.clone();
    for p in &mut out.packets {
        normalize_packet(p, latest, diags);
    }
    Cow::Owned(out)
}

/// `normalize` for a file with families that have versions of their own:
/// each packet against its family's versions, the others against the file's.
fn normalize_domains<'l>(
    list: &'l PacketExprList,
    domains: &[Domain],
    diags: &mut Vec<Diagnostic>,
) -> Cow<'l, PacketExprList> {
    for d in domains.iter().filter(|d| d.version.0 == 0) {
        diags.push(Diagnostic::new("`version` must be at least 1", d.version.1));
    }
    if list.version.is_some_and(|(n, _)| n == 0) {
        diags.push(Diagnostic::new("`version` must be at least 1", list.version.expect("versioned").1));
    }
    let file = latest(list).filter(|n| *n > 0);
    let latest_of = |name: &str| match domains.iter().find(|d| d.packets.contains(name)) {
        Some(d) => Some(d.version.0).filter(|n| *n > 0),
        None => file,
    };
    let in_domain = |name: &str| domains.iter().any(|d| d.packets.contains(name) || d.constants.contains(name));
    if file.is_none() {
        stray_ranges(list, &in_domain, diags);
    }
    let mut out = list.clone();
    for p in &mut out.packets {
        if let Some(latest) = latest_of(&p.name) {
            normalize_packet(p, latest, diags);
        }
    }
    Cow::Owned(out)
}
