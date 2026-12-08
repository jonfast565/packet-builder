//! Rewrites one packet for its versions: resolves the ranges on its items
//! and merges re-declarations, overrides, unions and `calc`s into one item
//! per name.

use std::collections::HashMap;

use super::{VRange, chain, in_range, lit, resolve_ends, version};
use crate::ast::{Constraint, ExprNode, FieldRules, PacketExpr, PacketItem, Span, TypeExpr, VersionRange};
use crate::errors::Diagnostic;

/// The name an item declares, for grouping re-declarations.
fn item_name(it: &PacketItem) -> Option<&str> {
    match it {
        PacketItem::Field(f) if f.id != "_" => Some(&f.id),
        PacketItem::Bitfield(b) => Some(&b.id),
        PacketItem::Calculated(c) => Some(&c.name),
        PacketItem::Switch(sw) => Some(&sw.id),
        _ => None,
    }
}

fn item_span(it: &PacketItem) -> Span {
    match it {
        PacketItem::Field(f) => f.span,
        PacketItem::Bitfield(b) => b.span,
        PacketItem::Calculated(c) => c.span,
        PacketItem::Switch(sw) => sw.span,
        PacketItem::Assert(a) => a.span,
        PacketItem::Align(_, s) => *s,
        PacketItem::Override(o) => o.span,
    }
}

pub(super) fn normalize_packet(p: &mut PacketExpr, latest: u32, diags: &mut Vec<Diagnostic>) {
    let n = p.items.len();
    let mut resolved: Vec<Option<VRange>> = vec![None; n];

    // Declarations grouped by name (overrides apart), in source order.
    let mut groups: HashMap<String, Vec<usize>> = HashMap::new();
    let mut overrides: HashMap<String, Vec<usize>> = HashMap::new();
    let mut names: Vec<String> = Vec::new();
    for (i, it) in p.items.iter().enumerate() {
        if let PacketItem::Override(o) = it {
            if p.versions[i].is_none() {
                diags.push(Diagnostic::new(
                    format!("`{}` has no type, so it changes an existing field: start it with a version range", o.id),
                    o.span,
                ));
            }
            overrides.entry(o.id.clone()).or_default().push(i);
        } else if let Some(name) = item_name(it) {
            if !groups.contains_key(name) {
                names.push(name.to_string());
            }
            groups.entry(name.to_string()).or_default().push(i);
        } else if let Some(r) = p.versions[i] {
            // `align` and `assert`: a single declaration.
            let what = if matches!(it, PacketItem::Assert(_)) { "this assertion" } else { "this `align`" };
            resolved[i] = Some(resolve_ends(&[(Some(r), item_span(it))], latest, what, diags)[0]);
        }
    }

    for name in &names {
        let idxs = &groups[name];
        let kinds_differ =
            idxs.windows(2).any(|w| std::mem::discriminant(&p.items[w[0]]) != std::mem::discriminant(&p.items[w[1]]));
        if kinds_differ {
            diags.push(Diagnostic::new(
                format!("`{}` is re-declared as a different kind of field; use a new name", name),
                item_span(&p.items[idxs[1]]),
            ));
            continue;
        }
        if idxs.len() > 1 && idxs.iter().all(|&i| p.versions[i].is_none()) {
            // Not versioned: the usual duplicate error comes later.
            continue;
        }
        let decls: Vec<_> = idxs.iter().map(|&i| (p.versions[i], item_span(&p.items[i]))).collect();
        let ranges = resolve_ends(&decls, latest, &format!("`{}`", name), diags);
        for (&i, r) in idxs.iter().zip(&ranges) {
            resolved[i] = Some(*r);
        }
        match &p.items[idxs[0]] {
            PacketItem::Field(_) => merge_fields(p, name, idxs, &ranges, overrides.remove(name), latest, diags),
            PacketItem::Switch(_) if idxs.len() > 1 => merge_unions(p, name, idxs, &ranges, latest, diags),
            PacketItem::Calculated(_) => merge_calcs(p, idxs, &ranges, latest),
            _ => {}
        }
    }
    for (name, os) in overrides {
        diags.push(Diagnostic::new(format!("`{}` changes a field this packet does not have", name), {
            let PacketItem::Override(o) = &p.items[os[0]] else { unreachable!() };
            o.span
        }));
    }

    // Arms of unions.
    for it in &mut p.items {
        if let PacketItem::Switch(sw) = it {
            for arm in &mut sw.arms {
                if let Some(r) = arm.versions {
                    let s = resolve_ends(&[(Some(r), arm.span)], latest, &format!("arm `{}`", arm.name), diags)[0];
                    arm.versions = Some(VersionRange { from: Some(s.from), to: Some(s.to), span: r.span });
                }
            }
        }
    }

    // Guards for `calc` and `assert`; ranges for the rest. Items for every
    // version need no gate.
    let mut keep = Vec::with_capacity(n);
    let mut versions = Vec::with_capacity(n);
    for (i, it) in std::mem::take(&mut p.items).into_iter().enumerate() {
        let r = resolved[i].filter(|r| !(r.from == 1 && r.to == latest));
        match it {
            PacketItem::Override(_) => continue,
            PacketItem::Calculated(c) if c.name.is_empty() => continue, // merged away
            PacketItem::Assert(mut a) if r.is_some() => {
                let cond = in_range(r.expect("checked"), latest);
                a.expr = ExprNode::Or(Box::new(ExprNode::Not(Box::new(cond))), Box::new(a.expr));
                keep.push(PacketItem::Assert(a));
                versions.push(None);
            }
            PacketItem::Calculated(c) => {
                keep.push(PacketItem::Calculated(c));
                versions.push(None);
            }
            other => {
                keep.push(other);
                versions.push(r.map(|r| VersionRange { from: Some(r.from), to: Some(r.to), span: Span::default() }));
            }
        }
    }
    p.items = keep;
    p.versions = versions;
}

/// Every declaration of field `name` gets the same derivation and checks:
/// guard chains over the versions each one (or an override) covers.
fn merge_fields(
    p: &mut PacketExpr,
    name: &str,
    idxs: &[usize],
    ranges: &[VRange],
    overrides: Option<Vec<usize>>,
    latest: u32,
    diags: &mut Vec<Diagnostic>,
) {
    let fields: Vec<&TypeExpr> = idxs
        .iter()
        .map(|&i| match &p.items[i] {
            PacketItem::Field(f) => f,
            _ => unreachable!("grouped by kind"),
        })
        .collect();
    if let Some(bad) = fields.iter().skip(1).find(|f| f.array.is_some() != fields[0].array.is_some()) {
        diags.push(Diagnostic::new(
            format!("`{}` must stay an array, or stay a single value, in every version; use a new name", name),
            bad.span,
        ));
        return;
    }
    if let Some(bad) = fields.iter().skip(1).find(|f| f.category != fields[0].category && f.category.is_some()) {
        diags.push(Diagnostic::new(
            format!("`{}` must take its values from the same category in every version", name),
            bad.span,
        ));
    }
    if let Some(bad) = fields.iter().skip(1).find(|f| f.placeholder != fields[0].placeholder) {
        diags.push(Diagnostic::new(format!("the placeholder of `{}` cannot change between versions", name), bad.span));
    }

    // Per version: the derivation and the checks in force.
    let latest_us = latest as usize;
    let mut derive: Vec<Option<ExprNode>> = vec![None; latest_us + 1];
    let mut rules: Vec<Option<FieldRules>> = vec![None; latest_us + 1];
    let mut present = vec![false; latest_us + 1];
    for (f, r) in fields.iter().zip(ranges) {
        for v in r.from..=r.to.min(latest) {
            present[v as usize] = true;
            derive[v as usize] = f.derive.clone();
            rules[v as usize] = Some(f.rules.clone());
        }
    }
    if let Some(os) = &overrides {
        let decls: Vec<_> = os
            .iter()
            .map(|&i| {
                let PacketItem::Override(o) = &p.items[i] else { unreachable!() };
                (p.versions[i], o.span)
            })
            .collect();
        let oranges = resolve_ends(&decls, latest, &format!("a change of `{}`", name), diags);
        for (&i, r) in os.iter().zip(&oranges) {
            let PacketItem::Override(o) = &p.items[i] else { unreachable!() };
            for v in r.from..=r.to.min(latest) {
                if !present[v as usize] {
                    diags.push(Diagnostic::new(
                        format!("`{}` changes a field that version {} does not have", name, v),
                        o.span,
                    ));
                    break;
                }
                if o.derive.is_some() {
                    if derive[v as usize].is_none() {
                        diags.push(
                            Diagnostic::new(format!("`{}` is not derived, so `=` cannot change it", name), o.span)
                                .with_note("re-declare it with its type to make it derived"),
                        );
                        break;
                    }
                    derive[v as usize] = o.derive.clone();
                }
                if let Some(c) = &o.rules.constraint {
                    let r = rules[v as usize].get_or_insert_with(FieldRules::default);
                    r.constraint = Some(c.clone());
                    r.lenient |= o.rules.lenient;
                }
            }
        }
    }

    let versions: Vec<u32> = (1..=latest).filter(|&v| present[v as usize]).collect();
    if versions.is_empty() {
        return; // only outside the versions: reported already
    }
    let derived: Vec<bool> = versions.iter().map(|&v| derive[v as usize].is_some()).collect();
    if derived.iter().any(|d| *d) && !derived.iter().all(|d| *d) {
        diags.push(Diagnostic::new(
            format!("`{}` must be derived (`= ...`) in every version it exists in, or in none", name),
            fields[0].span,
        ));
        return;
    }
    let merged_derive =
        derived[0].then(|| chain(&segments(&versions, |v| derive[v as usize].clone().expect("derived")), latest));

    // Checks: one entry per run of versions with the same constraint.
    let constraint_runs = segments(&versions, |v| rules[v as usize].as_ref().and_then(|r| r.constraint.clone()));
    let constraint = if constraint_runs.iter().all(|(_, c)| c.is_none()) {
        None
    } else if constraint_runs.len() == 1 {
        constraint_runs[0].1.clone()
    } else {
        Some(Constraint::Versioned(
            constraint_runs
                .into_iter()
                .filter_map(|(r, c)| c.map(|c| (in_range(r, latest), c)))
                .rev() // the latest first: it gives the field its default
                .collect(),
        ))
    };
    let strict = fields.iter().any(|f| f.rules.strict);
    let lenient = versions.iter().any(|&v| rules[v as usize].as_ref().is_some_and(|r| r.lenient));
    let category = fields.iter().find_map(|f| f.category.clone());
    let scale = fields.iter().find_map(|f| f.scale);

    for &i in idxs {
        if let PacketItem::Field(f) = &mut p.items[i] {
            f.derive = merged_derive.clone();
            f.rules = FieldRules { strict, constraint: constraint.clone(), lenient };
            f.category = category.clone();
            f.scale = scale;
        }
    }
}

/// A union declared again for other versions (another selector, other
/// arms): every declaration gets all the arms, each limited to the versions
/// it exists in, so that they share one union type. Each declaration keeps
/// its own selector and position.
fn merge_unions(
    p: &mut PacketExpr,
    name: &str,
    idxs: &[usize],
    ranges: &[VRange],
    latest: u32,
    diags: &mut Vec<Diagnostic>,
) {
    use crate::ast::ArmExpr;
    let mut merged: Vec<(ArmExpr, VRange)> = Vec::new();
    for (&i, decl) in idxs.iter().zip(ranges) {
        let PacketItem::Switch(sw) = &p.items[i] else { unreachable!("grouped by kind") };
        for arm in &sw.arms {
            // The arm's own range, within its declaration's.
            let own = arm.versions.map(|r| VRange { from: r.from.unwrap_or(1), to: r.to.unwrap_or(latest) });
            let r = match own {
                Some(o) => VRange { from: o.from.max(decl.from), to: o.to.min(decl.to) },
                None => *decl,
            };
            if r.from > r.to {
                continue;
            }
            match merged.iter_mut().find(|(a, _)| a.name == arm.name) {
                Some((a, ar)) => {
                    if a.ty != arm.ty || a.args != arm.args || a.values.is_none() != arm.values.is_none() {
                        diags.push(Diagnostic::new(
                            format!(
                                "arm `{}` of `{}` changes its type between versions; give the new one another name",
                                arm.name, name
                            ),
                            arm.span,
                        ));
                    } else if r.from == ar.to + 1 || ar.from == r.to + 1 {
                        // Values that change: each range keeps its own.
                        if a.values != arm.values || !a.by_version.is_empty() {
                            if a.by_version.is_empty() {
                                a.by_version.push((ar.from, ar.to, a.values.clone().unwrap_or_default()));
                            }
                            a.by_version.push((r.from, r.to, arm.values.clone().unwrap_or_default()));
                            a.by_version.sort_by_key(|(f, _, _)| *f);
                        }
                        *ar = VRange { from: ar.from.min(r.from), to: ar.to.max(r.to) };
                    } else {
                        diags.push(Diagnostic::new(
                            format!("arm `{}` of `{}` must exist in consecutive versions", arm.name, name),
                            arm.span,
                        ));
                    }
                }
                None => merged.push((arm.clone(), r)),
            }
        }
    }
    let arms: Vec<ArmExpr> = merged
        .into_iter()
        .map(|(mut a, r)| {
            let every = r.from <= 1 && r.to >= latest;
            a.versions = (!every).then_some(VersionRange { from: Some(r.from), to: Some(r.to), span: a.span });
            a
        })
        .collect();
    for &i in idxs {
        if let PacketItem::Switch(sw) = &mut p.items[i] {
            sw.arms = arms.clone();
        }
    }
}

/// Runs of consecutive versions (from `versions`, increasing) with equal values.
fn segments<T: PartialEq>(versions: &[u32], value: impl Fn(u32) -> T) -> Vec<(VRange, T)> {
    let mut out: Vec<(VRange, T)> = Vec::new();
    for &v in versions {
        let x = value(v);
        match out.last_mut() {
            Some((r, last)) if *last == x && r.to + 1 == v => r.to = v,
            _ => out.push((VRange { from: v, to: v }, x)),
        }
    }
    out
}

/// Re-declared calculated fields become one, with a guard chain; a single
/// one for some versions only is 0 in the others.
fn merge_calcs(p: &mut PacketExpr, idxs: &[usize], ranges: &[VRange], latest: u32) {
    let mut segs: Vec<(VRange, ExprNode)> = idxs
        .iter()
        .zip(ranges)
        .map(|(&i, r)| match &p.items[i] {
            PacketItem::Calculated(c) => (*r, (*c.expr).clone()),
            _ => unreachable!("grouped by kind"),
        })
        .collect();
    segs.sort_by_key(|(r, _)| r.from);
    let covers_all = segs.first().is_some_and(|(r, _)| r.from == 1)
        && segs.last().is_some_and(|(r, _)| r.to == latest)
        && segs.windows(2).all(|w| w[0].0.to + 1 == w[1].0.from);
    if !covers_all {
        segs.push((VRange { from: 0, to: 0 }, ExprNode::UnsignedInteger64Value(0)));
        // The fallback (0) applies outside every range: make the chain
        // test each range explicitly.
        let last = segs.len() - 1;
        let fallback = segs[last].1.clone();
        let body: Vec<_> = segs[..last].to_vec();
        let e = body.iter().rev().fold(fallback, |other, (r, e)| {
            ExprNode::GuardExpression(Box::new(in_range_exact(*r)), Box::new(e.clone()), Box::new(other))
        });
        set_calc(p, idxs, e);
    } else {
        let e = chain(&segs, latest);
        set_calc(p, idxs, e);
    }
}

/// `version` in `r`, testing both ends.
fn in_range_exact(r: VRange) -> ExprNode {
    ExprNode::And(
        Box::new(ExprNode::Gte(Box::new(version()), lit(r.from))),
        Box::new(ExprNode::Lte(Box::new(version()), lit(r.to))),
    )
}

/// The first declaration keeps the merged expression; the others are dropped.
fn set_calc(p: &mut PacketExpr, idxs: &[usize], e: ExprNode) {
    for (k, &i) in idxs.iter().enumerate() {
        if let PacketItem::Calculated(c) = &mut p.items[i] {
            if k == 0 {
                *c.expr = e.clone();
            } else {
                c.name.clear();
            }
        }
    }
}
