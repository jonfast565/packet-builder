//! A packet's expressions and unions in one protocol version: version tests
//! are decided, so that what is left says how that version travels.

use std::collections::HashSet;

use crate::ir::{Arm, CmpOp, LogicOp, TExpr, Ty, UnaryOp};

/// A condition made only of literals.
fn known(e: &TExpr) -> Option<bool> {
    match e {
        TExpr::Cmp { op, a, b } => {
            let (a, b) = (a.const_int()?, b.const_int()?);
            Some(match op {
                CmpOp::Gt => a > b,
                CmpOp::Gte => a >= b,
                CmpOp::Lt => a < b,
                CmpOp::Lte => a <= b,
                CmpOp::Eq => a == b,
                CmpOp::Ne => a != b,
            })
        }
        _ => None,
    }
}

fn truth(v: bool) -> TExpr {
    TExpr::Cmp { op: CmpOp::Eq, a: Box::new(TExpr::IntLit(0)), b: Box::new(TExpr::IntLit(!v as i64)) }
}

/// `e` in version `v`.
pub fn at_version(e: &TExpr, v: u32) -> TExpr {
    let at = |e: &TExpr| Box::new(at_version(e, v));
    match e {
        TExpr::Version => TExpr::IntLit(v as i64),
        TExpr::Index { member, index, ty } => TExpr::Index { member: *member, index: at(index), ty: *ty },
        TExpr::Arith { op, a, b, ty } => {
            let out = TExpr::Arith { op: *op, a: at(a), b: at(b), ty: *ty };
            out.const_int().map(TExpr::IntLit).unwrap_or(out)
        }
        TExpr::Cmp { op, a, b } => {
            let out = TExpr::Cmp { op: *op, a: at(a), b: at(b) };
            known(&out).map(truth).unwrap_or(out)
        }
        TExpr::Logic { op, a, b } => {
            let (a, b) = (at(a), at(b));
            // `true and x` and `false or x` are x; the others are decided.
            let neutral = *op == LogicOp::And;
            match (known(&a), known(&b)) {
                (Some(x), _) if x == neutral => *b,
                (_, Some(x)) if x == neutral => *a,
                (Some(x), _) | (_, Some(x)) => truth(x),
                _ => TExpr::Logic { op: *op, a, b },
            }
        }
        TExpr::Guard { cond, then, other, ty } => {
            let cond = at(cond);
            match known(&cond) {
                Some(true) => *at(then),
                Some(false) => *at(other),
                None => TExpr::Guard { cond, then: at(then), other: at(other), ty: *ty },
            }
        }
        TExpr::Call { func, args, ty } => {
            TExpr::Call { func: *func, args: args.iter().map(|a| at_version(a, v)).collect(), ty: *ty }
        }
        TExpr::Convert { e, to } => {
            let e = at(e);
            match (known(&e), to) {
                (Some(x), Ty::Int) => TExpr::IntLit(x as i64),
                (Some(_), Ty::Bool) => *e,
                _ => TExpr::Convert { e, to: *to },
            }
        }
        TExpr::Unary { op, e, ty } => {
            let e = at(e);
            match (op, known(&e)) {
                (UnaryOp::Not, Some(x)) => truth(!x),
                _ => TExpr::Unary { op: *op, e, ty: *ty },
            }
        }
        e => e.clone(),
    }
}

/// `e`, unless it always holds.
pub fn condition(e: &TExpr, v: u32) -> Option<TExpr> {
    let e = at_version(e, v);
    (known(&e) != Some(true)).then_some(e)
}

/// The literals `x` for which `cond` (`s == x or ...`) holds, if it only
/// compares `s`.
fn picks(cond: &TExpr, s: &TExpr) -> Option<Vec<i64>> {
    match cond {
        TExpr::Cmp { op: CmpOp::Eq, a, b } if a.as_ref() == s => Some(vec![b.const_int()?]),
        TExpr::Logic { op: LogicOp::Or, a, b } => {
            let mut out = picks(a, s)?;
            out.extend(picks(b, s)?);
            Some(out)
        }
        _ => None,
    }
}

/// The selector under the guards analysis wraps it in when arms change
/// between versions (`when <versions> and s == 2 then -1 otherwise s`).
fn unwrapped(mut s: &TExpr) -> &TExpr {
    while let TExpr::Guard { then, other, .. } = s {
        match then.as_ref() {
            TExpr::IntLit(v) if *v < 0 => s = other,
            _ => break,
        }
    }
    s
}

/// The selector of a union in version `v`, and the arms with the selector
/// values that pick each in that version (arms it does not have left out).
pub fn arms_at<'a>(selector: &TExpr, arms: &'a [Arm], v: u32) -> (TExpr, Vec<(&'a Arm, Vec<i64>)>) {
    let raw = at_version(unwrapped(selector), v);
    // Values that stand for an arm, whatever the version.
    let mut private = HashSet::new();
    let mut s = selector;
    while let TExpr::Guard { then, other, .. } = s {
        match then.as_ref() {
            TExpr::IntLit(x) if *x < 0 => private.insert(*x),
            _ => break,
        };
        s = other;
    }
    // This version's mapping, first match first.
    let mut maps: Vec<(Vec<i64>, i64)> = Vec::new();
    let here = at_version(selector, v);
    let mut s = &here;
    while let TExpr::Guard { cond, then, other, .. } = s {
        let (TExpr::IntLit(to), Some(from)) = (then.as_ref(), picks(cond, &raw)) else { break };
        maps.push((from, *to));
        s = other;
    }
    if *s != raw {
        // Not the wrapping analysis adds: a selector written this way.
        let all = arms.iter().map(|a| (a, a.values.clone())).collect();
        return (here, all);
    }
    let mapped = |x: i64| maps.iter().find(|(from, _)| from.contains(&x)).map(|(_, to)| *to).unwrap_or(x);
    let mut values: Vec<i64> = arms.iter().flat_map(|a| a.values.iter().copied()).collect();
    values.retain(|x| !private.contains(x));
    values.extend(maps.iter().flat_map(|(from, _)| from.iter().copied()));
    let mut seen = HashSet::new();
    values.retain(|x| seen.insert(*x));
    let out = arms
        .iter()
        .map(|a| (a, values.iter().copied().filter(|x| a.values.contains(&mapped(*x))).collect::<Vec<_>>()))
        .filter(|(a, vals)| a.default || !vals.is_empty())
        .collect();
    (raw, out)
}

/// Whether `e` asks which arm a union holds: the tags of a family packet,
/// which follow from the arms' selector values.
pub fn reads_arm(e: &TExpr) -> bool {
    let mut found = false;
    e.clone().visit_mut(&mut |x| found |= matches!(x, TExpr::Holds { .. }));
    found
}
