//! Validation written on fields: `== value`, `in lo..hi`, `in {a, b}`, `: Category strict`
//! and `lenient`.

use super::context::Ctx;
use super::versions::{VRange, value_at, version_test};
use crate::ast::{Constraint, ExprNode, FieldRules, Span};
use crate::errors::Diagnostic;
use crate::ir::expr::{CmpOp, LogicOp, TExpr, Ty};
use crate::ir::model::{Check, CheckKind, ValueType};

/// Both version tests, when there are any.
fn and_when(a: &Option<TExpr>, b: Option<TExpr>) -> Option<TExpr> {
    match (a.clone(), b) {
        (Some(a), Some(b)) => Some(TExpr::Logic { op: LogicOp::And, a: Box::new(a), b: Box::new(b) }),
        (a, b) => a.or(b),
    }
}

/// `v` as written in messages: decimal, with hex for larger values.
fn shown(v: i64) -> String {
    if v < 10 { v.to_string() } else { format!("{} (0x{:x})", v, v) }
}

/// `x"89504e47"`, or the text when every byte is printable ASCII.
fn shown_bytes(b: &[u8]) -> String {
    if !b.is_empty() && b.iter().all(|c| (0x20..0x7f).contains(c) && *c != b'"' && *c != b'\\') {
        format!("\"{}\"", String::from_utf8_lossy(b))
    } else {
        format!("x\"{}\"", b.iter().map(|x| format!("{:02x}", x)).collect::<String>())
    }
}

/// `len(m) == n and m[0] == b0 and ...`: byte buffer `member` holds `bytes`.
fn bytes_equal(member: usize, bytes: &[u8]) -> TExpr {
    let len = TExpr::Cmp {
        op: CmpOp::Eq,
        a: Box::new(TExpr::Len { member }),
        b: Box::new(TExpr::IntLit(bytes.len() as i64)),
    };
    bytes.iter().enumerate().fold(len, |acc, (i, b)| {
        let elem = TExpr::Cmp {
            op: CmpOp::Eq,
            a: Box::new(TExpr::Index { member, index: Box::new(TExpr::IntLit(i as i64)), ty: Ty::Int }),
            b: Box::new(TExpr::IntLit(*b as i64)),
        };
        TExpr::Logic { op: LogicOp::And, a: Box::new(acc), b: Box::new(elem) }
    })
}

/// JSON-style escapes of a string literal undone (the parser keeps them).
fn unescape(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        out.push(match chars.next()? {
            'b' => '\u{8}',
            'f' => '\u{c}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'u' => {
                let hex: String = chars.by_ref().take(4).collect();
                char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?
            }
            c => c,
        });
    }
    Some(out)
}

fn cmp(op: CmpOp, member: usize, v: i64) -> TExpr {
    TExpr::Cmp { op, a: Box::new(TExpr::Ref { member, ty: Ty::Int }), b: Box::new(TExpr::IntLit(v)) }
}

impl Ctx<'_> {
    /// Turn a field's validation rules into checks on member `name`.
    pub fn rules(&mut self, name: &str, rules: &FieldRules, is_array: bool, derived: bool, span: Span) {
        if *rules == FieldRules::default() {
            return;
        }
        if derived && rules.lenient && rules == &(FieldRules { lenient: true, ..FieldRules::default() }) {
            // `lenient` on a derived field with no other checks: only
            // verification is relaxed.
            if let Some(&idx) = self.names.get(name) {
                self.members[idx].lenient = true;
            }
            return;
        }
        if name == "_" {
            self.diags.push(Diagnostic::new("padding (`_`) cannot have checks", span));
            return;
        }
        let Some(&idx) = self.names.get(name) else { return };
        if let Some(Constraint::Equals(e @ (ExprNode::BytesValue(_) | ExprNode::StringValue(_)))) = &rules.constraint {
            if !(is_array && self.members[idx].ty.is_byte()) || rules.strict {
                self.diags.push(
                    Diagnostic::new(
                        format!("`{}` is not a byte buffer, so it cannot be checked against bytes", name),
                        span,
                    )
                    .with_note("magic sequences go on `bytes[n]` or `uint8[n]` fields"),
                );
                return;
            }
            let Some(bytes) = self.magic_sequence(e, span) else { return };
            let m = &mut self.members[idx];
            m.checks = vec![Check {
                kind: CheckKind::Bytes(bytes.clone()),
                cond: bytes_equal(idx, &bytes),
                message: format!("`{}` must be {}", name, shown_bytes(&bytes)),
            }];
            m.lenient = rules.lenient;
            return;
        }
        if is_array || !matches!(self.members[idx].ty, ValueType::Int { .. }) {
            self.diags.push(Diagnostic::new(
                format!("`{}` is not a single integer, so it cannot have `==`, `in` or `strict` checks", name),
                span,
            ));
            return;
        }
        let mut checks = Vec::new();
        if rules.strict {
            match self.members[idx].category.clone().and_then(|c| self.consts.category(&c).cloned()) {
                Some(cat) => {
                    let latest = self.consts.latest.unwrap_or(1);
                    let cond = cat
                        .members
                        .iter()
                        .flat_map(|c| {
                            // A versioned member: its value, in its versions.
                            if c.versions.is_empty() {
                                return vec![cmp(CmpOp::Eq, idx, c.value)];
                            }
                            c.versions
                                .iter()
                                .map(|v| {
                                    let held = cmp(CmpOp::Eq, idx, v.value);
                                    if v.from <= 1 && v.to >= latest {
                                        held
                                    } else {
                                        let when = version_test(VRange { from: v.from, to: v.to }, latest);
                                        TExpr::Logic { op: LogicOp::And, a: Box::new(when), b: Box::new(held) }
                                    }
                                })
                                .collect()
                        })
                        .reduce(|a, b| TExpr::Logic { op: LogicOp::Or, a: Box::new(a), b: Box::new(b) })
                        .unwrap_or(TExpr::Cmp {
                            op: CmpOp::Ne,
                            a: Box::new(TExpr::IntLit(0)),
                            b: Box::new(TExpr::IntLit(0)),
                        });
                    checks.push(Check {
                        kind: CheckKind::InCategory(cat.name.clone()),
                        cond,
                        message: format!("`{}` is not one of the values of `{}`", name, cat.name),
                    });
                }
                None => self.diags.push(
                    Diagnostic::new(format!("`strict` on `{}` needs a category", name), span)
                        .with_note("write `: Category strict`"),
                ),
            }
        }
        if let Some(c) = &rules.constraint {
            self.constraint_checks(c, idx, name, None, span, &mut checks);
        }
        if rules.lenient && checks.is_empty() && !derived {
            self.diags.push(Diagnostic::new(format!("`lenient` on `{}` has no check to relax", name), span));
        }
        let m = &mut self.members[idx];
        m.checks = checks;
        m.lenient = rules.lenient;
    }

    /// The checks of `== value` or `in lo..hi` on member `idx`, only for the
    /// versions `when` (a boolean expression) holds in, if given. A value
    /// that depends on the version (a versioned constant) gives one check
    /// per run of versions with the same value.
    fn constraint_checks(
        &mut self,
        c: &Constraint,
        idx: usize,
        name: &str,
        when: Option<TExpr>,
        span: Span,
        checks: &mut Vec<Check>,
    ) {
        let guard = |cond: TExpr, when: &Option<TExpr>| match when {
            None => cond,
            Some(w) => TExpr::Logic {
                op: LogicOp::Or,
                a: Box::new(TExpr::Unary { op: crate::ir::expr::UnaryOp::Not, e: Box::new(w.clone()), ty: Ty::Bool }),
                b: Box::new(cond),
            },
        };
        match c {
            Constraint::Versioned(list) => {
                for (versions, inner) in list {
                    let Some(w) = self.check_expr(versions, span) else { continue };
                    let w = match &when {
                        Some(outer) => TExpr::Logic { op: LogicOp::And, a: Box::new(outer.clone()), b: Box::new(w) },
                        None => w,
                    };
                    self.constraint_checks(inner, idx, name, Some(w), span, checks);
                }
            }
            Constraint::Equals(e) => {
                for (v, w) in self.constant_runs(e, name, span) {
                    let when = and_when(&when, w);
                    checks.push(Check {
                        kind: CheckKind::Equals(v),
                        cond: guard(cmp(CmpOp::Eq, idx, v), &when),
                        message: format!("`{}` must be {}", name, shown(v)),
                    });
                }
            }
            Constraint::OneOf(list) => {
                // Each value, in the versions it has it.
                let mut values = Vec::new();
                let mut cond: Option<TExpr> = None;
                for (v, w) in list.iter().flat_map(|e| self.constant_runs(e, name, span)) {
                    let held = cmp(CmpOp::Eq, idx, v);
                    let held = match w {
                        Some(w) => TExpr::Logic { op: LogicOp::And, a: Box::new(w), b: Box::new(held) },
                        None => held,
                    };
                    cond = Some(match cond {
                        Some(c) => TExpr::Logic { op: LogicOp::Or, a: Box::new(c), b: Box::new(held) },
                        None => held,
                    });
                    if !values.contains(&v) {
                        values.push(v);
                    }
                }
                // Without values, `constant_runs` reported why.
                let Some(cond) = cond else { return };
                let list: Vec<String> = values.iter().map(|v| shown(*v)).collect();
                checks.push(Check {
                    kind: CheckKind::OneOf(values),
                    cond: guard(cond, &when),
                    message: format!("`{}` must be one of {}", name, list.join(", ")),
                });
            }
            Constraint::Range(lo, hi) => {
                let (los, his) = (self.constant_runs(lo, name, span), self.constant_runs(hi, name, span));
                if los.len() != 1 || his.len() != 1 {
                    self.diags.push(Diagnostic::new(
                        format!(
                            "the bounds of `in` on `{}` cannot depend on the version; re-declare the check per version",
                            name
                        ),
                        span,
                    ));
                    return;
                }
                let (lo, hi) = (los[0].0, his[0].0);
                if lo > hi {
                    self.diags.push(Diagnostic::new(format!("the range {}..{} of `{}` is empty", lo, hi, name), span));
                }
                let both = TExpr::Logic {
                    op: LogicOp::And,
                    a: Box::new(cmp(CmpOp::Gte, idx, lo)),
                    b: Box::new(cmp(CmpOp::Lte, idx, hi)),
                };
                checks.push(Check {
                    kind: CheckKind::Range(lo, hi),
                    cond: guard(both, &when),
                    message: format!("`{}` must be in {}..{}", name, lo, hi),
                });
            }
        }
    }

    /// A constant integer expression that fits member `name`: one value, or
    /// for a value that depends on the version, each value with the test for
    /// its versions (the latest first).
    fn constant_runs(&mut self, e: &ExprNode, name: &str, span: Span) -> Vec<(i64, Option<TExpr>)> {
        let Some(t) = self.check_expr(e, span) else { return Vec::new() };
        if let Some(v) = t.const_int() {
            return self.fits(v, name, span).map(|v| vec![(v, None)]).unwrap_or_default();
        }
        let Some(latest) = self.consts.latest else {
            self.diags.push(Diagnostic::new(
                format!("the value checked on `{}` must be a constant integer expression", name),
                span,
            ));
            return Vec::new();
        };
        let mut runs: Vec<(VRange, i64)> = Vec::new();
        for v in 1..=latest {
            let Some(x) = value_at(&t, v) else {
                self.diags.push(Diagnostic::new(
                    format!("the value checked on `{}` must be a constant integer expression", name),
                    span,
                ));
                return Vec::new();
            };
            match runs.last_mut() {
                Some((r, last)) if *last == x => r.to = v,
                _ => runs.push((VRange { from: v, to: v }, x)),
            }
        }
        if runs.len() == 1 {
            return self.fits(runs[0].1, name, span).map(|v| vec![(v, None)]).unwrap_or_default();
        }
        runs.into_iter()
            .rev()
            .filter_map(|(r, v)| self.fits(v, name, span).map(|v| (v, Some(version_test(r, latest)))))
            .collect()
    }

    /// The bytes of `x"..."` (hex) or `"text"` (its UTF-8 bytes).
    fn magic_sequence(&mut self, e: &ExprNode, span: Span) -> Option<Vec<u8>> {
        let bytes = match e {
            ExprNode::BytesValue(hex) if hex.len().is_multiple_of(2) => (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
                .collect::<Option<Vec<u8>>>(),
            ExprNode::BytesValue(_) => {
                self.diags.push(Diagnostic::new("a byte string needs an even number of hex digits", span));
                return None;
            }
            ExprNode::StringValue(raw) => unescape(raw).map(String::into_bytes),
            _ => None,
        };
        match bytes {
            Some(b) if !b.is_empty() => Some(b),
            Some(_) => {
                self.diags.push(Diagnostic::new("a magic sequence needs at least one byte", span));
                None
            }
            None => {
                self.diags.push(Diagnostic::new("invalid byte string", span));
                None
            }
        }
    }

    /// `v`, if it fits member `name`.
    fn fits(&mut self, v: i64, name: &str, span: Span) -> Option<i64> {
        let ty = &self.members[self.names[name]].ty;
        if !ty.holds(v) {
            self.diags.push(Diagnostic::new(format!("{} does not fit `{}`", v, name), span));
            return None;
        }
        Some(v)
    }
}
