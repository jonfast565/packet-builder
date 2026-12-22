//! Packet members and the checks declared on them.

use super::{Count, TextEncoding, ValueType};
use crate::ir::expr::TExpr;

#[derive(Debug, Clone)]
pub struct Member {
    pub name: String,
    pub ty: ValueType,
    pub array: Option<Count>,
    pub kind: MemberKind,
    /// `: Category`: the named constants this member's values come from.
    pub category: Option<String>,
    /// `scale a offset b`: the raw integer stands for raw * a + b.
    pub scale: Option<Scale>,
    /// Declared checks on the value (`== v`, `in a..b`, `: Category strict`).
    pub checks: Vec<Check>,
    /// `lenient`: generated codecs do not enforce `checks`.
    pub lenient: bool,
    /// For strings: how characters become bytes.
    pub encoding: TextEncoding,
    /// The test for the versions the member is on the wire in, when that is
    /// not every version (it keeps its default value in the others).
    pub present: Option<TExpr>,
}

/// `scale a offset b` on an integer member: generated code keeps the raw
/// integer and adds accessors for `raw * factor + offset` (setters round
/// half away from zero and clamp to the member's range).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Scale {
    pub factor: f64,
    pub offset: f64,
}

/// A declared check on a member's value. Decoding fails with a `constraint`
/// error when `cond` is false (after reading the member); encoding fails
/// before writing it.
#[derive(Debug, Clone)]
pub struct Check {
    pub kind: CheckKind,
    pub cond: TExpr,
    /// What the value must be, for error messages ("`start` must be 0x2a").
    pub message: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum CheckKind {
    /// `== value`: a magic value; the member also defaults to it.
    Equals(i64),
    /// `in lo..hi`, inclusive.
    Range(i64, i64),
    /// `in {a, b}`: one of these values.
    OneOf(Vec<i64>),
    /// `: Category strict`: one of the category's values.
    InCategory(String),
    /// `== x"..."` or `== "text"` on a byte buffer: a magic byte sequence;
    /// the member also defaults to it.
    Bytes(Vec<u8>),
}

impl Member {
    /// The value of a `== value` check: what the member defaults to.
    pub fn magic(&self) -> Option<i64> {
        self.checks.iter().find_map(|c| match c.kind {
            CheckKind::Equals(v) => Some(v),
            _ => None,
        })
    }

    /// The bytes of a `== x"..."` check on a byte buffer: what the member
    /// defaults to.
    pub fn magic_bytes(&self) -> Option<&[u8]> {
        self.checks.iter().find_map(|c| match &c.kind {
            CheckKind::Bytes(b) => Some(b.as_slice()),
            _ => None,
        })
    }

    /// The checks generated codecs enforce (none for `lenient` members).
    pub fn enforced_checks(&self) -> &[Check] {
        if self.lenient { &[] } else { &self.checks }
    }

    pub fn is_calculated(&self) -> bool {
        matches!(self.kind, MemberKind::Calculated(_))
    }

    /// A calculated member that reads `remaining`: decoders compute it from
    /// the input, encoders use its stored value instead of recomputing it.
    pub fn is_decode_only(&self) -> bool {
        self.calc_expr().is_some_and(TExpr::uses_remaining)
    }

    /// The expression of a calculated member.
    pub fn calc_expr(&self) -> Option<&TExpr> {
        match &self.kind {
            MemberKind::Calculated(e) => Some(e),
            _ => None,
        }
    }

    /// The expression of a derived member (`length uint16 = len(payload)`).
    pub fn derived_expr(&self) -> Option<&TExpr> {
        match &self.kind {
            MemberKind::Derived(e) => Some(e),
            _ => None,
        }
    }

    /// The `placeholder` of a derived member: the derived expression is then
    /// `when <stored value> == placeholder then placeholder otherwise ...`.
    pub fn placeholder(&self) -> Option<i64> {
        let TExpr::Guard { cond, then, .. } = self.derived_expr()? else { return None };
        match (cond.as_ref(), then.as_ref()) {
            (TExpr::Cmp { a, b, .. }, TExpr::IntLit(v))
                if matches!(a.as_ref(), TExpr::Stored { .. }) && matches!(b.as_ref(), TExpr::IntLit(w) if w == v) =>
            {
                Some(*v)
            }
            _ => None,
        }
    }

    pub fn is_derived(&self) -> bool {
        matches!(self.kind, MemberKind::Derived(_))
    }
}

#[derive(Debug, Clone)]
pub enum MemberKind {
    Stored,
    BitfieldPart,
    Calculated(TExpr),
    /// Stored on the wire, but computed when encoding and verified when
    /// decoding.
    Derived(TExpr),
}
