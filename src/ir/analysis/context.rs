//! The member table and diagnostics shared by the analysis passes of one packet.

use std::collections::{HashMap, HashSet};

use super::consts::ConstTable;
use super::params::Sigs;
use crate::ast::{PacketExpr, Span};
use crate::errors::Diagnostic;
use crate::ir::expr::TExpr;
use crate::ir::model::{Member, MemberKind, Packet, Param, Step, ValueType};

pub(super) struct Ctx<'a> {
    pub packet: &'a PacketExpr,
    pub done: &'a HashMap<String, Packet>,
    pub sigs: &'a Sigs,
    pub consts: &'a ConstTable,
    /// This packet's parameters.
    pub params: Vec<Param>,
    pub members: Vec<Member>,
    pub names: HashMap<String, usize>,
    pub diags: Vec<Diagnostic>,
    /// While type-checking a derived field: `sizeof`, `offsetof` and
    /// checksums are allowed.
    pub allow_wire: bool,
    /// While type-checking an `until` condition: the element type `last` has.
    pub last: Option<ValueType>,
    /// While type-checking a calculated field: `remaining` is allowed.
    pub allow_remaining: bool,
}

impl<'a> Ctx<'a> {
    pub fn new(
        packet: &'a PacketExpr,
        done: &'a HashMap<String, Packet>,
        sigs: &'a Sigs,
        consts: &'a ConstTable,
    ) -> Self {
        Ctx {
            packet,
            done,
            sigs,
            consts,
            params: sigs.get(&packet.name).map(|s| s.params.clone()).unwrap_or_default(),
            members: Vec::new(),
            names: HashMap::new(),
            diags: Vec::new(),
            allow_wire: false,
            last: None,
            allow_remaining: false,
        }
    }

    pub fn declare(&mut self, name: &str, ty: ValueType, kind: MemberKind, span: Span) {
        if name.starts_with("pb_") || name.starts_with("pbc_") || name.starts_with("_pb") {
            self.diags.push(Diagnostic::new(
                format!("field name `{}` is reserved (prefixes pb_, pbc_ and _pb are used by generated code)", name),
                span,
            ));
        }
        if self.names.contains_key(name) {
            self.diags.push(Diagnostic::new(
                format!("`{}` is declared more than once in packet `{}`", name, self.packet.name),
                span,
            ));
            return;
        }
        self.names.insert(name.to_string(), self.members.len());
        if self.consts.single(name).is_some() {
            self.diags.push(Diagnostic::new(
                format!("field `{}` has the same name as a constant; rename one of them", name),
                span,
            ));
        }
        self.members.push(Member {
            name: name.to_string(),
            ty,
            array: None,
            kind,
            category: None,
            scale: None,
            checks: Vec::new(),
            lenient: false,
            encoding: Default::default(),
            present: None,
        });
    }

    /// Record a member's `scale a offset b`: integers only, with a finite,
    /// nonzero factor and a finite offset.
    pub fn scale(&mut self, name: &str, scale: &Option<crate::ast::Scale>, is_array: bool) {
        let Some(s) = scale else { return };
        let Some(&idx) = self.names.get(name) else { return };
        if is_array || !matches!(self.members[idx].ty, ValueType::Int { .. }) {
            self.diags.push(Diagnostic::new(
                format!("`{}` is not a single integer, so it cannot have a `scale`", name),
                s.span,
            ));
            return;
        }
        if let ValueType::Int { width, .. } = self.members[idx].ty
            && width > 32
        {
            self.diags.push(
                Diagnostic::new(format!("`{}` is wider than 32 bits, so it cannot have a `scale`", name), s.span)
                    .with_note("scaled values are converted through a 64-bit float, which holds every 32-bit integer"),
            );
            return;
        }
        if !s.factor.is_finite() || s.factor == 0.0 || !s.offset.is_finite() {
            self.diags.push(Diagnostic::new(
                format!("the scale of `{}` must be a nonzero number, and its offset a number", name),
                s.span,
            ));
            return;
        }
        self.members[idx].scale = Some(crate::ir::model::Scale { factor: s.factor, offset: s.offset });
    }

    /// A re-declaration of `name` for other versions: the member's type
    /// becomes one that holds both (the wider integer).
    pub fn redeclare(&mut self, name: &str, ty: ValueType, span: Span) {
        let Some(&idx) = self.names.get(name) else { return };
        let cur = &self.members[idx].ty;
        let joined = match (cur, &ty) {
            (a, b) if a == b => Some(a.clone()),
            (ValueType::Int { width: w1, signed: s1 }, ValueType::Int { width: w2, signed: s2 }) if s1 == s2 => {
                Some(ValueType::Int { width: (*w1).max(*w2), signed: *s1 })
            }
            (ValueType::Float { width: w1 }, ValueType::Float { width: w2 }) => {
                Some(ValueType::Float { width: (*w1).max(*w2) })
            }
            _ => None,
        };
        match joined {
            Some(t) => self.members[idx].ty = t,
            None => self.diags.push(
                Diagnostic::new(
                    format!("`{}` changes to an incompatible type; use a new name for the new field", name),
                    span,
                )
                .with_note("a re-declaration may widen an integer (keeping its signedness), or change a length, encoding or byte order"),
            ),
        }
    }

    /// Add calculated fields to the decode steps once their inputs are known.
    pub fn schedule_calcs(&self, steps: &mut Vec<Step>, available: &HashSet<usize>, scheduled: &mut HashSet<usize>) {
        loop {
            let mut progressed = false;
            for (idx, m) in self.members.iter().enumerate() {
                if scheduled.contains(&idx) {
                    continue;
                }
                // A calculated field that reads `remaining` is evaluated
                // where it is declared (`PacketBuilder::lay_out`).
                if let MemberKind::Calculated(e) = &m.kind
                    && !e.uses_remaining()
                {
                    let mut deps = Vec::new();
                    e.deps(&mut deps);
                    if deps.iter().all(|d| *d != idx && (available.contains(d) || scheduled.contains(d))) {
                        scheduled.insert(idx);
                        steps.push(Step::Calc { member: idx });
                        progressed = true;
                    }
                }
            }
            if !progressed {
                break;
            }
        }
    }

    /// `e`, the `what` (length, size, ...) of `field`, may only use values
    /// decoded before it.
    #[allow(clippy::too_many_arguments)]
    pub fn require_available(
        &mut self,
        e: &TExpr,
        available: &HashSet<usize>,
        scheduled: &HashSet<usize>,
        span: Span,
        what: &str,
        field: &str,
    ) {
        let mut deps = Vec::new();
        e.deps(&mut deps);
        for d in deps {
            if !available.contains(&d) && !scheduled.contains(&d) {
                let name = self.members[d].name.clone();
                self.diags.push(
                    Diagnostic::new(
                        format!("the {} of `{}` uses `{}`, which is not known yet at that point", what, field, name),
                        span,
                    )
                    .with_note(
                        "it may only use fields declared before it (or calculated fields that depend only on those)",
                    ),
                );
            }
        }
    }
}
