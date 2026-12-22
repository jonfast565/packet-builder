//! A validated packet: its members, wire steps and what coding it needs.

use std::collections::HashSet;

use super::{Member, Step, ValueType, Versions};
use crate::ir::expr::{Mark, TExpr};

#[derive(Debug, Clone)]
pub struct Packet {
    pub name: String,
    /// Values passed in by the containing packet (`packet Body(version uint8)`).
    pub params: Vec<Param>,
    /// Struct members in declaration order (stored fields, bitfield members,
    /// calculated fields). Padding is not a member.
    pub members: Vec<Member>,
    /// Wire steps in order. Encoding walks the same list and skips `Calc`.
    pub steps: Vec<Step>,
    /// Calculated members that encoding needs (because a length depends on
    /// them), in an order where dependencies come first.
    pub encode_calcs: Vec<usize>,
    /// Smallest possible encoded size in bits.
    pub min_bits: u64,
    /// True if the last field consumes the rest of the input.
    pub open_ended: bool,
    /// Encoded size in bits when it does not depend on the data.
    pub fixed_bits: Option<u64>,
    /// Alignment in bytes of the packet when nested (from `packet P align N`).
    pub alignment: u64,
    /// `assert` items, in source order (`Step::Assert` refers to them).
    pub asserts: Vec<Assertion>,
    /// Derived members, which decoding verifies after the last step.
    pub derived: Vec<usize>,
    /// Derived members whose value depends on the encoded bytes (`sizeof`,
    /// `offsetof`, checksums): encoding writes a placeholder and patches it
    /// after the last step, in this order.
    pub patches: Vec<usize>,
    /// Members only known after encoding the body: `patches` and the
    /// calculated members that depend on them.
    pub wire_dependent: Vec<usize>,
    /// A member derived from `version` (`ver uint8 = version`): decoding
    /// adopts its value as the reader's version, encoding takes the
    /// writer's (or, if the caller gave none, the member's).
    pub version_member: Option<usize>,
    /// The versions this packet is coded in, for generated code: the
    /// module's (`Module::versions`), or its family's own (`version N` in a
    /// `switch` block).
    pub versions: Option<Versions>,
    /// In a module with families that have versions of their own: which
    /// versions this packet uses (0 the file's, k the k-th such family's).
    /// Readers and writers keep one version per scope: coding a packet
    /// enters its scope (`enter_scope`), and a scope entered from another
    /// one starts without a version (latest, or what the data carries).
    /// None otherwise, and generated code then does nothing.
    pub version_scope: Option<u32>,
}

/// A packet parameter: an integer the containing packet passes in. It is
/// not stored; expressions read it as `TExpr::Param`.
#[derive(Debug, Clone, PartialEq)]
pub struct Param {
    pub name: String,
    pub ty: ValueType,
}

/// A nested packet and the arguments for its parameters: i64 expressions
/// over the containing packet, converted to the parameter types (`types`).
#[derive(Debug, Clone, PartialEq)]
pub struct PacketRef {
    pub name: String,
    pub args: Vec<TExpr>,
    pub types: Vec<ValueType>,
}

impl PacketRef {
    pub fn new(name: &str) -> Self {
        PacketRef { name: name.to_string(), args: Vec::new(), types: Vec::new() }
    }

    /// Each argument with the type of its parameter.
    pub fn typed_args(&self) -> impl Iterator<Item = (&TExpr, &ValueType)> {
        self.args.iter().zip(&self.types)
    }
}

/// `assert cond "message"`.
#[derive(Debug, Clone)]
pub struct Assertion {
    pub cond: TExpr,
    pub message: String,
}

impl Packet {
    /// True if decoding/encoding needs the packet's start position.
    pub fn uses_align(&self) -> bool {
        self.steps.iter().any(|s| matches!(s, Step::Align { .. }))
    }

    /// Members that encoding evaluates up front (calculated members lengths
    /// need, and derived members that only depend on values), with their
    /// expressions, dependencies first.
    pub fn encode_calc_members(&self) -> impl Iterator<Item = (&Member, &TExpr)> {
        self.encode_calcs.iter().filter_map(|&c| {
            let m = &self.members[c];
            m.calc_expr().or(m.derived_expr()).map(|e| (m, e))
        })
    }

    /// True if `e` reads a member only known after encoding the body; such
    /// length checks and assertions are skipped when encoding.
    pub fn depends_on_wire(&self, e: &TExpr) -> bool {
        let mut deps = Vec::new();
        e.deps(&mut deps);
        deps.iter().any(|d| self.wire_dependent.contains(d))
    }

    /// The versions generated code accepts: (min, latest); (1, 1) without versions.
    pub fn version_bounds(&self) -> (u32, u32) {
        self.versions.map(|v| (v.min, v.latest)).unwrap_or((1, 1))
    }

    /// The indices of the steps inside a version gate.
    pub fn gated_steps(&self) -> HashSet<usize> {
        let mut out = HashSet::new();
        let mut depth = 0usize;
        for (i, s) in self.steps.iter().enumerate() {
            match s {
                Step::OpenGate { .. } => depth += 1,
                Step::CloseGate { .. } => depth = depth.saturating_sub(1),
                _ if depth > 0 => {
                    out.insert(i);
                }
                _ => {}
            }
        }
        out
    }

    /// The step that reads or writes stored member `member` (the first, for
    /// a member declared again for other versions).
    pub fn field_step(&self, member: usize) -> Option<usize> {
        self.field_steps(member).first().copied()
    }

    /// Every step that reads or writes stored member `member`: one per
    /// declaration (several for one declared again for other versions).
    pub fn field_steps(&self, member: usize) -> Vec<usize> {
        let at = |s: &Step| matches!(s, Step::Field { member: Some(m), .. } if *m == member);
        self.steps.iter().enumerate().filter(|(_, s)| at(s)).map(|(i, _)| i).collect()
    }

    /// The test of the gate step `step` is in, if any.
    pub fn gate_of(&self, step: usize) -> Option<&TExpr> {
        let mut open = None;
        for (i, s) in self.steps.iter().enumerate().take(step + 1) {
            match s {
                Step::OpenGate { cond, .. } => open = Some(cond),
                Step::CloseGate { .. } if i < step => open = None,
                _ => {}
            }
        }
        open
    }

    /// The `CloseGate` step of the gate opened at step `open`.
    pub fn gate_end(&self, open: usize) -> usize {
        (open..self.steps.len())
            .find(|&i| matches!(self.steps[i], Step::CloseGate { open: o } if o == open))
            .unwrap_or(self.steps.len())
    }

    /// The positions decoding (`encoding == false`) or encoding records: the
    /// marks read by verified or patched derived fields, and the position of
    /// each patched field.
    pub fn marks(&self, encoding: bool) -> Vec<Mark> {
        let mut out = Vec::new();
        let members: &[usize] = if encoding { &self.patches } else { &self.derived };
        for &m in members {
            let member = &self.members[m];
            if !encoding && member.lenient {
                continue;
            }
            if let Some(e) = member.derived_expr() {
                e.marks(&mut out);
            }
            if encoding {
                // Every declaration's position (one per version range).
                out.extend(self.field_steps(m).into_iter().map(Mark::Before));
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Members that some protocol versions do not have. Decoding one of
    /// those versions leaves them at their default (`== value` included).
    pub fn gated_members(&self) -> impl Iterator<Item = &Member> {
        self.members.iter().filter(|m| m.present.is_some())
    }

    /// True if decoding must start from the packet's defaults, not zeros:
    /// a gated member has a default that is not zero (or is a packet, which
    /// may hold one).
    pub fn starts_from_defaults(&self) -> bool {
        self.gated_members().any(|m| {
            m.magic().is_some()
                || m.magic_bytes().is_some()
                || (m.array.is_none() && matches!(m.ty, ValueType::Packet(_)))
        })
    }

    /// True if decoding or encoding needs the packet's start position
    /// (`pb_start`): for alignment, or for a mark.
    pub fn needs_start(&self, encoding: bool) -> bool {
        self.uses_align()
            || self.marks(encoding).contains(&Mark::PacketStart)
            || self.steps.iter().any(|s| matches!(s, Step::At { root: false, .. }))
    }
}
