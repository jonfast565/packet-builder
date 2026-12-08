//! Analysis of one packet, as a builder that runs its passes in order:
//!
//! 1. declare every member, so expressions can refer to any of them;
//! 2. resolve array counts (they need the full name table);
//! 3. type-check calculated fields;
//! 4. lay out the wire steps, tracking alignment and decode order;
//! 5. final checks and the encode-time calculated fields.
//!
//! The struct, `build` and `finish` are here; passes 1–3 are in `declare`,
//! pass 4 in `layout`.

mod declare;
mod layout;

use std::collections::{HashMap, HashSet};

use super::consts::ConstTable;
use super::context::Ctx;
use super::cursor::Cursor;
use super::params::Sigs;
use super::versions::{VRange, version_test};
use crate::ast::{Endianness, PacketExpr, PacketItem, Span};
use crate::errors::Diagnostic;
use crate::ir::expr::TExpr;
use crate::ir::model::{Assertion, Count, Packet, Step};

pub(super) struct PacketBuilder<'a> {
    pub(super) p: &'a PacketExpr,
    pub(super) ctx: Ctx<'a>,
    pub(super) default_endian: Endianness,
    /// Count of every `Field` item, in item order (pass 2).
    pub(super) field_counts: Vec<Option<Count>>,
    pub(super) steps: Vec<Step>,
    /// Members decoded so far.
    pub(super) available: HashSet<usize>,
    /// Calculated members already given a `Calc` step.
    pub(super) scheduled: HashSet<usize>,
    pub(super) cursor: Cursor,
    pub(super) open_ended: bool,
    /// Alignment of this packet when nested (C struct rules under `align N`).
    pub(super) alignment: u64,
    /// `assert` items (pass 3) and whether each has an `Assert` step yet.
    pub(super) asserts: Vec<(Assertion, Span)>,
    pub(super) asserts_scheduled: Vec<bool>,
    /// For each field or bitfield item: its step and whether the bit offset
    /// is a whole number of bytes before and after it.
    pub(super) item_steps: HashMap<usize, ItemStep>,
    /// Whether the offset was byte aligned just before the last field step.
    pub(super) aligned_before: bool,
    /// The gate open while laying out: its step, versions and the cursor
    /// before it.
    gate: Option<(usize, VRange, Cursor)>,
    /// For members laid out in gates: the versions of each declaration;
    /// members also laid out outside any gate are in `always`.
    member_versions: HashMap<usize, Vec<VRange>>,
    always: HashSet<usize>,
    /// `ver uint8 = version`.
    version_member: Option<usize>,
}

/// Where a source item ended up: its first and last step (the window steps
/// around a field with `size n`, otherwise the field's own step).
#[derive(Debug, Clone, Copy)]
pub(super) struct ItemStep {
    pub first: usize,
    pub last: usize,
    pub aligned_before: bool,
    pub aligned_after: bool,
}

impl<'a> PacketBuilder<'a> {
    pub fn new(p: &'a PacketExpr, done: &'a HashMap<String, Packet>, sigs: &'a Sigs, consts: &'a ConstTable) -> Self {
        PacketBuilder {
            p,
            ctx: Ctx::new(p, done, sigs, consts),
            default_endian: p.endianness.clone().unwrap_or(Endianness::Le),
            field_counts: Vec::new(),
            steps: Vec::new(),
            available: HashSet::new(),
            scheduled: HashSet::new(),
            cursor: Cursor::START,
            open_ended: false,
            alignment: 1,
            asserts: Vec::new(),
            asserts_scheduled: Vec::new(),
            item_steps: HashMap::new(),
            aligned_before: true,
            gate: None,
            member_versions: HashMap::new(),
            always: HashSet::new(),
            version_member: None,
        }
    }

    pub fn build(mut self) -> Result<Packet, Vec<Diagnostic>> {
        self.declare_members();
        self.resolve_counts();
        self.resolve_calcs();
        self.resolve_derived();
        self.lay_out();
        self.finish()
    }

    /// Pass 5: final checks, then the packet.
    fn finish(mut self) -> Result<Packet, Vec<Diagnostic>> {
        let p = self.p;
        // Calculated fields that could never be evaluated.
        for item in &p.items {
            if let PacketItem::Calculated(c) = item {
                let idx = self.ctx.names[&c.name];
                if !self.scheduled.contains(&idx) && self.ctx.diags.is_empty() {
                    self.ctx
                        .diags
                        .push(Diagnostic::new(format!("calculated field `{}` depends on itself", c.name), c.span));
                }
            }
        }

        for (index, (_, span)) in self.asserts.iter().enumerate() {
            if !self.asserts_scheduled[index] && self.ctx.diags.is_empty() {
                self.ctx
                    .diags
                    .push(Diagnostic::new("this assertion uses a calculated field that depends on itself", *span));
            }
        }

        let align = self.cursor.align;
        if !align.is_aligned() {
            if align.modulus == 8 {
                self.ctx.diags.push(
                    Diagnostic::new(
                        format!(
                            "packet `{}` ends {} bit(s) into a byte; packets must be a whole number of bytes",
                            p.name, align.offset
                        ),
                        p.span,
                    )
                    .with_note(format!("add `_ u{}` as padding at the end", 8 - align.offset)),
                );
            } else {
                self.ctx.diags.push(Diagnostic::new(
                    format!("the size of packet `{}` may not be a whole number of bytes", p.name),
                    p.span,
                ).with_note("a variable-length array of bit-sized elements must have a length whose bit count is a multiple of 8 (e.g. u12[n * 2])"));
            }
        }

        let mut plan = self.finish_derived();
        // The in-band version is computed where it is written.
        plan.encode_calcs.retain(|c| Some(*c) != self.version_member);
        // Members on the wire in some versions only.
        if let Some(latest) = self.ctx.consts.latest {
            for (idx, ranges) in &self.member_versions {
                if self.always.contains(idx) {
                    continue;
                }
                let test = ranges.iter().map(|r| version_test(*r, latest)).reduce(|a, b| TExpr::Logic {
                    op: crate::ir::expr::LogicOp::Or,
                    a: Box::new(a),
                    b: Box::new(b),
                });
                self.ctx.members[*idx].present = test;
            }
        }
        if let Some(vm) = self.version_member {
            let first_gate = self.steps.iter().position(|s| matches!(s, Step::OpenGate { .. }));
            let at = self.steps.iter().position(|s| matches!(s, Step::Field { member: Some(m), .. } if *m == vm));
            if let (Some(g), Some(a)) = (first_gate, at)
                && g < a
            {
                self.ctx.diags.push(Diagnostic::new(
                    format!(
                        "`{}` carries the version, so it must come before every field that exists in some versions only",
                        self.ctx.members[vm].name
                    ),
                    p.span,
                ));
            }
        }
        if !self.ctx.diags.is_empty() {
            return Err(self.ctx.diags);
        }
        let fixed_bits = if self.open_ended { None } else { self.cursor.exact };
        let packet = Packet {
            name: p.name.clone(),
            params: self.ctx.params,
            members: self.ctx.members,
            steps: self.steps,
            encode_calcs: plan.encode_calcs,
            min_bits: self.cursor.min_bits,
            open_ended: self.open_ended,
            fixed_bits,
            alignment: if p.align.is_some() { self.alignment } else { 1 },
            asserts: self.asserts.into_iter().map(|(a, _)| a).collect(),
            derived: plan.derived,
            patches: plan.patches,
            wire_dependent: plan.wire_dependent,
            version_member: self.version_member,
            versions: None,
            version_scope: None,
        };
        Ok(packet)
    }
}
