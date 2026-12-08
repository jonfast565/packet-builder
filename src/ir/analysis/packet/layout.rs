//! Pass 4: lay out the wire steps, tracking alignment, version gates and
//! decode order.

use std::collections::HashMap;

use super::{ItemStep, PacketBuilder};
use crate::ast::{CalculatedField, PacketItem, TypeExpr, TypeNode};
use crate::errors::Diagnostic;
use crate::ir::analysis::cursor::const_factor;
use crate::ir::analysis::types::{field_value_type, natural_align};
use crate::ir::analysis::versions::{VRange, version_test};
use crate::ir::model::{Codec, Count, Step, StrMode, ValueType};

impl<'a> PacketBuilder<'a> {
    /// Pass 4: layout, alignment and decode order.
    pub(super) fn lay_out(&mut self) {
        let p = self.p;
        let last_stored = p
            .items
            .iter()
            .rposition(|it| matches!(it, PacketItem::Field(_) | PacketItem::Bitfield(_) | PacketItem::Switch(_)));
        let mut field_no = 0usize;

        // A member declared again for later versions is only known once its
        // last declaration is laid out.
        let mut last_decl = HashMap::<usize, usize>::new();
        for (item_idx, item) in p.items.iter().enumerate() {
            for idx in self.item_members(item) {
                last_decl.insert(idx, item_idx);
            }
        }
        self.schedule_calcs();
        for (item_idx, item) in p.items.iter().enumerate() {
            let range = p
                .versions
                .get(item_idx)
                .copied()
                .flatten()
                .map(|r| VRange { from: r.from.unwrap_or(1), to: r.to.unwrap_or(u32::MAX) });
            if !matches!(item, PacketItem::Calculated(_) | PacketItem::Assert(_) | PacketItem::Override(_)) {
                self.enter_gate(range);
                self.note_versions(item, range);
            }
            match item {
                PacketItem::Calculated(c) => self.place_remaining_calc(c),
                PacketItem::Assert(_) | PacketItem::Override(_) => {}
                PacketItem::Align(bytes, span) => {
                    if self.open_ended {
                        self.ctx.diags.push(Diagnostic::new(
                            "`align` follows a field that consumes the rest of the input",
                            *span,
                        ));
                    }
                    self.cursor.pad_to(*bytes, &mut self.steps);
                }
                PacketItem::Field(f) if f.at.is_some() => {
                    field_no += 1;
                    self.lay_out_at(f);
                    self.note_item(item_idx);
                }
                PacketItem::Field(f) => {
                    let count = self.field_counts[field_no].clone();
                    field_no += 1;
                    let window = self.open_window(f.window.as_ref(), f.span, &f.id);
                    self.lay_out_field(f, count, Some(item_idx) == last_stored || window.is_some());
                    self.close_window(window);
                    self.note_item(item_idx);
                }
                PacketItem::Switch(sw) => {
                    if let Some(pad) = sw.align {
                        self.cursor.pad_to(pad, &mut self.steps);
                    }
                    let window = self.open_window(sw.window.as_ref(), sw.span, &sw.id);
                    self.lay_out_switch(sw, Some(item_idx) == last_stored || window.is_some());
                    self.close_window(window);
                    self.note_item(item_idx);
                }
                PacketItem::Bitfield(b) => {
                    self.lay_out_bitfield(b);
                    self.note_item(item_idx);
                }
            }
            for idx in self.item_members(item) {
                if last_decl.get(&idx) != Some(&item_idx) {
                    self.available.remove(&idx);
                }
            }
            // Calculated fields and assertions run outside gates, once the
            // gate that may define their inputs is closed.
            if self.gate.is_none() {
                self.schedule_calcs();
            }
        }
        self.enter_gate(None);

        // C-style tail padding: the size is a multiple of the packet's alignment.
        if p.align.is_some() && !self.open_ended {
            self.cursor.pad_to(self.alignment, &mut self.steps);
        }
    }

    /// Close the open gate unless it is for `range`, then open one for
    /// `range` (none when it is for every version).
    fn enter_gate(&mut self, range: Option<VRange>) {
        if self.gate.map(|(_, r, _)| r) == range {
            return;
        }
        if let Some((open, _, before)) = self.gate.take() {
            self.steps.push(Step::CloseGate { open });
            self.cursor = before.join(self.cursor);
            self.schedule_calcs();
        }
        if let Some(r) = range {
            let latest = self.ctx.consts.latest.unwrap_or(r.to);
            self.gate = Some((self.steps.len(), r, self.cursor));
            self.steps.push(Step::OpenGate { from: r.from, to: r.to, cond: version_test(r, latest) });
        }
    }

    /// The stored members an item lays out.
    fn item_members(&self, item: &PacketItem) -> Vec<usize> {
        let names: Vec<&str> = match item {
            PacketItem::Field(f) if f.id != "_" => vec![&f.id],
            PacketItem::Switch(sw) => vec![&sw.id],
            PacketItem::Bitfield(b) => b.members.iter().filter(|m| m.name != "_").map(|m| m.name.as_str()).collect(),
            _ => Vec::new(),
        };
        names.into_iter().filter_map(|n| self.ctx.names.get(n).copied()).collect()
    }

    /// Record the versions the members an item lays out exist in.
    fn note_versions(&mut self, item: &PacketItem, range: Option<VRange>) {
        for idx in self.item_members(item) {
            match range {
                Some(r) => self.member_versions.entry(idx).or_default().push(r),
                None => {
                    self.always.insert(idx);
                }
            }
        }
    }

    /// A calculated field that reads `remaining` is evaluated where it is
    /// declared, since its value depends on the position; what else it uses
    /// must be known by then.
    fn place_remaining_calc(&mut self, c: &CalculatedField) {
        let idx = self.ctx.names[&c.name];
        let Some(e) = self.ctx.members[idx].calc_expr().filter(|e| e.uses_remaining()).cloned() else {
            return;
        };
        let (available, scheduled) = (self.available.clone(), self.scheduled.clone());
        self.ctx.require_available(&e, &available, &scheduled, c.span, "value", &c.name);
        self.scheduled.insert(idx);
        self.steps.push(Step::Calc { member: idx });
    }

    /// Record where the field just laid out ended up.
    fn note_item(&mut self, item: usize) {
        let last = self.steps.len().saturating_sub(1);
        let (first, aligned_before) = match self.steps.last() {
            Some(Step::CloseWindow { open, .. }) => (*open, true),
            _ => (last, self.aligned_before),
        };
        let aligned_after = self.cursor.align.is_aligned();
        self.item_steps.insert(item, ItemStep { first, last, aligned_before, aligned_after });
    }

    /// Add `Calc` and `Assert` steps whose inputs are now known.
    fn schedule_calcs(&mut self) {
        self.ctx.schedule_calcs(&mut self.steps, &self.available, &mut self.scheduled);
        for (index, (a, _)) in self.asserts.iter().enumerate() {
            let mut deps = Vec::new();
            a.cond.deps(&mut deps);
            if !self.asserts_scheduled[index]
                && deps.iter().all(|d| self.available.contains(d) || self.scheduled.contains(d))
            {
                self.asserts_scheduled[index] = true;
                self.steps.push(Step::Assert { index });
            }
        }
    }

    /// Padding requested before a field: its explicit `align N`, and under
    /// `packet P align N` its natural alignment. None when nothing applies, so
    /// that packed bit fields are left alone.
    pub(in crate::ir::analysis) fn requested_padding(&mut self, t: &TypeNode, explicit: Option<u64>) -> Option<u64> {
        let mut a = explicit;
        if let Some(pack) = self.p.align {
            let n = natural_align(t, self.ctx.done).min(pack).max(1);
            self.alignment = self.alignment.max(n);
            if n > 1 {
                a = Some(a.unwrap_or(1).max(n));
            }
        }
        a
    }

    fn lay_out_field(&mut self, f: &TypeExpr, count: Option<Count>, is_last: bool) {
        let p = self.p;
        let member = if f.id == "_" { None } else { self.ctx.names.get(&f.id).copied() };
        let ty = field_value_type(f);
        if let Some(pad) = self.requested_padding(&f.expr, f.align) {
            self.cursor.pad_to(pad, &mut self.steps);
        }

        if self.open_ended {
            self.ctx.diags.push(Diagnostic::new(
                format!("field `{}` follows a field that consumes the rest of the input", f.id),
                f.span,
            ));
        }

        // Lengths must only use values already decoded.
        if let Some(Count::Expr(e) | Count::Until(e)) = &count {
            self.ctx.require_available(e, &self.available, &self.scheduled, f.span, "length", &f.id);
        }
        if matches!(count, Some(Count::Remaining)) {
            if !is_last {
                self.ctx.diags.push(
                    Diagnostic::new(
                        format!("`{}` has no length, so it must be the last field of `{}`", f.id, p.name),
                        f.span,
                    )
                    .with_note("give it a length such as bytes[len], or move it to the end"),
                );
            }
            self.open_ended = true;
        }

        if f.id == "_" && !matches!(ty, ValueType::Int { .. }) {
            self.ctx.diags.push(Diagnostic::new("padding (`_`) must have an integer or bytes type", f.span));
        }

        if let ValueType::Packet(name) = &ty {
            self.check_nested(f, name, count.is_some(), is_last);
        }

        let align = self.cursor.align;
        self.aligned_before = align.is_aligned();
        let mut codec = if ty == ValueType::Str {
            self.ctx.string_codec(f, &self.default_endian, align)
        } else {
            self.ctx.codec_for(&f.expr, f.endianness.clone(), &self.default_endian, align, f.span, &f.id)
        };
        if let Codec::Packet(r) = &mut codec {
            *r = self.packet_ref(&r.name, &f.args, f.span, &f.id);
        }
        let (elem_bits, elem_fixed) = match &codec {
            // A packet analyzed later (it contains this one) has at least
            // one byte when it is in an array.
            Codec::Packet(r) => match self.ctx.done.get(&r.name) {
                Some(nested) => (nested.min_bits, nested.fixed_bits),
                None => (if count.is_some() { 8 } else { 0 }, None),
            },
            Codec::Str(StrMode::Padded | StrMode::Exact) => (8, Some(8)),
            Codec::Str(StrMode::Prefixed { width, .. }) => (*width as u64, None),
            Codec::Str(StrMode::CString | StrMode::Terminated { .. }) => (8, None),
            Codec::Varint(_) => (8, None),
            c => (c.bits() as u64, Some(c.bits() as u64)),
        };
        // Advance alignment and the exact offset.
        match &count {
            None => self.cursor.advance(elem_bits, elem_fixed, 1),
            Some(Count::Expr(e)) => match e.const_int() {
                Some(n) if n >= 0 => self.cursor.advance(elem_bits, elem_fixed, n as u64),
                _ => self.cursor.advance_unknown(elem_bits.wrapping_mul(const_factor(e))),
            },
            Some(Count::Remaining | Count::Until(_)) => self.cursor.advance_unknown(elem_bits),
            Some(Count::Terminated { term, optional }) => {
                let min = if *optional { 0 } else { term.len() as u64 * 8 };
                self.cursor.advance(min, None, 1);
                self.cursor.advance_unknown(8);
            }
        }

        self.steps.push(Step::Field { member, ty, codec, array: count });
        if let Some(m) = member {
            self.available.insert(m);
        }
    }

    /// Rules for a field whose type is another packet.
    fn check_nested(&mut self, f: &TypeExpr, name: &str, is_array: bool, is_last: bool) {
        if f.endianness.is_some() {
            self.ctx.diags.push(Diagnostic::new(
                format!("endianness on `{}` has no effect; set it on packet `{}` instead", f.id, name),
                f.span,
            ));
        }
        let Some(nested) = self.ctx.done.get(name) else { return };
        if nested.open_ended && (!is_last || is_array) {
            self.ctx.diags.push(Diagnostic::new(
                format!("packet `{}` consumes the rest of the input, so `{}` must be a single, last field", name, f.id),
                f.span,
            ));
        }
        if nested.open_ended {
            self.open_ended = true;
        }
        if is_array && nested.min_bits < 8 {
            self.ctx.diags.push(Diagnostic::new(
                format!("packet `{}` can be empty, so it cannot be used in the array `{}`", name, f.id),
                f.span,
            ));
        }
    }
}
