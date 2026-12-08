//! The extra programs of a packet with accessor members
//! (`common::accessors`), and the static storage of magic byte sequences.
//!
//! A field tagged `: Category` gets `<prog>-<FIELD>-KIND`, which puts the
//! category member's name (as written in the description) in PB-KNAME with
//! PB-A1 = 1, or PB-A1 = 0 when the value has no name, and
//! `<prog>-SET-<FIELD>-KIND`, which stores the value of the member named in
//! PB-KNAME (aliases included) with PB-A1 = 1, or leaves the field as it is
//! with PB-A1 = 0 for an unknown name. The record also gets level-88
//! condition names for it (`naming::category_conditions`).
//!
//! A field with `scale` gets `<prog>-<FIELD>-VALUE` (PB-FZ := raw times
//! factor plus offset) and `<prog>-SET-<FIELD>-VALUE` (the raw value nearest PB-FX:
//! `(PB-FX - offset) / factor` rounded half away from zero, clamped to the
//! field's width, 0 for NaN). Both compute with PB-FOP, like expressions.

use super::locals::{Locals, body};
use super::naming::{cob_literal, cob_word, field_name, hex_literal, prog};
use super::packet::{packet_linkage, program};
use crate::generators::common::Out;
use crate::generators::common::accessors::{category_members, first_names, int_bounds, scaled_members};
use crate::ir::{Category, Module, Packet, Scale};

/// A member with accessor programs: its index, getter and setter names.
pub struct Accessor {
    pub index: usize,
    pub get: String,
    pub set: String,
}

fn index_of(p: &Packet, name: &str) -> usize {
    p.members.iter().position(|m| m.name == name).expect("member of its packet")
}

/// Program names are at most 31 characters.
const MAX_NAME: usize = 31;

/// The getter and setter names of member `index` for accessor `what`
/// (`KIND`, `VALUE`): `P1-SENSOR-TEMP-VALUE` and `P1-SENSOR-SET-TEMP-VALUE`,
/// shortened to `P1-F0-VALUE` / `P1-SET-F0-VALUE` (the packet's and the
/// field's numbers) when that is too long.
fn names(module: &Module, p: &Packet, index: usize, what: &str) -> (String, String) {
    let k = module.packets.iter().position(|q| q.name == p.name).expect("packet exists");
    let w = cob_word(&p.members[index].name, MAX_NAME);
    let candidates = [
        (prog(module, &p.name), w),
        (prog(module, &p.name), format!("F{}", index)),
        (format!("P{}", k), format!("F{}", index)),
    ];
    for (base, stem) in candidates.iter().filter(|(_, s)| !s.is_empty()) {
        let set = format!("{}-SET-{}-{}", base, stem, what);
        if set.len() <= MAX_NAME {
            return (format!("{}-{}-{}", base, stem, what), set);
        }
    }
    (format!("P{}-F{}-{}", k, index, what), format!("P{}-SET-F{}-{}", k, index, what))
}

/// The members with kind accessors and their categories; a pair of names
/// already taken by another accessor is skipped.
pub fn kind_accessors<'a>(module: &'a Module, p: &'a Packet) -> Vec<(Accessor, &'a Category)> {
    let (kinds, _) = all(module, p);
    kinds
}

/// The members with value accessors and their scales.
pub fn value_accessors(module: &Module, p: &Packet) -> Vec<(Accessor, Scale)> {
    let (_, values) = all(module, p);
    values
}

type All<'a> = (Vec<(Accessor, &'a Category)>, Vec<(Accessor, Scale)>);

fn all<'a>(module: &'a Module, p: &'a Packet) -> All<'a> {
    let mut taken: Vec<String> = Vec::new();
    let mut take = |get: String, set: String| {
        if taken.contains(&get) || taken.contains(&set) {
            return None;
        }
        taken.push(get.clone());
        taken.push(set.clone());
        Some((get, set))
    };
    let mut kinds = Vec::new();
    for (m, cat) in category_members(module, p) {
        let i = index_of(p, &m.name);
        let (get, set) = names(module, p, i, "KIND");
        if let Some((get, set)) = take(get, set) {
            kinds.push((Accessor { index: i, get, set }, cat));
        }
    }
    let mut values = Vec::new();
    for (m, scale) in scaled_members(p) {
        let i = index_of(p, &m.name);
        let (get, set) = names(module, p, i, "VALUE");
        if let Some((get, set)) = take(get, set) {
            values.push((Accessor { index: i, get, set }, scale));
        }
    }
    (kinds, values)
}

/// `PB-FZ := PB-FX <op> f` through PB-FOP (`op` as PB-FOP numbers them).
fn fop(b: &mut Out, op: u32, f: f64) {
    b.line(format!("MOVE {} TO PB-FY-B", f.to_bits() as i64));
    b.line(format!("MOVE {} TO PB-OP", op));
    b.line("CALL \"PB-FOP\"");
}

/// Every accessor program of packet `p`.
pub fn accessor_programs(out: &mut Out, module: &Module, p: &Packet) {
    let (kinds, values) = all(module, p);
    let (linkage, using) = packet_linkage(module, p, false);
    let locals = Locals::default();
    for (a, cat) in &kinds {
        let m = &p.members[a.index];
        let f = field_name(a.index, &m.name);

        let mut b = body();
        b.line("MOVE SPACES TO PB-KNAME");
        b.line("MOVE 1 TO PB-A1");
        b.open(format!("EVALUATE {}", f));
        for c in first_names(cat) {
            b.open(format!("WHEN {}", c.value));
            b.line(format!("MOVE {} TO PB-KNAME", cob_literal(&c.name)));
            b.pop();
        }
        b.open("WHEN OTHER");
        b.line("MOVE 0 TO PB-A1");
        b.pop();
        b.close("END-EVALUATE");
        b.line("GOBACK.");
        program(out, &a.get, false, "", &locals, &linkage, &using, b);

        let mut b = body();
        b.line("MOVE 1 TO PB-A1");
        b.open("EVALUATE PB-KNAME");
        let mut seen: Vec<&str> = Vec::new();
        for c in &cat.members {
            if seen.contains(&c.name.as_str()) {
                continue;
            }
            seen.push(&c.name);
            b.open(format!("WHEN {}", cob_literal(&c.name)));
            b.line(format!("MOVE {} TO {}", c.value, f));
            b.pop();
        }
        b.open("WHEN OTHER");
        b.line("MOVE 0 TO PB-A1");
        b.pop();
        b.close("END-EVALUATE");
        b.line("GOBACK.");
        program(out, &a.set, false, "", &locals, &linkage, &using, b);
    }
    for (a, s) in &values {
        let m = &p.members[a.index];
        let f = field_name(a.index, &m.name);

        let mut b = body();
        b.line(format!("MOVE {} TO PB-FX", f));
        fop(&mut b, 3, s.factor);
        if s.offset != 0.0 {
            b.line("MOVE PB-FZ TO PB-FX");
            fop(&mut b, 1, s.offset);
        }
        b.line("GOBACK.");
        program(out, &a.get, false, "", &locals, &linkage, &using, b);

        let (lo, hi) = int_bounds(&m.ty);
        let mut b = body();
        if s.offset != 0.0 {
            fop(&mut b, 2, s.offset);
            b.line("MOVE PB-FZ TO PB-FX");
        }
        fop(&mut b, 4, s.factor);
        b.line(format!("MOVE {} TO PB-A1", lo));
        b.line(format!("MOVE {} TO PB-A2", hi));
        b.line("CALL \"PB-SCALE\"");
        b.line(format!("MOVE PB-Z TO {}", f));
        b.line("GOBACK.");
        program(out, &a.set, false, "", &locals, &linkage, &using, b);
    }
}

/// The byte buffers of `p` with a (non-empty) magic sequence: index, the
/// EXTERNAL item holding the sequence, and the bytes.
pub fn magic_buffers<'a>(module: &Module, p: &'a Packet) -> Vec<(usize, String, &'a [u8])> {
    let base = prog(module, &p.name);
    p.members
        .iter()
        .enumerate()
        .filter(|(_, m)| m.array.is_some())
        .filter_map(|(i, m)| m.magic_bytes().filter(|b| !b.is_empty()).map(|b| (i, format!("{}-MG{}", base, i), b)))
        .collect()
}

/// The EXTERNAL record holding `p`'s magic sequences, which a default
/// packet points at (no allocation; `-FREE` leaves them alone), or "".
pub fn magic_record(module: &Module, p: &Packet) -> String {
    let bufs = magic_buffers(module, p);
    if bufs.is_empty() {
        return String::new();
    }
    let mut s = format!("01 {}-MAGIC EXTERNAL.\n", prog(module, &p.name));
    for (_, item, bytes) in &bufs {
        s.push_str(&format!("   05 {} PIC X({}).\n", item, bytes.len()));
    }
    s
}

/// In `-INIT`: point each magic buffer at its sequence.
pub fn init_magic(b: &mut Out, module: &Module, p: &Packet) {
    for (i, item, bytes) in magic_buffers(module, p) {
        let f = field_name(i, &p.members[i].name);
        b.line(format!("MOVE {} TO {}", hex_literal(bytes), item));
        b.line(format!("SET {}-P TO ADDRESS OF {}", f, item));
        b.line(format!("MOVE {} TO {}-N", bytes.len(), f));
    }
}
