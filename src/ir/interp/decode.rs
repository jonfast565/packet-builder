//! Decoding by walking a packet's steps.

use super::eval::{Env, eval, store};
use super::rt::{PbError, PbErrorKind, PbReader};
use super::value::{Struct, Value};
use super::{arguments, check, checked_members, gate_end, intern, pad, sext, versions};
use std::collections::HashMap;

use crate::ir::{BitPart, Codec, Count, Mark, Module, Packet, Step, StrMode, TextEncoding, ValueType};

/// Decode packet `name` from the start of `data`; trailing bytes are ignored.
pub fn decode(module: &Module, name: &str, data: &[u8]) -> Result<Value, PbError> {
    decode_version(module, name, data, None)
}

/// Decode as protocol `version` (None: the in-band version, or the latest).
pub fn decode_version(module: &Module, name: &str, data: &[u8], version: Option<u32>) -> Result<Value, PbError> {
    decode_args(module, name, data, version, &[])
}

/// Decode a packet that takes parameters, with `args` as their values.
pub fn decode_args(
    module: &Module,
    name: &str,
    data: &[u8],
    version: Option<u32>,
    args: &[i64],
) -> Result<Value, PbError> {
    let mut r = PbReader::new(data);
    if let Some(v) = version {
        let (min, latest) = versions(module, name);
        r.set_version(v as i64, min, latest)?;
    }
    decode_from_args(module, name, &mut r, args)
}

/// Decode packet `name` at the reader's position. Packets with parameters
/// need [`decode_from_args`].
pub fn decode_from(module: &Module, name: &str, r: &mut PbReader) -> Result<Value, PbError> {
    decode_from_args(module, name, r, &[])
}

/// Decode packet `name` at the reader's position, with `args` as the
/// values of its parameters.
pub fn decode_from_args(module: &Module, name: &str, r: &mut PbReader, args: &[i64]) -> Result<Value, PbError> {
    let p = find(module, name, r)?;
    if p.params.len() != args.len() {
        let msg = format!("packet `{}` takes {} argument(s), not {}", name, p.params.len(), args.len());
        return Err(r.error(PbErrorKind::Invalid, msg));
    }
    Ok(Value::Struct(Decoder { module, r, params: Vec::new(), latest: 1 }.packet(p, args.to_vec())?))
}

fn find<'m>(module: &'m Module, name: &str, r: &PbReader) -> Result<&'m Packet, PbError> {
    module
        .packets
        .iter()
        .find(|p| p.name == name)
        .ok_or_else(|| r.error(PbErrorKind::Invalid, format!("unknown packet `{}`", name)))
}

struct Decoder<'m, 'r, 'd> {
    module: &'m Module,
    r: &'r mut PbReader<'d>,
    /// The arguments of the packet being decoded.
    params: Vec<i64>,
    /// The latest version of the packet being decoded.
    latest: u32,
}

impl Decoder<'_, '_, '_> {
    fn env<'v>(&self, values: &'v [Value]) -> Env<'v> {
        Env { version: self.r.version_or(self.latest), ..Env::new(values, &self.params) }
    }

    fn packet(&mut self, p: &Packet, args: Vec<i64>) -> Result<Struct, PbError> {
        let outer = std::mem::replace(&mut self.params, args);
        let latest = std::mem::replace(&mut self.latest, p.version_bounds().1);
        let s = self.packet_body(p)?;
        self.params = outer;
        self.latest = latest;
        Ok(s)
    }

    fn packet_body(&mut self, p: &Packet) -> Result<Struct, PbError> {
        self.r.enter(intern(&p.name))?;
        let scope = p.version_scope.map(|s| self.r.enter_scope(s));
        let mut values: Vec<Value> = p.members.iter().map(|m| Value::default_for(self.module, m)).collect();
        let start = self.r.position_bits();
        let mut marks = HashMap::from([(Mark::PacketStart, start)]);
        let mut windows = HashMap::new();
        let mut i = 0;
        while i < p.steps.len() {
            let step = &p.steps[i];
            marks.insert(Mark::Before(i), self.r.position_bits());
            match step {
                Step::OpenGate { cond, .. } => {
                    if !eval(cond, &self.env(&values)).bool() {
                        // Skipped fields take no bytes.
                        let (end, at) = (gate_end(p, i), self.r.position_bits());
                        for k in i..end {
                            marks.insert(Mark::Before(k), at);
                            marks.insert(Mark::After(k), at);
                        }
                        i = end;
                    }
                }
                Step::CloseGate { .. } => {}
                Step::OpenWindow { size, .. } => {
                    if let Some(name) = p.steps.get(i + 1).and_then(|s| step_name(p, s)) {
                        self.r.at(intern(name));
                    }
                    let n = eval(size, &self.env(&values)).int();
                    windows.insert(i, self.r.push_limit(n)?);
                }
                Step::CloseWindow { open, exact } => {
                    if let Some(name) = p.steps.get(open + 1).and_then(|s| step_name(p, s)) {
                        self.r.at(intern(name));
                    }
                    let saved = windows.remove(open).unwrap_or(0);
                    self.r.pop_limit(saved, *exact)?;
                }
                _ => self.step(p, step, &mut values, start)?,
            }
            marks.insert(Mark::After(i), self.r.position_bits());
            // The in-band version: what the rest of the input is decoded as.
            if let Step::Field { member: Some(mi), .. } = step
                && p.version_member == Some(*mi)
            {
                let (min, latest) = p.version_bounds();
                let v = match values[*mi] {
                    Value::Int(v) => v as i64,
                    _ => 0,
                };
                self.r.set_version(v, min, latest)?;
            }
            for mi in checked_members(step) {
                for c in p.members[mi].enforced_checks() {
                    check(&c.cond, &c.message, &self.env(&values), |m| self.r.error(PbErrorKind::Constraint, m))?;
                }
            }
            i += 1;
        }
        marks.insert(Mark::PacketEnd, self.r.position_bits());
        // Derived fields must hold what their expressions give.
        for &mi in &p.derived {
            let m = &p.members[mi];
            let (false, Some(e)) = (m.lenient, m.derived_expr()) else { continue };
            // The in-band version is adopted, not verified; a member some
            // versions lack keeps its default there.
            if p.version_member == Some(mi) || m.present.as_ref().is_some_and(|t| !eval(t, &self.env(&values)).bool()) {
                continue;
            }
            let base = self.env(&values);
            let r: &PbReader = self.r;
            let sum = |a, f, t, hf, ht| r.checksum(a, f, t, hf, ht);
            let env = Env { marks: Some(&marks), checksum: Some(&sum), ..base };
            let want = eval(e, &env).int();
            let got = match values[mi] {
                Value::Int(v) => v as i64,
                _ => 0,
            };
            if got != want {
                self.r.at(intern(&m.name));
                let msg = format!("`{}` is {} but the data gives {}", m.name, got, want);
                return Err(self.r.error(PbErrorKind::Mismatch, msg));
            }
        }
        if let Some(entered) = scope {
            self.r.leave_scope(entered);
        }
        self.r.leave();
        Ok(Struct { packet: p.name.clone(), fields: p.members.iter().map(|m| m.name.clone()).zip(values).collect() })
    }

    fn count(&mut self, e: &crate::ir::TExpr, values: &[Value], elem_bits: u64) -> Result<usize, PbError> {
        let n = eval(e, &self.env(values)).int();
        self.r.count(n, elem_bits)
    }

    fn step(&mut self, p: &Packet, step: &Step, values: &mut [Value], start: usize) -> Result<(), PbError> {
        match step {
            Step::Align { bytes } => {
                let skip = pad(self.r.position_bits() - start, *bytes as usize * 8);
                self.r.skip_bits(skip)
            }
            Step::Assert { index } => {
                self.r.at("");
                let a = &p.asserts[*index];
                check(&a.cond, &a.message, &self.env(values), |m| self.r.error(PbErrorKind::Constraint, m))
            }
            Step::Calc { member } => {
                let m = &p.members[*member];
                if let Some(e) = m.calc_expr() {
                    let env = Env { remaining: Some(self.r.remaining_bytes()), ..self.env(values) };
                    values[*member] = store(eval(e, &env), &m.ty);
                }
                Ok(())
            }
            Step::Field { member, codec, array, ty } => {
                let name = member.map(|i| p.members[i].name.as_str()).unwrap_or("_");
                self.r.at(intern(name));
                match (member, codec) {
                    (Some(mi), Codec::Str(mode)) => {
                        let enc = p.members[*mi].encoding;
                        values[*mi] = self.string(values, mode, array.as_ref(), enc)?;
                    }
                    (None, codec) => {
                        let bits = codec.bits() as usize;
                        let skip = match array {
                            None => bits,
                            Some(Count::Expr(e)) => self.count(e, values, bits as u64)? * bits,
                            Some(Count::Remaining) => self.r.remaining_bits(),
                            // Rejected by the analysis for padding.
                            Some(Count::Until(_) | Count::Terminated { .. }) => 0,
                        };
                        self.r.skip_bits(skip)?;
                    }
                    (Some(mi), codec) => {
                        values[*mi] = match array {
                            None => self.elem(values, codec, ty)?,
                            Some(count) => self.array(values, ty, codec, count)?,
                        };
                    }
                }
                Ok(())
            }
            Step::Bitfield { name, container, container_width, parts } => {
                self.r.at(intern(name));
                self.bitfield(values, container, *container_width, parts)?;
                // `flag bool` members: any nonzero bit is true.
                for part in parts.iter().filter(|part| p.members[part.member].ty == ValueType::Bool) {
                    values[part.member] = Value::Bool(values[part.member] != Value::Int(0));
                }
                Ok(())
            }
            Step::Switch { member, selector, arms } => {
                let m = &p.members[*member];
                self.r.at(intern(&m.name));
                let sel = eval(selector, &self.env(values)).int();
                let Some(arm) = arms.iter().find(|a| a.values.contains(&sel)).or(arms.iter().find(|a| a.default))
                else {
                    return Err(self.r.error(PbErrorKind::Invalid, format!("no arm of `{}` for {}", m.name, sel)));
                };
                let value = match (&arm.ty, &arm.codec, &arm.count) {
                    (None, ..) => None,
                    (Some(_), _, Some(count)) => {
                        let n = match count {
                            Count::Expr(e) => self.count(e, values, 8)?,
                            _ => self.r.remaining_bits() / 8,
                        };
                        Some(Box::new(Value::Bytes(self.r.read_bytes(n)?)))
                    }
                    (Some(ty), Some(codec), None) => Some(Box::new(self.elem(values, codec, ty)?)),
                    _ => None,
                };
                values[*member] = Value::Variant { arm: arm.name.clone(), value };
                Ok(())
            }
            Step::At { member, target, offset, root } => {
                self.r.at(intern(&p.members[*member].name));
                let off = eval(offset, &self.env(values)).int();
                let saved = self.r.jump(if *root { 0 } else { start }, off)?;
                values[*member] = self.elem(values, &Codec::Packet(target.clone()), &p.members[*member].ty)?;
                self.r.jump_back(saved);
                Ok(())
            }
            Step::OpenWindow { .. } | Step::CloseWindow { .. } | Step::OpenGate { .. } | Step::CloseGate { .. } => {
                Ok(())
            }
        }
    }

    fn elem(&mut self, values: &[Value], codec: &Codec, ty: &ValueType) -> Result<Value, PbError> {
        let raw = match codec {
            Codec::Bytes { nbytes, endian } => self.r.read_uint(*nbytes, *endian == crate::ast::Endianness::Le)?,
            Codec::Bits { width } => self.r.read_bits(*width)?,
            Codec::Float { width: 16, endian } => {
                let raw = self.r.read_uint(2, *endian == crate::ast::Endianness::Le)?;
                return Ok(Value::Float(super::rt::pb_f16_to_f32(raw as u16) as f64));
            }
            Codec::Float { width: 32, endian } => {
                let raw = self.r.read_uint(4, *endian == crate::ast::Endianness::Le)?;
                return Ok(Value::Float(f32::from_bits(raw as u32) as f64));
            }
            Codec::Float { endian, .. } => {
                let raw = self.r.read_uint(8, *endian == crate::ast::Endianness::Le)?;
                return Ok(Value::Float(f64::from_bits(raw)));
            }
            Codec::Mac => return Ok(Value::Bytes(self.r.read_bytes(6)?)),
            Codec::Varint(kind) => self.r.read_varint(kind.id())?,
            Codec::Packet(target) => {
                let p = find(self.module, &target.name, self.r)?;
                let args = arguments(self.module, target, &self.env(values));
                return Ok(Value::Struct(self.packet(p, args)?));
            }
            Codec::Str(_) => unreachable!("strings are decoded by Decoder::string"),
        };
        Ok(int_value(raw, ty))
    }

    fn array(&mut self, values: &[Value], ty: &ValueType, codec: &Codec, count: &Count) -> Result<Value, PbError> {
        let ebits = codec.min_elem_bits();
        let n = match count {
            Count::Expr(e) => Some(self.count(e, values, ebits)?),
            Count::Terminated { term, optional } => return Ok(Value::Bytes(self.r.read_until(term, *optional)?)),
            Count::Until(cond) => {
                let mut items = Vec::new();
                while self.r.remaining_bits() > 0 {
                    self.r.at_index(items.len());
                    let item = self.elem(values, codec, ty)?;
                    let stop = eval(cond, &Env { last: Some(&item), ..self.env(values) }).bool();
                    items.push(item);
                    if stop {
                        break;
                    }
                }
                if ty.is_byte() {
                    let bytes = items.iter().map(|v| if let Value::Int(i) = v { *i as u8 } else { 0 }).collect();
                    return Ok(Value::Bytes(bytes));
                }
                return Ok(Value::List(items));
            }
            Count::Remaining => None,
        };
        if ty.is_byte() {
            let n = n.unwrap_or(self.r.remaining_bits() / 8);
            return Ok(Value::Bytes(self.r.read_bytes(n)?));
        }
        let mut items = Vec::new();
        match n {
            Some(n) => {
                for i in 0..n {
                    self.r.at_index(i);
                    items.push(self.elem(values, codec, ty)?);
                }
            }
            None => {
                while self.r.remaining_bits() > 0 {
                    self.r.at_index(items.len());
                    items.push(self.elem(values, codec, ty)?);
                }
            }
        }
        Ok(Value::List(items))
    }

    fn string(
        &mut self,
        values: &[Value],
        mode: &StrMode,
        array: Option<&Count>,
        enc: TextEncoding,
    ) -> Result<Value, PbError> {
        let raw = match (mode, array) {
            (StrMode::CString, _) => self.r.read_cstring()?,
            (StrMode::Terminated { term, optional }, _) => self.r.read_until(term, *optional)?,
            (StrMode::Prefixed { prefix, .. }, _) => {
                let n = match self.elem(values, prefix, &ValueType::Int { width: 64, signed: false })? {
                    Value::Int(v) => v as i64,
                    _ => 0,
                };
                let n = self.r.count(n, 8)?;
                self.r.read_bytes(n)?
            }
            (_, Some(Count::Expr(e))) => {
                let n = self.count(e, values, 8)?;
                self.r.read_bytes(n)?
            }
            _ => {
                let n = self.r.remaining_bits() / 8;
                self.r.read_bytes(n)?
            }
        };
        Ok(Value::Str(self.r.text(raw, enc.id(), *mode == StrMode::Padded)?))
    }

    fn bitfield(
        &mut self,
        values: &mut [Value],
        container: &Codec,
        container_width: u32,
        parts: &[BitPart],
    ) -> Result<(), PbError> {
        let c = match container {
            Codec::Bytes { nbytes, endian } => self.r.read_uint(*nbytes, *endian == crate::ast::Endianness::Le)?,
            _ => self.r.read_bits(container_width)?,
        };
        for part in parts {
            let bits = (c >> part.shift) & crate::generators::common::mask(part.width);
            values[part.member] =
                if part.signed { Value::Int(sext(bits, part.width) as i128) } else { Value::Int(bits as i128) };
        }
        Ok(())
    }
}

/// A raw integer read from the wire as a value of type `ty`.
fn int_value(raw: u64, ty: &ValueType) -> Value {
    match ty {
        ValueType::Int { width, signed: true } => Value::Int(sext(raw, *width) as i128),
        ValueType::Bool => Value::Bool(raw != 0),
        _ => Value::Int(raw as i128),
    }
}

/// The field a step reads, for error paths.
pub(super) fn step_name<'p>(p: &'p Packet, step: &'p Step) -> Option<&'p str> {
    match step {
        Step::Field { member: Some(m), .. } | Step::Switch { member: m, .. } => Some(&p.members[*m].name),
        Step::Field { member: None, .. } => Some("_"),
        Step::Bitfield { name, .. } => Some(name),
        _ => None,
    }
}
