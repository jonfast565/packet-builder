//! The extra accessors packets get for some members: a category member for
//! fields tagged `: Category`, and a real number for fields with
//! `scale a offset b`. Every backend picks members with these functions, so
//! they all agree on which fields have accessors.

use crate::ir::{Category, Member, Module, Packet, Scale, ValueType};

/// Single integer members tagged with a category that is not `flags`, with
/// their category: they get `<field>_kind()` and `set_<field>_kind()`.
pub fn category_members<'a>(module: &'a Module, p: &'a Packet) -> impl Iterator<Item = (&'a Member, &'a Category)> {
    p.members.iter().filter_map(move |m| {
        let cat = module.categories.iter().find(|c| Some(c.name.as_str()) == m.category.as_deref())?;
        let single_int = m.array.is_none() && matches!(m.ty, ValueType::Int { .. });
        (single_int && !cat.flags).then_some((m, cat))
    })
}

/// Members with `scale a offset b`: they get `<field>_value()` (the raw
/// integer times `factor` plus `offset`, as a 64-bit float) and
/// `set_<field>_value(v)`, which stores `(v - offset) / factor` rounded half
/// away from zero and clamped to [`int_bounds`] (NaN stores 0).
pub fn scaled_members(p: &Packet) -> impl Iterator<Item = (&Member, Scale)> {
    p.members.iter().filter_map(|m| m.scale.map(|s| (m, s)))
}

/// The smallest and largest value of an integer member's declared width
/// (at most 32 bits for scaled members, so both are exact as f64).
pub fn int_bounds(ty: &ValueType) -> (i64, i64) {
    match ty {
        ValueType::Int { width, signed: true } => (-(1i64 << (width - 1)), (1i64 << (width - 1)) - 1),
        ValueType::Int { width, signed: false } if *width >= 64 => (0, i64::MAX),
        ValueType::Int { width, signed: false } => (0, (1i64 << width) - 1),
        _ => (0, 0),
    }
}

/// `f` as a decimal literal that always has a `.` and reads back as the same
/// f64, in parentheses when negative: `0.1`, `2.0`, `(-40.0)`, `1.0e-9`.
/// Backends whose exponents are spelled differently (`d0`, `E`) respell the
/// `e`.
pub fn float_text(f: f64) -> String {
    let s = format!("{:?}", f);
    let s = match s.split_once('e') {
        Some((m, e)) if !m.contains('.') => format!("{}.0e{}", m, e),
        Some(_) => s,
        None if s.contains('.') => s,
        None => format!("{}.0", s),
    };
    if f.is_sign_negative() { format!("({})", s) } else { s }
}

/// Categories that tag at least one member with a kind accessor, in
/// declaration order. Backends without enum types emit name lookups for
/// these only, so files without such fields keep their exact output.
pub fn tagged_categories(module: &Module) -> Vec<&Category> {
    module
        .categories
        .iter()
        .filter(|c| module.packets.iter().any(|p| category_members(module, p).any(|(_, k)| k.name == c.name)))
        .collect()
}

/// The members of `cat` that are the first with their value: what a kind
/// getter returns for that value (aliases are left out).
pub fn first_names(cat: &Category) -> Vec<&crate::ir::Constant> {
    let mut out: Vec<&crate::ir::Constant> = Vec::new();
    for m in &cat.members {
        if !out.iter().any(|v| v.value == m.value) {
            out.push(m);
        }
    }
    out
}
