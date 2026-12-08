//! The `check` and `layout` commands.

use std::path::{Path, PathBuf};

use crate::{check_version, load};

pub fn check(inputs: &[PathBuf]) -> Result<(), String> {
    let mut failed = false;
    for input in inputs {
        match load(input) {
            Ok(m) => println!("{}: ok ({} packet(s))", input.display(), m.packets.len()),
            Err(e) => {
                eprint!("{}", e);
                failed = true;
            }
        }
    }
    if failed { Err(String::new()) } else { Ok(()) }
}

pub fn layout(input: &Path, only: &[String], version: Option<u32>) -> Result<(), String> {
    let module = load(input)?;
    check_version(module.versions, version)?;
    for name in only {
        if !module.packets.iter().any(|p| &p.name == name) {
            return Err(format!("no packet named `{}` in {}", name, input.display()));
        }
    }
    let fmt_bits = |bits: Option<u64>| match bits {
        None => "?".to_string(),
        Some(b) if b % 8 == 0 => format!("{}", b / 8),
        Some(b) => format!("{}.{}", b / 8, b % 8),
    };
    println!("Offsets and sizes are in bytes; 12.4 means byte 12 plus 4 bits. ? depends on the data.\n");
    for p in module.packets.iter().filter(|p| only.is_empty() || only.contains(&p.name)) {
        let size = match p.fixed_bits {
            Some(b) => format!("{} byte(s)", fmt_bits(Some(b))),
            None => format!("variable, at least {} byte(s)", fmt_bits(Some(p.min_bits))),
        };
        println!("packet {}: {}, alignment {}", p.name, size, p.alignment);
        println!("  {:>8}  {:>6}  {:<24} type", "offset", "size", "field");
        for row in module.layout_version(p, version) {
            let name = if row.nested { format!("  {}", row.name) } else { row.name.clone() };
            println!("  {:>8}  {:>6}  {:<24} {}", fmt_bits(row.offset_bits), fmt_bits(row.size_bits), name, row.kind);
        }
        for m in p.members.iter().filter(|m| matches!(m.kind, packet_builder::ir::MemberKind::Calculated(_))) {
            let note = if m.is_decode_only() { " (from `remaining`, decode only)" } else { "" };
            println!("  {:>8}  {:>6}  {:<24} calculated{}", "-", "-", m.name, note);
        }
        println!();
    }
    if only.is_empty() {
        print_constants(&module);
    }
    Ok(())
}

/// The file's named constants, after the packets.
fn print_constants(module: &packet_builder::ir::Module) {
    use packet_builder::ir::{Constant, ValueType};
    if module.constants.is_empty() && module.categories.is_empty() {
        return;
    }
    let ty = |t: &ValueType| match t {
        ValueType::Int { width, signed } => format!("{}{}", if *signed { "i" } else { "u" }, width),
        _ => String::new(),
    };
    let row = |name: &str, c: &Constant| {
        let note = c.note.as_ref().map(|n| format!("  {}", n)).unwrap_or_default();
        println!("  {:<24} {:>6}  {:>20}{}", name, ty(&c.ty), c.literal(), note);
    };
    if !module.constants.is_empty() {
        println!("constants:");
    }
    for c in &module.constants {
        row(&c.name, c);
    }
    for cat in &module.categories {
        println!("category {} ({}):", cat.name, ty(&cat.ty));
        for c in &cat.members {
            row(&format!("{}.{}", cat.name, c.name), c);
        }
    }
    println!();
}
