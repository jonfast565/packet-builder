//! C++ identifiers and types: how a module's values are spelled, and which
//! of them live on the heap.

use std::collections::HashSet;

use crate::generators::common::union::variant_name;
use crate::generators::common::{Boxes, Dialect};
use crate::ir::{Arm, Count, Member, Module, Packet, Step, TExpr, TextEncoding, ValueType, storage_for};

const KEYWORDS: &[&str] = &[
    "alignas",
    "alignof",
    "and",
    "and_eq",
    "asm",
    "auto",
    "bitand",
    "bitor",
    "bool",
    "break",
    "case",
    "catch",
    "char",
    "char8_t",
    "char16_t",
    "char32_t",
    "class",
    "compl",
    "concept",
    "const",
    "consteval",
    "constexpr",
    "constinit",
    "const_cast",
    "continue",
    "co_await",
    "co_return",
    "co_yield",
    "decltype",
    "default",
    "delete",
    "do",
    "double",
    "dynamic_cast",
    "else",
    "enum",
    "explicit",
    "export",
    "extern",
    "false",
    "float",
    "for",
    "friend",
    "goto",
    "if",
    "inline",
    "int",
    "long",
    "mutable",
    "namespace",
    "new",
    "noexcept",
    "not",
    "not_eq",
    "nullptr",
    "operator",
    "or",
    "or_eq",
    "private",
    "protected",
    "public",
    "register",
    "reinterpret_cast",
    "requires",
    "return",
    "short",
    "signed",
    "sizeof",
    "static",
    "static_assert",
    "static_cast",
    "struct",
    "switch",
    "template",
    "this",
    "thread_local",
    "throw",
    "true",
    "try",
    "typedef",
    "typeid",
    "typename",
    "union",
    "unsigned",
    "using",
    "virtual",
    "void",
    "volatile",
    "wchar_t",
    "while",
    "xor",
    "xor_eq",
    // Names the generated classes use themselves, and the standard library's.
    "decode",
    "decode_from",
    "decode_v",
    "encode",
    "encode_to",
    "encode_v",
    "to_json",
    "try_decode",
    "try_decode_v",
    "frame_len",
    "pb",
    "std",
    "NULL",
    "EOF",
    "assert",
    "errno",
    "linux",
    "unix",
    "major",
    "minor",
];

/// A C++ identifier for a member, parameter or type name.
pub fn ident(name: &str) -> String {
    if KEYWORDS.contains(&name) || name.starts_with('_') || name.contains("__") {
        format!("{}_", name.trim_start_matches('_'))
    } else {
        name.to_string()
    }
}

/// The namespace of a package name.
pub fn namespace(package: &str) -> String {
    let mut name: String = package.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
    if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
        name.insert_str(0, "p_");
    }
    ident(&name)
}

/// `std::uint16_t` and the like.
pub fn scalar_type(ty: &ValueType) -> String {
    match ty {
        ValueType::Bool => "bool".into(),
        ValueType::Int { width, signed } => {
            format!("std::{}int{}_t", if *signed { "" } else { "u" }, storage_for(*width))
        }
        ValueType::Float { width: 32 } => "float".into(),
        ValueType::Float { .. } => "double".into(),
        ValueType::Mac => "pb::Mac".into(),
        ValueType::Packet(n) | ValueType::Union(n) => ident(n),
        ValueType::Str => "std::string".into(),
    }
}

/// An `i64` as a literal (also the most negative one).
pub fn i64_literal(v: i64) -> String {
    if v == i64::MIN { "(-9223372036854775807LL - 1)".into() } else { format!("{}LL", v) }
}

/// A 64-bit literal needs a suffix, and the most negative one a spelling of its own.
pub fn int_literal(text: &str, ty: &ValueType) -> String {
    match ty {
        ValueType::Int { width: 64, signed: false } => format!("{}ULL", text),
        ValueType::Int { width: 64, signed: true } if text == "-9223372036854775808" => {
            "(-9223372036854775807LL - 1)".into()
        }
        ValueType::Int { width: 64, signed: true } => format!("{}LL", text),
        _ => text.to_string(),
    }
}

/// The count of an array that is the same for every value (`uint8[4]`).
fn constant_len(m: &Member) -> Option<usize> {
    match &m.array {
        Some(Count::Expr(TExpr::IntLit(n))) if (0..=MAX_INLINE as i64).contains(n) => Some(*n as usize),
        _ => None,
    }
}

/// Arrays of at most this many scalar elements are `std::array`s.
const MAX_INLINE: usize = 1024;

/// How a module's types are spelled: owned, or (zero-copy) with byte
/// buffers and UTF-8 text as views into the input; and which by-value
/// components are held out of line.
pub struct Types {
    pub zero_copy: bool,
    pub boxes: Boxes,
}

impl Types {
    pub fn new(module: &Module, zero_copy: bool) -> Self {
        Types { zero_copy, boxes: Boxes::new(module) }
    }

    /// A byte buffer's type.
    pub fn bytes(&self) -> &'static str {
        if self.zero_copy { "std::span<const std::byte>" } else { "std::vector<std::byte>" }
    }

    /// Whether text member `m` is a `std::string_view` into the input.
    pub fn borrows_text(&self, m: &Member) -> bool {
        self.zero_copy && m.ty == ValueType::Str && m.encoding == TextEncoding::Utf8
    }

    /// The fixed element count of an inline array member (`std::array`).
    pub fn inline_len(&self, m: &Member) -> Option<usize> {
        let scalar = m.ty.is_byte() || matches!(m.ty, ValueType::Int { .. } | ValueType::Float { .. } | ValueType::Mac);
        constant_len(m).filter(|_| scalar)
    }

    /// A packet's by-value member or arm, held out of line when it would contain itself.
    pub fn component(&self, owner: &str, name: &str, ty: String) -> String {
        if self.boxes.member(owner, name) { format!("pb::Box<{}>", ty) } else { ty }
    }

    pub fn member(&self, p: &Packet, m: &Member) -> String {
        let elem = match &m.ty {
            ValueType::Str if self.borrows_text(m) => "std::string_view".to_string(),
            t => scalar_type(t),
        };
        match (&m.array, m.ty.is_byte(), self.inline_len(m)) {
            (None, ..) => self.component(&p.name, &m.name, elem),
            (Some(_), true, Some(n)) => format!("std::array<std::byte, {}>", n),
            (Some(_), true, None) => self.bytes().into(),
            (Some(_), false, Some(n)) => format!("std::array<{}, {}>", elem, n),
            (Some(_), false, None) => format!("std::vector<{}>", elem),
        }
    }

    /// The type of what a union arm holds.
    pub fn arm_value(&self, union: &str, arm: &Arm) -> Option<String> {
        let ty = arm.ty.as_ref()?;
        let t = if arm.is_bytes() { self.bytes().to_string() } else { scalar_type(ty) };
        Some(if arm.is_bytes() { t } else { self.component(union, &arm.name, t) })
    }
}

/// `{}` for a type that would otherwise start uninitialized (numbers and
/// arrays of them). Class types are left alone: an initializer would make
/// the compiler build their destructor while a type they hold is incomplete.
pub fn zero_init(ty: &str) -> &'static str {
    let number =
        ty.starts_with("std::uint") || ty.starts_with("std::int") || ty == "float" || ty == "double" || ty == "bool";
    if number || ty.starts_with("std::array") || ty == "pb::Mac" { "{}" } else { "" }
}

/// The struct that holds one arm of union `u`.
pub fn arm_struct(u: &str, arm: &Arm) -> String {
    format!("{}_{}", ident(u), variant_name(arm))
}

/// Whether decoding and encoding `p` never allocate: every member lives in
/// the packet (or in what it contains) rather than in a vector, a string or a
/// box. Text of an encoding other than UTF-8, and any text when not
/// zero-copy, is a `std::string`.
pub fn is_heap_free(module: &Module, p: &Packet, types: &Types) -> bool {
    fn walk(module: &Module, p: &Packet, types: &Types, seen: &mut HashSet<String>) -> bool {
        if !seen.insert(p.name.clone()) {
            return true;
        }
        // Encoding a packet stored elsewhere (`at`) buffers it in a sub-writer.
        if p.steps.iter().any(|s| matches!(s, Step::At { .. })) {
            return false;
        }
        let packet_ok = |name: &str, seen: &mut HashSet<String>| {
            module.packets.iter().find(|x| x.name == name).is_none_or(|x| walk(module, x, types, seen))
        };
        p.members.iter().all(|m| {
            let t = types.member(p, m);
            if t.contains("std::vector") || t.contains("pb::Box") || t == "std::string" {
                return false;
            }
            match &m.ty {
                ValueType::Packet(n) => packet_ok(n, seen),
                ValueType::Union(n) => module.union(n).is_none_or(|u| {
                    u.arms.iter().all(|a| {
                        let held = types.arm_value(&u.name, a).unwrap_or_default();
                        let nested = !matches!(&a.ty, Some(ValueType::Packet(n)) if !packet_ok(n, seen));
                        nested && !held.contains("std::vector") && !held.contains("pb::Box")
                    })
                }),
                _ => true,
            }
        })
    }
    walk(module, p, types, &mut HashSet::new())
}

pub struct Cpp;

impl Dialect for Cpp {
    const TRUE: &'static str = "true";
    const FALSE: &'static str = "false";

    fn field(_packet: &Packet, member: &Member) -> String {
        format!("p.{}", ident(&member.name))
    }
}
