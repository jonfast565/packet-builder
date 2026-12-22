//! Field types, as written in the source, and the items that declare fields.

use super::{ExprNode, Span, VersionRange};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endianness {
    Le,
    Be,
}

/// A field's element type, as written in the source.
#[derive(Debug, Clone, PartialEq)]
pub enum TypeNode {
    Integer8,
    UnsignedInteger8,
    Integer16,
    UnsignedInteger16,
    Integer32,
    UnsignedInteger32,
    Integer64,
    UnsignedInteger64,
    /// IEEE 754 half precision on the wire, a 32-bit float in memory.
    Float16,
    Float32,
    Float64,
    MacAddress,
    DateTime,
    Bytes, // opaque blob; element type is a byte
    /// `bool`: one byte on the wire; 0 is false, anything else true.
    Bool,
    /// `char`: one 8-bit character. `char[n]` is a fixed-size, NUL-padded string.
    Char,
    /// `string[n]` (exactly n bytes) or `string` / `string[]` (rest of input).
    Str,
    /// NUL-terminated string.
    CStr,
    /// `string(uint8)`: a string preceded by its length in bytes.
    PrefixedStr {
        prefix: Box<TypeNode>,
        endianness: Option<Endianness>,
    },
    /// Arbitrary-width integer: `u3`, `i12`, ...
    Bits {
        width: u32,
        signed: bool,
    },
    /// Reference to another packet by name.
    Packet(String),
    /// A variable-length integer.
    Varint(VarintKind),
}

impl TypeNode {
    /// Width in bits of a single element, or None for packet references.
    pub fn bit_width(&self) -> Option<u32> {
        Some(match self {
            TypeNode::UnsignedInteger8 | TypeNode::Integer8 | TypeNode::Bytes | TypeNode::Char | TypeNode::Bool => 8,
            TypeNode::Str | TypeNode::CStr | TypeNode::PrefixedStr { .. } => 8,
            TypeNode::UnsignedInteger16 | TypeNode::Integer16 | TypeNode::Float16 => 16,
            TypeNode::UnsignedInteger32 | TypeNode::Integer32 | TypeNode::Float32 => 32,
            TypeNode::UnsignedInteger64 | TypeNode::Integer64 | TypeNode::Float64 | TypeNode::DateTime => 64,
            TypeNode::MacAddress => 48,
            TypeNode::Bits { width, .. } => *width,
            TypeNode::Varint(_) => 64,
            TypeNode::Packet(_) => return None,
        })
    }

    /// (width, signed) for integer-like types.
    pub fn integer_info(&self) -> Option<(u32, bool)> {
        Some(match self {
            TypeNode::UnsignedInteger8 | TypeNode::Bytes | TypeNode::Char => (8, false),
            TypeNode::Integer8 => (8, true),
            TypeNode::UnsignedInteger16 => (16, false),
            TypeNode::Integer16 => (16, true),
            TypeNode::UnsignedInteger32 => (32, false),
            TypeNode::Integer32 => (32, true),
            TypeNode::UnsignedInteger64 => (64, false),
            TypeNode::Integer64 | TypeNode::DateTime => (64, true),
            TypeNode::Bits { width, signed } => (*width, *signed),
            TypeNode::Varint(k) => (64, k.signed()),
            _ => return None,
        })
    }
}

/// Variable-length integer encodings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarintKind {
    /// Unsigned LEB128 (protobuf `varint`): 7 bits per byte, least significant first.
    Uleb128,
    /// Signed LEB128 (DWARF, WebAssembly).
    Sleb128,
    /// Protobuf `sint`: zigzag-mapped, then unsigned LEB128.
    Zigzag,
    /// 7 bits per byte, most significant first (MIDI, ASN.1 tags).
    Vlq,
    /// QUIC (RFC 9000): a 2-bit length (1, 2, 4 or 8 bytes) and 6 to 62 bits.
    Quic,
    /// One byte below 0x80, otherwise two big-endian bytes with the top bit
    /// set: 15 bits (AOL's FDO argument lengths).
    Varint15,
}

impl VarintKind {
    pub fn signed(self) -> bool {
        matches!(self, VarintKind::Sleb128 | VarintKind::Zigzag)
    }

    /// The number the runtimes use for this encoding.
    pub fn id(self) -> u32 {
        self as u32
    }

    pub fn name(self) -> &'static str {
        match self {
            VarintKind::Uleb128 => "uleb128",
            VarintKind::Sleb128 => "sleb128",
            VarintKind::Zigzag => "zigzag",
            VarintKind::Vlq => "vlq",
            VarintKind::Quic => "quic_varint",
            VarintKind::Varint15 => "varint15",
        }
    }
}

/// How a string's characters become bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TextEncoding {
    #[default]
    Utf8,
    /// 7-bit ASCII; other characters are errors.
    Ascii,
    /// ISO-8859-1: each byte is the character with that code.
    Latin1,
    Utf16Le,
    Utf16Be,
}

impl TextEncoding {
    pub fn from_name(name: &str) -> Option<TextEncoding> {
        Some(match name {
            "utf8" => TextEncoding::Utf8,
            "ascii" => TextEncoding::Ascii,
            "latin1" => TextEncoding::Latin1,
            "utf16le" => TextEncoding::Utf16Le,
            "utf16be" => TextEncoding::Utf16Be,
            _ => return None,
        })
    }

    /// The number the runtimes use for this encoding.
    pub fn id(self) -> u32 {
        self as u32
    }

    pub fn name(self) -> &'static str {
        match self {
            TextEncoding::Utf8 => "utf8",
            TextEncoding::Ascii => "ascii",
            TextEncoding::Latin1 => "latin1",
            TextEncoding::Utf16Le => "utf16le",
            TextEncoding::Utf16Be => "utf16be",
        }
    }

    pub fn is_utf16(self) -> bool {
        matches!(self, TextEncoding::Utf16Le | TextEncoding::Utf16Be)
    }
}

/// Array length specifier on a declaration.
#[derive(Debug, Clone, PartialEq)]
pub enum ArrayLength {
    /// `[expr]`
    Expr(ExprNode),
    /// `[]` (or a bare `bytes`): everything up to the end of the input
    Remaining,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TypeExpr {
    pub id: String,
    pub expr: TypeNode,
    pub array: Option<ArrayLength>,
    pub endianness: Option<Endianness>,
    /// `align N`: pad to a multiple of N bytes (from the packet start) first.
    pub align: Option<u64>,
    /// `: Category`: the named constants this field's values come from.
    pub category: Option<(String, Span)>,
    /// `scale a offset b`: the field holds raw integers for raw * a + b.
    pub scale: Option<Scale>,
    /// `= expr`: a derived field, computed when encoding.
    pub derive: Option<ExprNode>,
    /// `placeholder value` after a derivation: a stand-in the field may hold
    /// instead of the computed value.
    pub placeholder: Option<ExprNode>,
    /// `size n [exact]`: the field occupies exactly n bytes.
    pub window: Option<WindowExpr>,
    /// `until expr`: an array ends after the element for which expr holds.
    pub until: Option<ExprNode>,
    /// `term 0x0d 0x0a [optional]`: bytes or text end at this sequence.
    pub term: Option<(Vec<u64>, bool)>,
    /// `latin1`, `utf16le`, ...: how a string's characters become bytes.
    pub encoding: Option<TextEncoding>,
    /// Arguments for a packet type's parameters.
    pub args: Vec<ExprNode>,
    /// `at [root] offset`.
    pub at: Option<AtExpr>,
    pub rules: FieldRules,
    pub span: Span,
}

/// `at [root] offset` after a field.
#[derive(Debug, Clone, PartialEq)]
pub struct AtExpr {
    pub offset: ExprNode,
    /// `at root`: from the start of the whole input rather than the packet.
    pub root: bool,
}

/// A packet parameter: `version uint8` in `packet Body(version uint8)`.
#[derive(Debug, Clone, PartialEq)]
pub struct ParamExpr {
    pub name: String,
    pub ty: TypeNode,
    pub span: Span,
}

/// `size n [exact]` after a field.
#[derive(Debug, Clone, PartialEq)]
pub struct WindowExpr {
    pub size: ExprNode,
    /// The content must fill the window exactly.
    pub exact: bool,
}

/// `name switch selector { values => arm Type, ..., _ => other Type }`.
#[derive(Debug, Clone, PartialEq)]
pub struct SwitchExpr {
    pub id: String,
    pub selector: ExprNode,
    pub arms: Vec<ArmExpr>,
    pub align: Option<u64>,
    pub window: Option<WindowExpr>,
    pub span: Span,
}

/// A selector value that picks an arm, or with `hi`, every value from `lo`
/// to `hi` (`1..5 =>`).
#[derive(Debug, Clone, PartialEq)]
pub struct ArmValue {
    pub lo: ExprNode,
    pub hi: Option<ExprNode>,
}

/// One arm of a union.
#[derive(Debug, Clone, PartialEq)]
pub struct ArmExpr {
    /// `@range`: the versions in which the arm exists.
    pub versions: Option<VersionRange>,
    /// When its values change between versions (a re-declared union): the
    /// values of each range of versions (from, to, values). Empty otherwise.
    pub by_version: Vec<(u32, u32, Vec<ArmValue>)>,
    /// The selector values that pick this arm; None for the default (`_`).
    pub values: Option<Vec<ArmValue>>,
    pub name: String,
    /// The arm's type, length and byte order; None for an empty arm.
    pub ty: Option<(TypeNode, Option<ArrayLength>, Option<Endianness>)>,
    /// Arguments for a packet arm's parameters.
    pub args: Vec<ExprNode>,
    pub span: Span,
}

/// Validation written after a field's type.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FieldRules {
    /// `: Category strict`: only the category's values are valid.
    pub strict: bool,
    pub constraint: Option<Constraint>,
    /// `lenient`: keep the value even when a check fails.
    pub lenient: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Constraint {
    /// `== value`
    Equals(ExprNode),
    /// `in lo..hi`, inclusive
    Range(ExprNode, ExprNode),
    /// `in {a, b}`: one of these values
    OneOf(Vec<ExprNode>),
    /// A different check per range of protocol versions: (versions,
    /// check), the latest first. Built by analysis from re-declarations.
    Versioned(Vec<(ExprNode, Constraint)>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitOrder {
    /// The first member occupies the most significant bits (network convention).
    Msb,
    /// The first member occupies the least significant bits (C compilers on x86).
    Lsb,
}

impl BitfieldMember {
    /// What the member holds: a boolean or an integer of its width.
    pub fn value_type(&self) -> crate::ir::ValueType {
        if self.boolean {
            crate::ir::ValueType::Bool
        } else {
            crate::ir::ValueType::Int { width: self.width, signed: self.signed }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BitfieldMember {
    /// `_` marks explicit padding.
    pub name: String,
    pub width: u32,
    pub signed: bool,
    /// `flag bool`: a one-bit member that holds a boolean.
    pub boolean: bool,
    pub category: Option<(String, Span)>,
    pub scale: Option<Scale>,
    pub rules: FieldRules,
    pub span: Span,
}

/// `scale a offset b`: a field's raw integer stands for raw * a + b.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Scale {
    pub factor: f64,
    pub offset: f64,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BitfieldExpr {
    pub id: String,
    /// Container type: a standard integer type or a `uN` type.
    pub container: TypeNode,
    pub endianness: Option<Endianness>,
    pub order: BitOrder,
    pub align: Option<u64>,
    pub members: Vec<BitfieldMember>,
    pub span: Span,
}
