//! The parse tree produced by [`crate::parser`] and consumed by [`crate::ir::analyze`].
//!
//! - `expr`: expressions ([`ExprNode`]).
//! - `types`: field types and the items that declare fields.
//! - `decls`: `const` declarations and `switch` families.

mod decls;
mod expr;
mod types;

pub use decls::*;
pub use expr::*;
pub use types::*;

/// The argument of a function over fields.
#[derive(Debug, Clone, PartialEq)]
pub enum FieldRange {
    /// `self`: the whole packet.
    Whole,
    /// `a` or `a..b` (inclusive).
    Fields(String, Option<String>),
}

/// `@2..`, `@..3`, `@2..3` or `@2` (the same as `@2..`) before a
/// declaration: the protocol versions it applies to, inclusive. An open end
/// is filled in by analysis (from 1, or until the next re-declaration or the
/// latest version).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionRange {
    pub from: Option<u32>,
    pub to: Option<u32>,
    pub span: Span,
}

/// Source location of a declaration (byte offsets into the input).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CalculatedField {
    pub name: String,
    pub data_type: TypeNode,
    pub expr: Box<ExprNode>,
    pub span: Span,
}

/// One entry of a packet body, in source order.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)] // a parse tree, built once
pub enum PacketItem {
    Field(TypeExpr),
    Bitfield(BitfieldExpr),
    Calculated(CalculatedField),
    /// `align N` on its own: pad to a multiple of N bytes from the packet start.
    Align(u64, Span),
    /// `assert expr "message"`
    Assert(AssertExpr),
    /// A tagged union.
    Switch(SwitchExpr),
    /// `@3 retries = 5`: a re-declaration that keeps the field's type and
    /// changes only its derivation or check for some versions.
    Override(OverrideExpr),
}

/// `name = expr`, `name == v` or `name in a..b` after `@range`, without a type.
#[derive(Debug, Clone, PartialEq)]
pub struct OverrideExpr {
    pub id: String,
    pub derive: Option<ExprNode>,
    pub placeholder: Option<ExprNode>,
    pub rules: FieldRules,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AssertExpr {
    pub expr: ExprNode,
    /// The expression as written, for the default message.
    pub source: String,
    pub message: Option<String>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PacketExpr {
    pub name: String,
    pub params: Vec<ParamExpr>,
    pub items: Vec<PacketItem>,
    pub endianness: Option<Endianness>,
    /// `packet P align N`: C-struct-like natural alignment, packed to N bytes.
    pub align: Option<u64>,
    /// `@range` of each item (same order as `items`).
    pub versions: Vec<Option<VersionRange>>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct PacketExprList {
    pub packets: Vec<PacketExpr>,
    /// `switch Name { ... }` families, desugared by analysis.
    pub families: Vec<FamilyDecl>,
    /// Named constants, in source order.
    pub constants: Vec<ConstDecl>,
    /// Bits in a `word` (16 unless the file says `wordsize 32`).
    pub word_size: u32,
    /// `import "file"` declarations: the path as written, and where.
    pub imports: Vec<(String, Span)>,
    pub dissectors: Vec<DissectorExpr>,
    /// `version N`: the protocol has versions 1..N, N being the latest.
    pub version: Option<(u32, Span)>,
}

/// `dissector Packet { name "...", abbrev "...", tcp.port 5190, heuristic }`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DissectorExpr {
    pub packet: String,
    /// `name "..."`, `abbrev "..."` and any other quoted option.
    pub strings: Vec<(String, String, Span)>,
    /// `table value` registrations.
    pub tables: Vec<(String, u64)>,
    pub heuristic: bool,
    pub span: Span,
}
