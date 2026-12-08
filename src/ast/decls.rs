//! `const` declarations and `switch` families.

use super::{ArmExpr, ExprNode, PacketExpr, Span, TypeNode, VersionRange, WindowExpr};

/// How a constant's value was written, so generated code can keep the spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Radix {
    #[default]
    Dec,
    Hex,
    Bin,
}

/// One named value: `NAME = expr "note"`.
#[derive(Debug, Clone, PartialEq)]
pub struct ConstItem {
    /// `@range` on a category member.
    pub versions: Option<VersionRange>,
    pub name: String,
    pub value: ExprNode,
    pub note: Option<String>,
    pub radix: Radix,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ConstKind {
    /// `const NAME type = value`
    Single(ConstItem),
    /// `const Category type { a = 1, b = 2 }`
    Group(Vec<ConstItem>),
    /// `const Name = Parent in lo..hi` or `const Name = Parent { a, b }`: some of
    /// another category's members, as a category of their own.
    Subset { parent: String, pick: SubsetPick },
}

/// Which members of its parent a named range keeps.
#[derive(Debug, Clone, PartialEq)]
pub enum SubsetPick {
    /// The members whose value is in `lo..=hi`.
    Range(ExprNode, ExprNode),
    /// These members, by name.
    Names(Vec<(String, Span)>),
}

/// A file-level `const` declaration.
#[derive(Debug, Clone, PartialEq)]
pub struct ConstDecl {
    /// `@range` before `const`.
    pub versions: Option<VersionRange>,
    pub name: String,
    pub ty: TypeNode,
    pub kind: ConstKind,
    /// `flags`: the category's members are bits of one word.
    pub flags: bool,
    pub span: Span,
}

/// A family of packets that share a header (`switch Name { ... }` at the top
/// level). Analysis turns it into ordinary packets: one per member
/// (`Name_Member`) and `Name` itself, the header and a union of the members.
#[derive(Debug, Clone, PartialEq)]
pub struct FamilyDecl {
    /// The header's items, under the family's name, endianness and alignment.
    pub header: PacketExpr,
    /// `body size n [exact]`: the window the member is read in.
    pub body: Option<WindowExpr>,
    /// `otherwise name Type`: the arm for tags no member has.
    pub other: Option<ArmExpr>,
    /// `const` declarations inside the block (`Name_X` outside it).
    pub constants: Vec<ConstDecl>,
    pub members: Vec<FamilyMember>,
    /// `version N` inside the block: the family's own versions 1..N.
    pub version: Option<(u32, Span)>,
}

/// `[@range] packet Member when tag = v, tag in {a, b} { ... }`.
#[derive(Debug, Clone, PartialEq)]
pub struct FamilyMember {
    pub packet: PacketExpr,
    /// The versions in which the family's header can select it.
    pub versions: Option<VersionRange>,
    /// Empty for a member that is only scoped (no tags).
    pub tags: Vec<FamilyTag>,
}

/// `field = v` (encoding sets the header field to v) or `field in {a, b}`.
#[derive(Debug, Clone, PartialEq)]
pub struct FamilyTag {
    pub field: String,
    pub values: Vec<ExprNode>,
    /// `=`: the member determines the field's value.
    pub sets: bool,
    pub span: Span,
}
