//! Expressions in the parse tree.

use super::FieldRange;

#[derive(Debug, Clone, PartialEq)]
pub enum ExprNode {
    NoExpr,
    UnsignedInteger64Value(u64),
    Float64Value(f64),
    StringValue(String),
    /// `x"89504e47"`: hex digits (spaces removed), checked in analysis.
    BytesValue(String),

    // identifiers and optional index expression (e.g., foo[expr])
    ValueReference(String, Option<Box<ExprNode>>),

    // `Category.member`: a named constant from a category
    QualifiedReference(String, String),

    // function call: name(args...)
    Call(String, Vec<ExprNode>),

    // a function over fields: len(x), sizeof(a..b), offsetof(f), crc32(self)
    RangeCall(String, FieldRange),

    GuardExpression(Box<ExprNode>, Box<ExprNode>, Box<ExprNode>), // when cond then a otherwise b

    // aggregates: sumof foo / productof bar
    AggregateSum(String),
    AggregateProduct(String),

    // arithmetic
    Plus(Box<ExprNode>, Box<ExprNode>),
    Minus(Box<ExprNode>, Box<ExprNode>),
    Mult(Box<ExprNode>, Box<ExprNode>),
    Div(Box<ExprNode>, Box<ExprNode>),
    Pow(Box<ExprNode>, Box<ExprNode>),
    Mod(Box<ExprNode>, Box<ExprNode>),

    // bitwise
    Shl(Box<ExprNode>, Box<ExprNode>),
    Shr(Box<ExprNode>, Box<ExprNode>),
    BitAnd(Box<ExprNode>, Box<ExprNode>),
    BitOr(Box<ExprNode>, Box<ExprNode>),
    BitXor(Box<ExprNode>, Box<ExprNode>),

    // unary: -x, ~x, not x
    Neg(Box<ExprNode>),
    BitNot(Box<ExprNode>),
    Not(Box<ExprNode>),

    // comparisons
    Gt(Box<ExprNode>, Box<ExprNode>),
    Gte(Box<ExprNode>, Box<ExprNode>),
    Lt(Box<ExprNode>, Box<ExprNode>),
    Lte(Box<ExprNode>, Box<ExprNode>),
    Equals(Box<ExprNode>, Box<ExprNode>),
    NotEquals(Box<ExprNode>, Box<ExprNode>),

    // boolean
    And(Box<ExprNode>, Box<ExprNode>),
    Or(Box<ExprNode>, Box<ExprNode>),

    // Built by analysis for families (no surface syntax):
    /// Whether union member `.0` holds arm `.1`.
    Holds(String, String),
    /// The value derived member `.0` holds in the struct.
    Stored(String),
}
