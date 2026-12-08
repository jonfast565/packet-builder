//! Tagged unions: the types of `switch` members.

use super::{Codec, Count, ValueType};

/// A tagged union: the type of a `switch` member.
#[derive(Debug, Clone)]
pub struct Union {
    /// `<Packet><Field>` in PascalCase, e.g. `FlapBody`.
    pub name: String,
    pub arms: Vec<Arm>,
}

impl Union {
    pub fn default_arm(&self) -> Option<&Arm> {
        self.arms.iter().find(|a| a.default)
    }
}

/// One arm of a union.
#[derive(Debug, Clone)]
pub struct Arm {
    pub name: String,
    /// The selector values that pick this arm (none for the default arm).
    pub values: Vec<i64>,
    /// `_`: any value no other arm lists.
    pub default: bool,
    /// What the arm holds: an integer, a packet or bytes (`Int` 8-bit with a
    /// count); None for an empty arm.
    pub ty: Option<ValueType>,
    pub codec: Option<Codec>,
    /// For bytes arms: the byte count.
    pub count: Option<Count>,
}

impl Arm {
    /// A byte buffer (`raw bytes[n]`).
    pub fn is_bytes(&self) -> bool {
        self.count.is_some()
    }
}
