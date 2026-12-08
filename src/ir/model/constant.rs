//! Named constants and categories (`const` declarations).

use super::{Radix, ValueType};

/// A named value from a `const` declaration.
#[derive(Debug, Clone, PartialEq)]
pub struct Constant {
    pub name: String,
    /// Always an integer type.
    pub ty: ValueType,
    /// The value as 64-bit two's complement (a uint64 above i64::MAX is negative here).
    pub value: i64,
    /// How the value was written, so generated code can keep the spelling.
    pub radix: Radix,
    pub note: Option<String>,
    /// For versioned constants: the value of each range of versions, in
    /// increasing order (`value` is the latest one's). Empty otherwise.
    pub versions: Vec<ConstVersion>,
}

/// The value a constant has for versions `from..=to`.
#[derive(Debug, Clone, PartialEq)]
pub struct ConstVersion {
    pub from: u32,
    pub to: u32,
    pub value: i64,
    pub radix: Radix,
}

impl Constant {
    /// The value as written for an unsigned or signed type, in its radix
    /// (hex for `0x`/`0b` sources, unless the value is negative).
    pub fn literal(&self) -> String {
        if self.ty.is_signed() {
            if self.value < 0 || self.radix == Radix::Dec {
                return self.value.to_string();
            }
            return format!("0x{:x}", self.value);
        }
        let v = self.value as u64;
        match self.radix {
            Radix::Dec => v.to_string(),
            Radix::Hex | Radix::Bin => format!("0x{:x}", v),
        }
    }
}

/// `const Name type { a = 1, ... }`: a group of related named constants.
#[derive(Debug, Clone, PartialEq)]
pub struct Category {
    pub name: String,
    pub ty: ValueType,
    pub members: Vec<Constant>,
    /// `flags`: each member is a bit (or a mask) of one word.
    pub flags: bool,
    /// For a named range (`const Name = Parent in lo..hi`), the category its
    /// members come from.
    pub parent: Option<String>,
}

impl ValueType {
    /// True if the 64-bit two's complement `value` is representable in this
    /// integer type (any bit pattern fits a 64-bit unsigned).
    pub fn holds(&self, value: i64) -> bool {
        match *self {
            ValueType::Int { width: 64, .. } => true,
            ValueType::Int { width, signed: true } => {
                let half = 1i64 << (width - 1);
                (-half..half).contains(&value)
            }
            ValueType::Int { width, signed: false } => (0..1i64 << width).contains(&value),
            _ => false,
        }
    }
}
