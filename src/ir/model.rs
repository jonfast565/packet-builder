//! The validated, language-independent packet model every backend consumes.
//!
//! - this file: the [`Module`], its versions and its dissectors;
//! - `packet`: [`Packet`] and what it refers to (parameters, nested packets, assertions);
//! - `member`: [`Member`] and its checks;
//! - `types`: [`ValueType`];
//! - `union`: tagged unions ([`Union`], [`Arm`]);
//! - `constant`: named constants and categories.

use std::collections::HashSet;

mod constant;
mod member;
mod packet;
mod types;
mod union;

pub use super::wire::{BitPart, Codec, Count, Step, StrMode};
pub use crate::ast::{Radix, TextEncoding, VarintKind};
pub use constant::{Category, ConstVersion, Constant};
pub use member::{Check, CheckKind, Member, MemberKind, Scale};
pub use packet::{Assertion, Packet, PacketRef, Param};
pub use types::{ValueType, storage_for};
pub use union::{Arm, Union};

#[derive(Debug, Clone)]
pub struct Module {
    pub packets: Vec<Packet>,
    /// Standalone named constants, in source order.
    pub constants: Vec<Constant>,
    /// Categories of named constants, in source order.
    pub categories: Vec<Category>,
    /// Tagged unions (`body switch kind { ... }`), in packet order.
    pub unions: Vec<Union>,
    /// Wireshark dissectors to generate (`dissector` declarations).
    pub dissectors: Vec<Dissector>,
    /// `version N`: the versions generated code accepts, `min..=latest`
    /// (1..=N unless generated for a subset); None without versions.
    pub versions: Option<Versions>,
}

/// The protocol versions a module speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Versions {
    pub min: u32,
    /// The default when nothing else says which version to use.
    pub latest: u32,
}

/// A Wireshark dissector for a packet.
#[derive(Debug, Clone, PartialEq)]
pub struct Dissector {
    pub packet: String,
    /// The protocol's long name (`AIM OSCAR`).
    pub name: String,
    /// The filter name and field prefix (`oscar`).
    pub abbrev: String,
    /// Dissector tables to register in: (`tcp.port`, 5190).
    pub tables: Vec<(String, u64)>,
    /// Also try the dissector on TCP/UDP payloads (`heuristic`).
    pub heuristic: bool,
}

impl Dissector {
    /// Defaults: the packet's name, and its lowercase as the abbreviation.
    pub fn new(packet: &str) -> Self {
        Dissector {
            packet: packet.to_string(),
            name: packet.to_string(),
            abbrev: packet.to_ascii_lowercase(),
            tables: Vec::new(),
            heuristic: false,
        }
    }

    /// Wireshark protocol filter names: a lowercase letter, then lowercase
    /// letters, digits, `_`, `-` and `.`.
    pub fn check_abbrev(abbrev: &str) -> Result<(), String> {
        let ok = abbrev.starts_with(|c: char| c.is_ascii_lowercase())
            && abbrev.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "_-.".contains(c));
        if ok {
            Ok(())
        } else {
            Err(format!("`{}` is not a protocol abbreviation (lowercase letters, digits, _ - and .)", abbrev))
        }
    }
}

impl Module {
    /// Whether any packet has versions: the file's (`version N`) or a
    /// family's own. Runtimes keep their version code only then.
    pub fn has_versions(&self) -> bool {
        self.versions.is_some() || self.packets.iter().any(|p| p.versions.is_some())
    }

    /// Whether packets keep their versions in scopes (`Packet::version_scope`).
    pub fn has_version_scopes(&self) -> bool {
        self.packets.iter().any(|p| p.version_scope.is_some())
    }

    pub fn union(&self, name: &str) -> Option<&Union> {
        self.unions.iter().find(|u| u.name == name)
    }

    /// Packets ordered so that every packet comes after the packets it
    /// contains by value (needed by languages that require declaration before
    /// use). Arrays are stored out of line, so they do not count: that is how
    /// a packet can contain itself.
    pub fn in_dependency_order(&self) -> Vec<&Packet> {
        fn visit<'a>(m: &'a Module, p: &'a Packet, seen: &mut HashSet<String>, out: &mut Vec<&'a Packet>) {
            if !seen.insert(p.name.clone()) {
                return;
            }
            for member in p.members.iter().filter(|m| m.array.is_none()) {
                let mut deps: Vec<&String> = Vec::new();
                match &member.ty {
                    ValueType::Packet(n) => deps.push(n),
                    ValueType::Union(u) => {
                        for arm in m.union(u).map(|u| u.arms.as_slice()).unwrap_or(&[]) {
                            if let Some(ValueType::Packet(n)) = &arm.ty {
                                deps.push(n);
                            }
                        }
                    }
                    _ => {}
                }
                for n in deps {
                    if let Some(dep) = m.packets.iter().find(|x| &x.name == n) {
                        visit(m, dep, seen, out);
                    }
                }
            }
            out.push(p);
        }
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for p in &self.packets {
            visit(self, p, &mut seen, &mut out);
        }
        out
    }
}
