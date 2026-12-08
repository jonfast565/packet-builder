//! `switch Name { ... }` families, rewritten into ordinary packets before
//! any other pass runs:
//!
//! - every member becomes the packet `Name_Member` and every constant
//!   `Name_X`; references to them (`Name.Member`, `Name.Category.x`,
//!   `Name.X`, or unqualified inside the block) are renamed;
//! - `Name` itself becomes a packet: the header's items, then
//!   `body switch <tags> { ... }` with one arm per tagged member;
//! - a header field some member sets (`when field = v`) is derived: encoding
//!   writes the value of the member the union holds (`ExprNode::Holds`),
//!   or the stored value for other arms (`ExprNode::Stored`).
//!
//! `desugar` is here; `rename` rewrites references inside declarations and
//! `packet` builds the family packet.

mod packet;
mod rename;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use packet::family_packet;

use crate::ast::{ConstKind, PacketExprList, Span};
use crate::errors::Diagnostic;

/// A family with versions of its own (`version N` in its block): its
/// packets and constants are analyzed against those versions, and coded
/// in a version scope of their own (`Packet::version_scope`).
pub struct Domain {
    pub version: (u32, Span),
    pub packets: HashSet<String>,
    pub constants: HashSet<String>,
}

/// The union member of a family packet.
pub const BODY: &str = "body";

/// What a family declares, for renaming references to it.
struct Scope {
    members: HashSet<String>,
    singles: HashSet<String>,
    categories: HashSet<String>,
}

struct Renamer<'a> {
    families: &'a HashMap<String, Scope>,
    /// The family whose block is being rewritten.
    inside: Option<&'a str>,
    /// Fields and parameters of the packet being rewritten, which hide
    /// constants of the same name.
    locals: HashSet<String>,
    diags: &'a mut Vec<Diagnostic>,
}

fn mangle(family: &str, name: &str) -> String {
    format!("{}_{}", family, name)
}

/// The list with every family turned into packets and constants (the list
/// itself when it has none).
pub fn desugar<'a>(list: &'a PacketExprList, diags: &mut Vec<Diagnostic>) -> (Cow<'a, PacketExprList>, Vec<Domain>) {
    if list.families.is_empty() {
        return (Cow::Borrowed(list), Vec::new());
    }
    let mut domains = Vec::new();
    let mut families = HashMap::new();
    for f in &list.families {
        let name = &f.header.name;
        let mut scope = Scope { members: HashSet::new(), singles: HashSet::new(), categories: HashSet::new() };
        for m in &f.members {
            if !scope.members.insert(m.packet.name.clone()) {
                diags.push(Diagnostic::new(
                    format!("family `{}` declares `{}` more than once", name, m.packet.name),
                    m.packet.span,
                ));
            }
        }
        for c in &f.constants {
            match c.kind {
                ConstKind::Single(_) => scope.singles.insert(c.name.clone()),
                ConstKind::Group(_) | ConstKind::Subset { .. } => scope.categories.insert(c.name.clone()),
            };
        }
        if families.insert(name.clone(), scope).is_some() {
            diags.push(Diagnostic::new(format!("family `{}` is declared more than once", name), f.header.span));
        }
    }
    check_spellings(list, &families, diags);

    let mut out = list.clone();
    out.families.clear();
    let mut r = Renamer { families: &families, inside: None, locals: HashSet::new(), diags };
    out.packets.iter_mut().for_each(|p| r.packet(p));
    out.constants.iter_mut().for_each(|c| r.constant(c));
    for f in &list.families {
        let fam = f.header.name.as_str();
        r.inside = Some(fam);
        let first_constant = out.constants.len();
        let first_packet = out.packets.len();
        for c in &f.constants {
            let mut c = c.clone();
            r.constant(&mut c);
            c.name = mangle(fam, &c.name);
            if let ConstKind::Single(item) = &mut c.kind {
                item.name = c.name.clone();
            }
            out.constants.push(c);
        }
        let mut members = Vec::new();
        for m in &f.members {
            let mut p = m.packet.clone();
            r.packet(&mut p);
            p.name = mangle(fam, &p.name);
            p.endianness = p.endianness.or(f.header.endianness.clone());
            p.align = p.align.or(f.header.align);
            members.push(p);
        }
        let mut header = f.header.clone();
        r.packet(&mut header);
        let mut f = f.clone();
        for m in &mut f.members {
            r.locals.clear();
            for t in &mut m.tags {
                t.values.iter_mut().for_each(|v| r.expr(v, t.span));
            }
        }
        if let Some(o) = &mut f.other {
            r.arm(o);
        }
        if let Some(w) = &mut f.body {
            r.expr(&mut w.size, f.header.span);
        }
        r.inside = None;
        out.packets.push(family_packet(&f, header, r.diags));
        out.packets.extend(members);
        if let Some(version) = f.version {
            domains.push(Domain {
                version,
                packets: out.packets[first_packet..].iter().map(|p| p.name.clone()).collect(),
                constants: out.constants[first_constant..].iter().map(|c| c.name.clone()).collect(),
            });
        }
    }
    (Cow::Owned(out), domains)
}

/// A family's `Name_X` names must not be taken by other declarations.
fn check_spellings(list: &PacketExprList, families: &HashMap<String, Scope>, diags: &mut Vec<Diagnostic>) {
    let mut taken = HashMap::new();
    for p in &list.packets {
        taken.insert(p.name.as_str(), p.span);
    }
    for c in &list.constants {
        taken.insert(c.name.as_str(), c.span);
    }
    for (fam, s) in families {
        for name in s.members.iter().chain(&s.singles).chain(&s.categories) {
            if let Some(span) = taken.get(mangle(fam, name).as_str()) {
                diags.push(Diagnostic::new(
                    format!("`{}` has the name `{}.{}` takes outside its family", mangle(fam, name), fam, name),
                    *span,
                ));
            }
        }
    }
}
