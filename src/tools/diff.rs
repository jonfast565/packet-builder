//! `packet_builder diff`: what changed on the wire between two versions of a
//! description. Changes that make old and new peers disagree about bytes,
//! about which values are valid or about what they mean are incompatible;
//! new packets, new union arms, new category members and new protocol
//! versions are compatible.
//!
//! Files with protocol versions are compared one version at a time, for the
//! versions both have.

mod shape;
mod version;

use shape::{Field, Shape, UnionShape, shape};

use crate::ir::{Category, Constant, Module, Packet};

#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    pub compatible: bool,
    pub message: String,
}

fn incompatible(message: String) -> Change {
    Change { compatible: false, message }
}

fn compatible(message: String) -> Change {
    Change { compatible: true, message }
}

/// A rule for messages: "`x`", or "none".
fn quoted(rule: &str) -> String {
    if rule.is_empty() { "none".into() } else { format!("`{}`", rule) }
}

fn fields(name: &str, old: &[Field], new: &[Field], out: &mut Vec<Change>) {
    let names = |v: &[Field]| v.iter().map(|f| f.name.clone()).collect::<Vec<_>>();
    let (an, bn) = (names(old), names(new));
    for (i, f) in old.iter().enumerate().filter(|(_, f)| f.name != "_") {
        let Some(j) = bn.iter().position(|n| *n == f.name) else {
            out.push(incompatible(format!("{}: field `{}` was removed", name, f.name)));
            continue;
        };
        let g = &new[j];
        // Moved: the fields before it differ.
        let before_a: Vec<&String> = an[..i].iter().filter(|x| bn.contains(x)).collect();
        let before_b: Vec<&String> = bn[..j].iter().filter(|x| an.contains(x)).collect();
        if before_a != before_b {
            out.push(incompatible(format!("{}: field `{}` moved", name, f.name)));
        }
        if g.kind != f.kind {
            out.push(incompatible(format!("{}: field `{}` changed from {} to {}", name, f.name, f.kind, g.kind)));
        }
        let rule = |f: &Field, what| f.rules.iter().find(|(w, _)| *w == what).map(|(_, r)| r.clone());
        for what in ["derivation", "checks", "scale", "text encoding", "size"] {
            let (a, b) = (rule(f, what).unwrap_or_default(), rule(g, what).unwrap_or_default());
            if a != b {
                let (a, b) = (quoted(&a), quoted(&b));
                out.push(incompatible(format!("{}: {} of `{}` changed from {} to {}", name, what, f.name, a, b)));
            }
        }
        if let (Some(a), Some(b)) = (&f.union, &g.union) {
            union(a, b, out);
        }
    }
    for g in new.iter().filter(|g| g.name != "_" && !an.contains(&g.name)) {
        out.push(incompatible(format!("{}: field `{}` ({}) was added", name, g.name, g.kind)));
    }
    let pad = |v: &[Field]| v.iter().filter(|f| f.name == "_").map(|f| f.kind.clone()).collect::<Vec<_>>();
    if pad(old) != pad(new) {
        out.push(incompatible(format!("{}: padding or alignment changed", name)));
    }
}

fn union(old: &UnionShape, new: &UnionShape, out: &mut Vec<Change>) {
    for arm in &old.arms {
        let Some(n) = new.arms.iter().find(|a| a.name == arm.name) else {
            out.push(incompatible(format!("{}: arm `{}` was removed", old.name, arm.name)));
            continue;
        };
        let sorted = |v: &[i64]| {
            let mut v = v.to_vec();
            v.sort();
            v
        };
        if sorted(&n.values) != sorted(&arm.values) || n.default != arm.default {
            let picked = |v: &[i64], default| if default { "any other value".into() } else { format!("{:?}", v) };
            out.push(incompatible(format!(
                "{}: arm `{}` is now picked by {} instead of {}",
                old.name,
                arm.name,
                picked(&n.values, n.default),
                picked(&arm.values, arm.default)
            )));
        }
        if n.kind != arm.kind {
            out.push(incompatible(format!("{}: arm `{}` changed from {} to {}", old.name, arm.name, arm.kind, n.kind)));
        }
    }
    for arm in new.arms.iter().filter(|a| !old.arms.iter().any(|o| o.name == a.name)) {
        out.push(compatible(format!("{}: new arm `{}` for {:?}", old.name, arm.name, arm.values)));
    }
}

fn shapes(name: &str, old: &Shape, new: &Shape, out: &mut Vec<Change>) {
    if old.params != new.params {
        let list = |p: &[String]| format!("({})", p.join(", "));
        let (a, b) = (list(&old.params), list(&new.params));
        out.push(incompatible(format!("{}: parameters changed from {} to {}", name, a, b)));
    }
    fields(name, &old.fields, &new.fields, out);
    for (c, a) in &old.calcs {
        if let Some((_, b)) = new.calcs.iter().find(|(n, _)| n == c)
            && a != b
        {
            out.push(incompatible(format!("{}: `{}` is now calculated as `{}` instead of `{}`", name, c, b, a)));
        }
    }
    for a in old.asserts.iter().filter(|a| !new.asserts.contains(a)) {
        out.push(incompatible(format!("{}: `assert {}` was removed", name, a)));
    }
    for b in new.asserts.iter().filter(|b| !old.asserts.contains(b)) {
        out.push(incompatible(format!("{}: `assert {}` was added", name, b)));
    }
}

/// The versions both sides have: (from, to), empty when from > to.
fn shared(old: (u32, u32), new: (u32, u32)) -> (u32, u32) {
    (old.0.max(new.0), old.1.min(new.1))
}

/// The changes `f` finds in each version from..=to: a change found in some
/// versions only names them.
fn per_version((from, to): (u32, u32), out: &mut Vec<Change>, f: impl Fn(u32, &mut Vec<Change>)) {
    let mut found: Vec<(Change, Vec<u32>)> = Vec::new();
    for v in from..=to {
        let mut here = Vec::new();
        f(v, &mut here);
        for c in here {
            match found.iter_mut().find(|(x, _)| *x == c) {
                Some((_, vs)) if vs.last() == Some(&v) => {}
                Some((_, vs)) => vs.push(v),
                None => found.push((c, vec![v])),
            }
        }
    }
    let all = (to + 1).saturating_sub(from) as usize;
    for (mut c, vs) in found {
        if vs.len() < all {
            let list: Vec<String> = vs.iter().map(|v| v.to_string()).collect();
            c.message.push_str(&format!(" (version {})", list.join(", ")));
        }
        out.push(c);
    }
}

fn packet(old: &Packet, new: &Packet, out: &mut Vec<Change>) {
    // A parameter's name is not on the wire.
    let mut renamed = old.clone();
    if old.params.len() == new.params.len() {
        for (a, b) in renamed.params.iter_mut().zip(&new.params) {
            a.name = b.name.clone();
        }
    }
    let before = out.len();
    per_version(shared(old.version_bounds(), new.version_bounds()), out, |v, out| {
        shapes(&old.name, &shape(&renamed, v), &shape(new, v), out)
    });
    // A nested packet's size changed.
    if out.len() == before
        && let (Some(a), Some(b)) = (old.fixed_bits, new.fixed_bits)
        && a != b
    {
        out.push(incompatible(format!("{}: size changed from {} to {} bits", old.name, a, b)));
    }
}

/// The versions constant or category `name` follows: those of its family,
/// if that has its own, or the file's.
fn versions_of(m: &Module, name: &str) -> (u32, u32) {
    let family = |p: &&Packet| {
        p.version_scope.is_some_and(|s| s > 0)
            && name.strip_prefix(p.name.as_str()).is_some_and(|rest| rest.starts_with('_'))
    };
    match m.packets.iter().find(family) {
        Some(p) => p.version_bounds(),
        None => m.versions.map(|v| (v.min, v.latest)).unwrap_or((1, 1)),
    }
}

/// `c` with the value it has in version `v`, if it exists there.
fn constant_at(c: &Constant, v: u32) -> Option<Constant> {
    if c.versions.is_empty() {
        return Some(c.clone());
    }
    let at = c.versions.iter().find(|x| (x.from..=x.to).contains(&v))?;
    Some(Constant { value: at.value, radix: at.radix, ..c.clone() })
}

fn category(old: &Category, new: &Category, v: u32, out: &mut Vec<Change>) {
    let find = |c: &Category, name: &str| c.members.iter().find(|m| m.name == name).and_then(|m| constant_at(m, v));
    for c in old.members.iter().filter_map(|c| constant_at(c, v)) {
        match find(new, &c.name) {
            None => out.push(incompatible(format!("{}.{} was removed", old.name, c.name))),
            Some(m) if m.value != c.value => out.push(incompatible(format!(
                "{}.{} changed from {} to {}",
                old.name,
                c.name,
                c.literal(),
                m.literal()
            ))),
            _ => {}
        }
    }
    for m in new.members.iter().filter_map(|m| constant_at(m, v)) {
        if find(old, &m.name).is_none() {
            out.push(compatible(format!("new {}.{} = {}", old.name, m.name, m.literal())));
        }
    }
}

/// Protocol versions only one side has.
fn versions(what: &str, old: (u32, u32), new: (u32, u32), out: &mut Vec<Change>) {
    for v in (old.0..=old.1).filter(|v| !(new.0..=new.1).contains(v)) {
        out.push(incompatible(format!("{}version {} was removed", what, v)));
    }
    for v in (new.0..=new.1).filter(|v| !(old.0..=old.1).contains(v)) {
        out.push(compatible(format!("{}new version {}", what, v)));
    }
}

/// Every wire-relevant change from `old` to `new`.
pub fn diff(old: &Module, new: &Module) -> Vec<Change> {
    let mut out = Vec::new();
    let bounds = |m: &Module| m.versions.map(|v| (v.min, v.latest)).unwrap_or((1, 1));
    versions("", bounds(old), bounds(new), &mut out);
    for p in &old.packets {
        match new.packets.iter().find(|n| n.name == p.name) {
            None => out.push(incompatible(format!("packet `{}` was removed", p.name))),
            Some(n) => {
                // A family's own versions, reported once, on its packet.
                let own = |p: &Packet| p.version_scope.is_some_and(|s| s > 0);
                let member = |p: &Packet| {
                    old.packets.iter().any(|f| {
                        own(f) && f.name != p.name && f.version_scope == p.version_scope && {
                            p.name.strip_prefix(f.name.as_str()).is_some_and(|r| r.starts_with('_'))
                        }
                    })
                };
                if (own(p) || own(n)) && !member(p) {
                    versions(&format!("{}: ", p.name), p.version_bounds(), n.version_bounds(), &mut out);
                }
                packet(p, n, &mut out);
            }
        }
    }
    for p in new.packets.iter().filter(|n| !old.packets.iter().any(|o| o.name == n.name)) {
        out.push(compatible(format!("new packet `{}`", p.name)));
    }
    let both = |name: &str| shared(versions_of(old, name), versions_of(new, name));
    for c in &old.constants {
        let Some(n) = new.constants.iter().find(|n| n.name == c.name) else {
            out.push(compatible(format!("constant `{}` was removed", c.name)));
            continue;
        };
        per_version(both(&c.name), &mut out, |v, out| {
            if let (Some(a), Some(b)) = (constant_at(c, v), constant_at(n, v))
                && a.value != b.value
            {
                let (a, b) = (a.literal(), b.literal());
                out.push(incompatible(format!("constant `{}` changed from {} to {}", c.name, a, b)));
            }
        });
    }
    for cat in &old.categories {
        match new.categories.iter().find(|n| n.name == cat.name) {
            None => out.push(compatible(format!("category `{}` was removed", cat.name))),
            Some(n) => per_version(both(&cat.name), &mut out, |v, out| category(cat, n, v, out)),
        }
    }
    out
}
