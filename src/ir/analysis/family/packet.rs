//! The family packet `Name`: the header's items, then a union of the
//! tagged members.

use super::{BODY, mangle};
use crate::ast::{ArmExpr, ArmValue, ExprNode, FamilyDecl, PacketExpr, PacketItem, SwitchExpr, TypeNode};
use crate::errors::Diagnostic;

/// `ServerReady` → `server_ready`.
fn snake_case(s: &str) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 && !out.ends_with('_') {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// `Name`: the header, then the member its tags pick.
pub(super) fn family_packet(f: &FamilyDecl, mut header: PacketExpr, diags: &mut Vec<Diagnostic>) -> PacketExpr {
    let fam = f.header.name.as_str();
    let tagged: Vec<_> = f.members.iter().filter(|m| !m.tags.is_empty()).collect();

    // The tag fields, in header order, and their widths.
    let mut fields = Vec::<(String, u32)>::new();
    let mut signed = Vec::<&str>::new();
    if let Some(first) = tagged.first() {
        for it in &header.items {
            let PacketItem::Field(h) = it else { continue };
            if !first.tags.iter().any(|t| t.field == h.id) || fields.iter().any(|(n, _)| n == &h.id) {
                continue;
            }
            match h.expr.integer_info() {
                Some((w, sign))
                    if h.array.is_none()
                        && !matches!(h.expr, TypeNode::Varint(_) | TypeNode::Bytes | TypeNode::Char)
                        && h.at.is_none() =>
                {
                    if sign {
                        signed.push(&h.id);
                    }
                    fields.push((h.id.clone(), w))
                }
                _ => diags.push(Diagnostic::new(
                    format!("the tag `{}` must be an integer field of the header (not an array or a varint)", h.id),
                    h.span,
                )),
            }
        }
        for t in &first.tags {
            if !header.items.iter().any(|it| matches!(it, PacketItem::Field(h) if h.id == t.field)) {
                diags.push(Diagnostic::new(format!("the header of `{}` has no field `{}`", fam, t.field), t.span));
            }
        }
    }
    for m in &tagged {
        let mut names: Vec<&str> = m.tags.iter().map(|t| t.field.as_str()).collect();
        names.sort_unstable();
        let mut want: Vec<&str> = tagged[0].tags.iter().map(|t| t.field.as_str()).collect();
        want.sort_unstable();
        if names != want || names.windows(2).any(|w| w[0] == w[1]) {
            diags.push(Diagnostic::new(
                format!("every member of `{}` must tag the same fields once each ({})", fam, want.join(", ")),
                m.packet.span,
            ));
        }
    }
    if fields.len() > 1 {
        for name in &signed {
            diags.push(Diagnostic::new(
                format!("the tag `{}` is signed; tags packed together must be unsigned", name),
                f.header.span,
            ));
        }
    }
    let total: u32 = fields.iter().map(|(_, w)| *w).sum();
    if fields.len() > 1 && total > 63 {
        diags.push(Diagnostic::new(
            format!("the tags of `{}` take {} bits; together they must fit in 63", fam, total),
            f.header.span,
        ));
    }

    // Without a usable tag field there is nothing to dispatch on (the
    // errors are already reported, or there are no tagged members).
    if fields.is_empty() {
        if tagged.is_empty() {
            diags.push(Diagnostic::new(
                format!("family `{}` has no tagged members (`packet X when field = value`)", fam),
                f.header.span,
            ));
        }
        return header;
    }

    // The selector packs the tag fields, the first in the highest bits.
    // Field values already fit their width (and are unsigned); arm values
    // are masked so a value too wide for its field cannot reach the next.
    let pack = |vals: Vec<ExprNode>, mask: bool| -> ExprNode {
        if vals.len() == 1 {
            return vals.into_iter().next().expect("one");
        }
        let mut shift: u32 = fields.iter().map(|(_, w)| *w).sum();
        let mut acc: Option<ExprNode> = None;
        for (v, (_, w)) in vals.into_iter().zip(&fields) {
            shift -= w;
            let mut part = v;
            if mask {
                let m = ExprNode::UnsignedInteger64Value(if *w >= 64 { u64::MAX } else { (1u64 << w) - 1 });
                part = ExprNode::BitAnd(Box::new(part), Box::new(m));
            }
            if shift > 0 {
                part = ExprNode::Shl(Box::new(part), Box::new(ExprNode::UnsignedInteger64Value(shift as u64)));
            }
            acc = Some(match acc {
                None => part,
                Some(a) => ExprNode::BitOr(Box::new(a), Box::new(part)),
            });
        }
        acc.expect("tags")
    };
    let selector = pack(fields.iter().map(|(n, _)| ExprNode::ValueReference(n.clone(), None)).collect(), false);

    let mut arms = Vec::new();
    for m in &tagged {
        if !m.packet.params.is_empty() {
            diags.push(Diagnostic::new(
                format!("`{}.{}` has tags, so it cannot take parameters", fam, m.packet.name),
                m.packet.span,
            ));
        }
        // Every combination of the tags' values.
        let mut combos: Vec<Vec<ExprNode>> = vec![Vec::new()];
        for (field, _) in &fields {
            let Some(t) = m.tags.iter().find(|t| &t.field == field) else { continue };
            combos = combos
                .into_iter()
                .flat_map(|c| {
                    t.values.iter().map(move |v| {
                        let mut c = c.clone();
                        c.push(v.clone());
                        c
                    })
                })
                .collect();
        }
        arms.push(ArmExpr {
            versions: m.versions,
            by_version: Vec::new(),
            values: Some(combos.into_iter().map(|c| ArmValue { lo: pack(c, true), hi: None }).collect()),
            name: snake_case(&m.packet.name),
            ty: Some((TypeNode::Packet(mangle(fam, &m.packet.name)), None, None)),
            args: Vec::new(),
            span: m.packet.span,
        });
    }
    if let Some(o) = &f.other {
        arms.push(o.clone());
    }

    // Header fields the members set are derived from the arm held.
    for (field, _) in &fields {
        let setters: Vec<(String, &ExprNode)> = tagged
            .iter()
            .filter_map(|m| {
                let t = m.tags.iter().find(|t| &t.field == field && t.sets)?;
                Some((snake_case(&m.packet.name), t.values.first()?))
            })
            .collect();
        if setters.is_empty() {
            continue;
        }
        let mut e = ExprNode::Stored(field.clone());
        // Arms with the same value share one test.
        let mut groups: Vec<(&ExprNode, Vec<String>)> = Vec::new();
        for (arm, v) in setters {
            match groups.iter_mut().find(|(g, _)| *g == v) {
                Some((_, arms)) => arms.push(arm),
                None => groups.push((v, vec![arm])),
            }
        }
        for (v, names) in groups.into_iter().rev() {
            let cond = names
                .into_iter()
                .map(|a| ExprNode::Holds(BODY.to_string(), a))
                .reduce(|a, b| ExprNode::Or(Box::new(a), Box::new(b)))
                .expect("one arm");
            e = ExprNode::GuardExpression(Box::new(cond), Box::new(v.clone()), Box::new(e));
        }
        for it in &mut header.items {
            if let PacketItem::Field(h) = it
                && &h.id == field
            {
                if h.derive.is_some() {
                    diags.push(Diagnostic::new(
                        format!("`{}` is a tag the members set, so it cannot also be derived", field),
                        h.span,
                    ));
                }
                h.derive = Some(e.clone());
            }
        }
    }

    header.items.push(PacketItem::Switch(SwitchExpr {
        id: BODY.to_string(),
        selector,
        arms,
        align: None,
        window: f.body.clone(),
        span: f.header.span,
    }));
    header.versions.push(None);
    header
}
