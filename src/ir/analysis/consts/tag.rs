//! `: Category` tags on fields.

use super::value_label;
use crate::ast::Span;
use crate::errors::Diagnostic;
use crate::ir::analysis::context::Ctx;
use crate::ir::model::ValueType;

impl Ctx<'_> {
    /// Record a member's `: Category` tag; every value of the category must fit the member.
    pub fn tag(&mut self, name: &str, tag: &Option<(String, Span)>) {
        let Some((cat_name, span)) = tag else { return };
        let Some(&idx) = self.names.get(name) else { return };
        let Some(cat) = self.consts.category(cat_name) else {
            let note = if self.consts.single(cat_name).is_some() {
                format!(
                    "`{}` is a single constant; tags name a category (`const {} uint8 {{ a = 1, ... }}`)",
                    cat_name, cat_name
                )
            } else {
                "declare it with `const Name uint8 { a = 1, b = 2 }`".to_string()
            };
            self.diags.push(Diagnostic::new(format!("unknown category `{}`", cat_name), *span).with_note(note));
            return;
        };
        let ty = &self.members[idx].ty;
        if !matches!(ty, ValueType::Int { .. }) {
            self.diags.push(Diagnostic::new(
                format!("`{}` is not an integer, so it cannot take values from category `{}`", name, cat_name),
                *span,
            ));
            return;
        }
        if let Some(bad) =
            cat.members.iter().find(|m| !ty.holds(m.value) || m.versions.iter().any(|v| !ty.holds(v.value)))
        {
            self.diags.push(Diagnostic::new(
                format!(
                    "`{}.{}` = {} does not fit `{}` ({})",
                    cat_name,
                    bad.name,
                    bad.literal(),
                    name,
                    value_label(ty)
                ),
                *span,
            ));
            return;
        }
        self.members[idx].category = Some(cat_name.clone());
    }
}
