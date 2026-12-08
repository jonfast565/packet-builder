//! Free functions for the extra accessors of some members:
//! `<P>_get_<field>_kind` / `<P>_set_<field>_kind` for fields tagged with a
//! category (by member name), and `<P>_get_<field>_value` /
//! `<P>_set_<field>_value` for fields with `scale`. Getters have `get_` so
//! that the views of `generate --access` (`<P>_<field>`, `<P>_<field>_set`)
//! cannot give two functions one name.

use std::collections::HashSet;

use super::naming::{ident, scalar_type};
use crate::generators::common::accessors::{category_members, first_names, float_text, int_bounds, scaled_members};
use crate::generators::common::{ExprLang, Mode, Out, Scope};
use crate::ir::{Category, Member, Module, Packet, Scale};

/// One accessor pair of a packet.
enum Accessor<'a> {
    Kind(&'a Member, &'a Category),
    Value(&'a Member, Scale),
}

impl Accessor<'_> {
    fn member(&self) -> &Member {
        match self {
            Accessor::Kind(m, _) | Accessor::Value(m, _) => m,
        }
    }

    /// `kind` or `value`.
    fn what(&self) -> &'static str {
        match self {
            Accessor::Kind(..) => "kind",
            Accessor::Value(..) => "value",
        }
    }

    /// The getter's and the setter's names.
    fn names(&self, p: &Packet) -> (String, String) {
        let m = &self.member().name;
        (format!("{}_get_{}_{}", p.name, m, self.what()), format!("{}_set_{}_{}", p.name, m, self.what()))
    }
}

/// The packet's accessors, leaving out any whose name another one already has.
fn accessors<'a>(module: &'a Module, p: &'a Packet) -> Vec<Accessor<'a>> {
    let mut seen = HashSet::new();
    category_members(module, p)
        .map(|(m, c)| Accessor::Kind(m, c))
        .chain(scaled_members(p).map(|(m, s)| Accessor::Value(m, s)))
        .filter(|a| {
            let (get, set) = a.names(p);
            seen.insert(get) & seen.insert(set)
        })
        .collect()
}

/// The prototypes, after the packet's other functions.
pub fn declare(out: &mut Out, module: &Module, p: &Packet) {
    let name = &p.name;
    for a in accessors(module, p) {
        let (get, set) = a.names(p);
        let field = &a.member().name;
        match a {
            Accessor::Kind(_, cat) => {
                out.line(format!("/* The name of the {} value in `{}`; NULL when it has none. */", cat.name, field));
                out.line(format!("const char *{}(const {} *p);", get, name));
                out.line(format!(
                    "/* Store the {} value called `name` in `{}`; false for an unknown name. */",
                    cat.name, field
                ));
                out.line(format!("bool {}({} *p, const char *name);", set, name));
            }
            Accessor::Value(_, s) => {
                let plus = if s.offset != 0.0 { format!(" + {}", float_text(s.offset)) } else { String::new() };
                out.line(format!("/* `{}` as a real number: raw * {}{}. */", field, float_text(s.factor), plus));
                out.line(format!("double {}(const {} *p);", get, name));
                out.line(format!(
                    "/* Store the raw value nearest `value` in `{}` (ties away from zero, clamped; NaN stores 0). */",
                    field
                ));
                out.line(format!("void {}({} *p, double value);", set, name));
            }
        }
    }
}

/// The definitions.
pub fn define(out: &mut Out, module: &Module, p: &Packet) {
    let name = &p.name;
    let scope = Scope::<super::naming::C>::new(p, Mode::Decode);
    for a in accessors(module, p) {
        let (get, set) = a.names(p);
        let m = a.member();
        let (field, st) = (format!("p->{}", ident(&m.name)), scalar_type(&m.ty));
        out.line("");
        match a {
            Accessor::Kind(_, cat) => {
                out.open(format!("const char *{}(const {} *p) {{", get, name));
                out.open(format!("switch ((int64_t){}) {{", field));
                for c in first_names(cat) {
                    out.line(format!("case {}: return \"{}\";", scope.int_lit(c.value), c.name));
                }
                out.line("default: return NULL;");
                out.close("}");
                out.close("}");
                out.line("");
                out.open(format!("bool {}({} *p, const char *name) {{", set, name));
                for c in &cat.members {
                    out.line(format!(
                        "if (strcmp(name, \"{}\") == 0) {{ {} = ({}){}; return true; }}",
                        c.name,
                        field,
                        st,
                        scope.int_lit(c.value)
                    ));
                }
                out.line("return false;");
                out.close("}");
            }
            Accessor::Value(_, s) => {
                let (lo, hi) = int_bounds(&m.ty);
                let (factor, offset) = (float_text(s.factor), float_text(s.offset));
                let plus = if s.offset != 0.0 { format!(" + {}", offset) } else { String::new() };
                out.open(format!("double {}(const {} *p) {{", get, name));
                out.line(format!("return (double){} * {}{};", field, factor, plus));
                out.close("}");
                out.line("");
                out.open(format!("void {}({} *p, double value) {{", set, name));
                out.line(format!("double raw = round((value - {}) / {});", offset, factor));
                out.line(format!(
                    "{} = raw != raw ? 0 : ({})(raw < {}.0 ? {}.0 : raw > {}.0 ? {}.0 : raw);",
                    field, st, lo, lo, hi, hi
                ));
                out.close("}");
            }
        }
    }
}
