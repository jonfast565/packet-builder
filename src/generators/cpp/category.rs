//! A category as a C++ `enum class` of the category's type, with checked
//! conversions to and from the number; `flags` categories also get a set
//! type, and named ranges convert to and from their parent.

use super::naming::{ident, int_literal, scalar_type};
use crate::generators::common::{Out, const_pascal};
use crate::ir::{Category, Constant};

/// `d_eof` → `DEof`.
pub fn variant(name: &str) -> String {
    const_pascal(name)
}

/// The members that are the first of their value (the ones a `switch` lists).
fn firsts(cat: &Category) -> Vec<&Constant> {
    let mut variants: Vec<&Constant> = Vec::new();
    for m in &cat.members {
        if !variants.iter().any(|v| v.value == m.value) {
            variants.push(m);
        }
    }
    variants
}

fn doc(out: &mut Out, note: &Option<String>) {
    if let Some(note) = note {
        out.line(format!("/// {}", note));
    }
}

pub fn emit(out: &mut Out, cat: &Category, all: &[Category]) {
    let name = ident(&cat.name);
    let repr = scalar_type(&cat.ty);
    let lit = |c: &Constant| int_literal(&c.literal(), &cat.ty);
    let variants = firsts(cat);
    match &cat.parent {
        Some(parent) => out.line(format!("/// Named `{}` values: the `{}` values it takes.", cat.name, parent)),
        None => out.line(format!("/// Named `{}` values.", cat.name)),
    }
    out.open(format!("enum class {} : {} {{", name, repr));
    for m in &cat.members {
        doc(out, &m.note);
        out.line(format!("{} = {},", variant(&m.name), lit(m)));
    }
    out.close("};");
    out.line("");
    out.line("/// Every value, in declaration order (aliases left out).");
    let list: Vec<String> = variants.iter().map(|v| format!("{}::{}", name, variant(&v.name))).collect();
    out.line(format!("inline constexpr std::array<{}, {}> {}_all{{{{{}}}}};", name, list.len(), name, list.join(", ")));
    out.line("/// Every name the description gives, aliases included, with its number.");
    let names: Vec<String> = cat.members.iter().map(|m| format!("{{\"{}\", {}}}", m.name, lit(m))).collect();
    out.line(format!(
        "inline constexpr std::array<std::pair<std::string_view, {}>, {}> {}_names{{{{{}}}}};",
        repr,
        names.len(),
        name,
        names.join(", ")
    ));
    out.line("");
    out.line("/// The value's number.");
    out.open(format!("[[nodiscard]] constexpr {} number({} value) noexcept {{", repr, name));
    out.line(format!("return static_cast<{}>(value);", repr));
    out.close("}");
    out.line("");
    out.line("/// The value with this number, if the category names it.");
    out.open(format!("[[nodiscard]] constexpr std::optional<{0}> {0}_from_number({1} value) noexcept {{", name, repr));
    out.open("switch (value) {");
    for v in &variants {
        out.line(format!("case {}: return {}::{};", lit(v), name, variant(&v.name)));
    }
    out.line("default: return std::nullopt;");
    out.close("}");
    out.close("}");
    out.line("");
    out.line("/// The name the description gives the value.");
    out.open(format!("[[nodiscard]] constexpr std::string_view name({} value) noexcept {{", name));
    out.open("switch (value) {");
    for v in &variants {
        out.line(format!("case {}::{}: return \"{}\";", name, variant(&v.name), v.name));
    }
    out.line("default: return {};");
    out.close("}");
    out.close("}");
    if let Some(parent) = cat.parent.as_deref().and_then(|p| all.iter().find(|c| c.name == p)) {
        out.line("");
        parent_conversions(out, &name, &repr, parent);
    }
    if cat.flags {
        out.line("");
        flag_set(out, &name, &repr);
    }
}

/// A named range widens to its parent and narrows back from it.
fn parent_conversions(out: &mut Out, name: &str, repr: &str, parent: &Category) {
    let parent_name = ident(&parent.name);
    out.line(format!("/// The `{}` value with the same number.", parent.name));
    out.open(format!("[[nodiscard]] constexpr {} widen({} value) noexcept {{", parent_name, name));
    out.line(format!("return static_cast<{}>(static_cast<{}>(value));", parent_name, scalar_type(&parent.ty)));
    out.close("}");
    out.line("");
    out.line(format!("/// The `{}` value with the same number, if the range holds it.", name));
    out.open(format!(
        "[[nodiscard]] constexpr std::optional<{0}> {0}_narrow({1} value) noexcept {{",
        name, parent_name
    ));
    out.line(format!("return {}_from_number(static_cast<{}>(number(value)));", name, repr));
    out.close("}");
}

/// `<Name>Set`: a word of `<Name>` bits that keeps the bits it does not name.
fn flag_set(out: &mut Out, name: &str, repr: &str) {
    let set = format!("{}Set", name);
    out.line(format!("/// A set of `{}` bits; bits it does not name are kept.", name));
    out.open(format!("struct {} {{", set));
    out.line(format!("{} bits = 0;", repr));
    out.line("");
    out.line("/// Whether every bit of `flag` is set.");
    out.open(format!("[[nodiscard]] constexpr bool contains({} flag) const noexcept {{", name));
    out.line("return (bits & number(flag)) == number(flag);");
    out.close("}");
    out.line("");
    out.line("/// The set with `flag` added.");
    out.open(format!("[[nodiscard]] constexpr {} with({} flag) const noexcept {{", set, name));
    out.line(format!("return {}{{static_cast<{}>(bits | number(flag))}};", set, repr));
    out.close("}");
    out.line("");
    out.line("/// The set with `flag` removed.");
    out.open(format!("[[nodiscard]] constexpr {} without({} flag) const noexcept {{", set, name));
    out.line(format!("return {}{{static_cast<{}>(bits & ~number(flag))}};", set, repr));
    out.close("}");
    out.line("");
    out.line("/// Adds or removes `flag`.");
    out.open(format!("constexpr void set({} flag, bool on) noexcept {{", name));
    out.line("*this = on ? with(flag) : without(flag);");
    out.close("}");
    out.line("");
    out.line("/// Calls `fn` with each named flag that is set, in declaration order.");
    out.line("template <class F>");
    out.open("constexpr void for_each(F&& fn) const {");
    out.open(format!("for (const {} flag : {}_all) {{", name, name));
    out.line("if (contains(flag)) fn(flag);");
    out.close("}");
    out.close("}");
    out.close("};");
}
