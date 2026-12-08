//! The extra accessors of a packet: `<Field>_Kind` / `Set_<Field>_Kind` for
//! members tagged with a category, and `<Field>_Value` / `Set_<Field>_Value`
//! for members with `scale`. The raw value stays in the record component.

use super::expr::store_value;
use super::naming::{accessor_names, ada_string, ident, scalar_type, type_name};
use crate::generators::common::Out;
use crate::generators::common::accessors::{category_members, first_names, float_text, int_bounds, scaled_members};
use crate::ir::{Module, Packet};

/// `float_text` with Ada's exponent letter (`1.0E-9`).
fn real(f: f64) -> String {
    float_text(f).replace('e', "E")
}

/// The spec declarations of `p`'s accessors.
pub fn declare_accessors(out: &mut Out, module: &Module, p: &Packet) {
    let t = type_name(&p.name);
    for (m, cat) in category_members(module, p) {
        let Some((get, set)) = accessor_names(module, m, "kind") else { continue };
        out.line(format!("--  The name of the {} value in {}, or \"\" when it has none.", cat.name, m.name));
        out.line(format!("function {} (P : {}) return String;", get, t));
        out.line(format!(
            "--  Store the {} value called Name in {}; False (and no change) for unknown names.",
            cat.name, m.name
        ));
        out.line(format!("function {} (P : in out {}; Name : String) return Boolean;", set, t));
    }
    for (m, s) in scaled_members(p) {
        let Some((get, set)) = accessor_names(module, m, "value") else { continue };
        let plus = if s.offset != 0.0 { format!(" + {}", real(s.offset)) } else { String::new() };
        let (lo, hi) = int_bounds(&m.ty);
        out.line(format!("--  {} as a real number: raw * {}{}.", m.name, real(s.factor), plus));
        out.line(format!("function {} (P : {}) return IEEE_Float_64;", get, t));
        out.line(format!(
            "--  Store the raw value nearest V in {} (ties away from zero, clamped to {} .. {}; NaN stores 0).",
            m.name, lo, hi
        ));
        out.line(format!("procedure {} (P : in out {}; V : IEEE_Float_64);", set, t));
    }
}

/// The bodies of `p`'s accessors.
pub fn implement_accessors(out: &mut Out, module: &Module, p: &Packet) {
    let t = type_name(&p.name);
    for (m, cat) in category_members(module, p) {
        let Some((get, set)) = accessor_names(module, m, "kind") else { continue };
        let field = format!("P.{}", ident(&m.name));
        out.line("");
        out.line(format!("function {} (P : {}) return String is", get, t));
        out.line("begin");
        out.push();
        out.open(format!("case Pb_I ({}) is", field));
        for c in first_names(cat) {
            out.line(format!("when {} => return {};", c.value, ada_string(&c.name)));
        }
        out.line("when others => return \"\";");
        out.close("end case;");
        out.pop();
        out.line(format!("end {};", get));
        out.line("");
        out.line(format!("function {} (P : in out {}; Name : String) return Boolean is", set, t));
        out.line("begin");
        out.push();
        for c in &cat.members {
            out.open(format!("if Name = {} then", ada_string(&c.name)));
            out.line(format!("{} := {};", field, store_value(format!("Integer_64'({})", c.value), &m.ty)));
            out.line("return True;");
            out.close("end if;");
        }
        out.line("return False;");
        out.pop();
        out.line(format!("end {};", set));
    }
    for (m, s) in scaled_members(p) {
        let Some((get, set)) = accessor_names(module, m, "value") else { continue };
        let field = format!("P.{}", ident(&m.name));
        let (factor, offset) = (real(s.factor), real(s.offset));
        let plus = if s.offset != 0.0 { format!(" + {}", offset) } else { String::new() };
        let (lo, hi) = int_bounds(&m.ty);
        out.line("");
        out.line(format!("function {} (P : {}) return IEEE_Float_64 is", get, t));
        out.line(format!("  (IEEE_Float_64 ({}) * {}{});", field, factor, plus));
        out.line("");
        out.line(format!("procedure {} (P : in out {}; V : IEEE_Float_64) is", set, t));
        out.line(format!("   X : constant IEEE_Float_64 := Pb_Div_F (V - {}, {});", offset, factor));
        out.line("begin");
        out.push();
        out.line("if Pb_Is_Nan (X) then");
        out.line(format!("   {} := 0;", field));
        out.line(format!("elsif X <= {}.0 then", lo));
        out.line(format!("   {} := {};", field, lo));
        out.line(format!("elsif X >= {}.0 then", hi));
        out.line(format!("   {} := {};", field, hi));
        out.line("else");
        out.line(format!("   {} := {} (IEEE_Float_64'Rounding (X));", field, scalar_type(&m.ty)));
        out.line("end if;");
        out.pop();
        out.line(format!("end {};", set));
    }
}
