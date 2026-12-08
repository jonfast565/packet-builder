//! The extra procedures some packets get: name-based accessors for fields
//! tagged with a category (`<T>_<f>_kind`, `<T>_set_<f>_kind`), real-valued
//! accessors for scaled fields (`<T>_<f>_value`, `<T>_set_<f>_value`), and
//! `<T>_init` for packets whose byte sequences have magic values (an
//! allocatable component cannot be given a default value).

use super::expr::int64;
use super::naming::{
    Accessor, accessor_name, byte_list, component, init_name, int_kind, needs_init, raw_string, real64_text, type_name,
};
use crate::generators::common::Out;
use crate::generators::common::accessors::{category_members, first_names, float_text, int_bounds, scaled_members};
use crate::ir::{Module, Packet, ValueType};

/// Every module-level name the accessors of `p` take.
pub fn names(module: &Module, p: &Packet) -> Vec<String> {
    let mut out = Vec::new();
    for (m, _) in category_members(module, p) {
        out.push(accessor_name(&p.name, &m.name, Accessor::Kind));
        out.push(accessor_name(&p.name, &m.name, Accessor::SetKind));
    }
    for (m, _) in scaled_members(p) {
        out.push(accessor_name(&p.name, &m.name, Accessor::Value));
        out.push(accessor_name(&p.name, &m.name, Accessor::SetValue));
    }
    if needs_init(p) {
        out.push(init_name(&p.name));
    }
    out
}

/// The stored form of a category value in an integer of `ty`: unsigned
/// values below 64 bits as their value, others their bit pattern.
fn stored(v: i64, ty: &ValueType) -> i64 {
    match ty {
        ValueType::Int { width, signed: false } if *width < 64 => v & ((1i64 << width) - 1),
        _ => v,
    }
}

pub fn emit(out: &mut Out, module: &Module, p: &Packet) {
    let t = type_name(&p.name);
    for (m, cat) in category_members(module, p) {
        let f = format!("pbv%{}", component(&m.name));
        let kind = int_kind_of(&m.ty);

        let get = accessor_name(&p.name, &m.name, Accessor::Kind);
        out.line("");
        out.line(format!(
            "!> The name of the {} value in {}, or '' when the category does not name it.",
            cat.name, m.name
        ));
        out.open(format!("function {}(pbv) result(pb_name)", get));
        out.line(format!("type({}), intent(in) :: pbv", t));
        out.line("character(len=:), allocatable :: pb_name");
        out.open(format!("select case (int({}, int64))", f));
        for c in first_names(cat) {
            out.line(format!("case ({})", int64(stored(c.value, &m.ty))));
            out.line(format!("  pb_name = {}", raw_string(&c.name)));
        }
        out.line("case default");
        out.line("  pb_name = ''");
        out.close("end select");
        out.close(format!("end function {}", get));

        let set = accessor_name(&p.name, &m.name, Accessor::SetKind);
        out.line("");
        out.line(format!(
            "!> Store the {} member called PB_NAME in {}; false (and {} unchanged) for an unknown name.",
            cat.name, m.name, m.name
        ));
        out.open(format!("function {}(pbv, pb_name) result(pb_ok)", set));
        out.line(format!("type({}), intent(inout) :: pbv", t));
        out.line("character(len=*), intent(in) :: pb_name");
        out.line("logical :: pb_ok");
        out.line("pb_ok = .true.");
        // Compared with their lengths: Fortran pads the shorter string with blanks.
        for (i, c) in cat.members.iter().enumerate() {
            let test = format!("len(pb_name) == {} .and. pb_name == {}", c.name.len(), raw_string(&c.name));
            out.line(format!("{}if ({}) then", if i == 0 { "" } else { "else " }, test));
            let v = stored(c.value, &m.ty);
            let lit = if kind == "int64" { int64(v) } else { format!("int({}, {})", int64(v), kind) };
            out.line(format!("  {} = {}", f, lit));
        }
        out.line("else");
        out.line("  pb_ok = .false.");
        out.line("end if");
        out.close(format!("end function {}", set));
    }

    for (m, s) in scaled_members(p) {
        let f = format!("pbv%{}", component(&m.name));
        let (factor, offset) = (real64_text(&float_text(s.factor)), real64_text(&float_text(s.offset)));
        let plus = if s.offset != 0.0 { format!(" + {}", offset) } else { String::new() };
        let (lo, hi) = int_bounds(&m.ty);

        let get = accessor_name(&p.name, &m.name, Accessor::Value);
        out.line("");
        out.line(format!("!> {} as a real number: raw * {}{}.", m.name, float_text(s.factor), plus));
        out.open(format!("function {}(pbv) result(pb_v)", get));
        out.line(format!("type({}), intent(in) :: pbv", t));
        out.line("real(real64) :: pb_v");
        out.line(format!("pb_v = real({}, real64) * {}{}", f, factor, plus));
        out.close(format!("end function {}", get));

        let set = accessor_name(&p.name, &m.name, Accessor::SetValue);
        out.line("");
        out.line(format!(
            "!> Store the raw value nearest PB_V in {} (ties away from zero, clamped to {}..{}; NaN stores 0).",
            m.name, lo, hi
        ));
        out.open(format!("subroutine {}(pbv, pb_v)", set));
        out.line(format!("type({}), intent(inout) :: pbv", t));
        out.line("real(real64), intent(in) :: pb_v");
        out.line("real(real64) :: pb_raw");
        out.line(format!("pb_raw = anint((pb_v - {}) / {})", offset, factor));
        out.open("if (ieee_is_nan(pb_raw)) then");
        out.line(format!("{} = 0", f));
        out.close("else");
        out.push();
        out.line(format!(
            "{} = int(max({}, min({}, pb_raw)), {})",
            f,
            real64_text(&float_text(lo as f64)),
            real64_text(&float_text(hi as f64)),
            int_kind_of(&m.ty)
        ));
        out.close("end if");
        out.close(format!("end subroutine {}", set));
    }

    if needs_init(p) {
        let name = init_name(&p.name);
        out.line("");
        out.line("!> Set PBV to its default value: members with `==` hold their magic values,");
        out.line("!> byte sequences included (which an allocatable component cannot hold by default).");
        out.open(format!("subroutine {}(pbv)", name));
        out.line(format!("type({}), intent(out) :: pbv", t));
        for m in &p.members {
            match m.magic_bytes() {
                Some([]) => out.line(format!("allocate(pbv%{}(0))", component(&m.name))),
                Some(b) => out.line(format!("pbv%{} = {}", component(&m.name), byte_list(b))),
                None => {}
            }
        }
        out.close(format!("end subroutine {}", name));
    }
}

/// The storage kind of an integer member.
fn int_kind_of(ty: &ValueType) -> &'static str {
    match ty {
        ValueType::Int { width, signed } => int_kind(*width, *signed),
        _ => "int64",
    }
}
