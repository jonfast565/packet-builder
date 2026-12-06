//! Stream helpers: `try_decode` (a packet, or how many more bytes are
//! needed) and `frame_len` (a packet's size from its header).

use super::decode::status;
use super::expr::store_value;
use super::naming::{Cpp, ident};
use crate::generators::common::{Dialect, Mode, Out, Scope, mask};
use crate::ir::{Codec, Module, Packet};

/// Declarations inside the class: `noexcept` for packets that never allocate.
pub fn declare(out: &mut Out, module: &Module, p: &Packet, noexcept: &str) {
    if !p.params.is_empty() {
        return;
    }
    let name = ident(&p.name);
    out.line("/// Decode from a buffer that may end mid-packet (a stream): the packet and the bytes it");
    out.line("/// took, or how many more bytes are needed at least.");
    out.line(format!(
        "[[nodiscard]] static pb::Result<pb::Progress<{}>> try_decode(std::span<const std::byte> data){};",
        name, noexcept
    ));
    if p.versions.is_some() {
        out.line("/// `try_decode` as protocol version `version`.");
        out.line(format!(
            "[[nodiscard]] static pb::Result<pb::Progress<{}>> try_decode_v(std::span<const std::byte> data, std::uint32_t version){};",
            name, noexcept
        ));
    }
    if let Some(f) = module.frame_length(p) {
        out.line(format!(
            "/// The size of the packet at the start of `data`, from its first {} byte(s); nothing until they are there.",
            f.header_bytes
        ));
        out.line(format!(
            "[[nodiscard]] static pb::Result<std::optional<std::size_t>> frame_len(std::span<const std::byte> data){};",
            noexcept
        ));
    }
}

/// `try_decode` as a function over reader `pb_r`, already set up.
fn try_body(out: &mut Out, name: &str) {
    out.line(format!("auto pb_p = {}::decode_from(pb_r);", name));
    out.line(format!(
        "if (pb_p) return pb::Progress<{0}>(pb::Done<{0}>{{std::move(*pb_p), (pb_r.position_bits() + 7) / 8}});",
        name
    ));
    out.open("if (pb_p.error().kind == pb::ErrorKind::Incomplete) {");
    out.line(format!(
        "return pb::Progress<{}>(pb::Incomplete{{std::max<std::size_t>((pb_p.error().needed_bits + 7) / 8, 1)}});",
        name
    ));
    out.close("}");
    out.line("return pb_p.error();");
}

/// The definitions of the helpers declared by [`declare`].
pub fn define(out: &mut Out, module: &Module, p: &Packet, noexcept: &str) {
    if !p.params.is_empty() {
        return;
    }
    let name = ident(&p.name);
    out.line("");
    out.open(format!(
        "inline pb::Result<pb::Progress<{0}>> {0}::try_decode(std::span<const std::byte> data){1} {{",
        name, noexcept
    ));
    out.line("pb::Reader pb_r(data);");
    try_body(out, &name);
    out.close("}");
    if p.versions.is_some() {
        let (min, latest) = p.version_bounds();
        out.line("");
        out.open(format!(
            "inline pb::Result<pb::Progress<{0}>> {0}::try_decode_v(std::span<const std::byte> data, std::uint32_t version){1} {{",
            name, noexcept
        ));
        out.line("pb::Reader pb_r(data);");
        out.line(status(format!("pb_r.set_version(version, {}, {})", min, latest)));
        try_body(out, &name);
        out.close("}");
    }
    let Some(f) = module.frame_length(p) else { return };
    let scope = Scope::<Cpp>::new(p, Mode::Decode);
    out.line("");
    out.open(format!(
        "inline pb::Result<std::optional<std::size_t>> {}::frame_len(std::span<const std::byte> data){} {{",
        name, noexcept
    ));
    if f.header_bytes > 0 {
        out.line(format!("if (data.size() < {}) return std::optional<std::size_t>();", f.header_bytes));
    }
    if !f.fields.is_empty() || !f.calcs.is_empty() {
        out.line(format!("{} p;", name));
    }
    for (fi, h) in f.fields.iter().enumerate() {
        let m = &p.members[h.member];
        // A field elsewhere in other protocol versions is read in its own.
        match &h.when {
            Some(c) => out.open(format!("if ({}) {{", scope.expr(c))),
            None => out.open("{"),
        }
        out.line("pb::Reader pb_r(data);");
        out.line(status(format!("pb_r.skip_bits({})", h.offset_bits)));
        let call = match &h.container {
            Codec::Bytes { nbytes, endian } => format!("pb_r.read_uint({}, {})", nbytes, Cpp::little(endian)),
            _ => format!("pb_r.read_bits({})", h.container_bits),
        };
        out.line("std::uint64_t pb_c = 0;");
        out.line(format!("if (auto pb_a = {}) pb_c = *pb_a; else return pb_a.error();", call));
        let bits = format!("((pb_c >> {}) & 0x{:x}ULL)", h.shift, mask(h.bits));
        let st = super::naming::scalar_type(&m.ty);
        let v = if h.signed {
            format!("static_cast<{}>(pb::sext({}, {}))", st, bits, h.bits)
        } else {
            format!("static_cast<{}>({})", st, bits)
        };
        out.line(format!("p.{} = {};", ident(&m.name), v));
        out.close("}");
        // The rest of the header, once the version field says how long it is.
        if let (0, Some(need)) = (fi, &f.version_header) {
            out.line(format!(
                "if (static_cast<std::int64_t>(data.size()) < {}) return std::optional<std::size_t>();",
                scope.expr(need)
            ));
        }
    }
    for &c in &f.calcs {
        let m = &p.members[c];
        if let Some(e) = m.calc_expr() {
            out.line(format!("p.{} = {};", ident(&m.name), store_value(scope.expr(e), &m.ty)));
        }
    }
    out.line(format!("const std::int64_t pb_n = {};", scope.expr(&f.total)));
    out.line("if (pb_n < 0) return pb::Reader(data).error(pb::ErrorKind::Invalid, \"negative length \", pb_n);");
    out.line("return std::optional<std::size_t>(static_cast<std::size_t>(pb_n));");
    out.close("}");
}
