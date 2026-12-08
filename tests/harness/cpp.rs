use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;

use packet_builder::Language;
use packet_builder::generators::common::accessors;
use packet_builder::generators::cpp::{Types, ident, is_heap_free};
use packet_builder::ir::{Member, Module, Packet};

use super::{Case, Target, packet, quote, run, set_literal, set_literal_for, which};

pub struct CppTarget;

fn compiler() -> Option<&'static str> {
    ["clang++", "g++", "c++"].into_iter().find(|c| which(c).is_some())
}

/// Counts every allocation, and aborts one made while `h_forbid` is set: the
/// calls guarded that way belong to packets that must never allocate.
const ALLOCATION_GUARD: &str = r#"
static std::size_t h_allocations = 0;
static bool h_forbid = false;
static void* h_alloc(std::size_t n) {
    if (h_forbid) { std::fputs("allocation while decoding or encoding a packet that is heap free\n", stderr); std::abort(); }
    ++h_allocations;
    void* p = std::malloc(n ? n : 1);
    if (p == nullptr) std::abort();
    return p;
}
void* operator new(std::size_t n) { return h_alloc(n); }
void* operator new[](std::size_t n) { return h_alloc(n); }
void* operator new(std::size_t n, std::align_val_t) { return h_alloc(n); }
void* operator new[](std::size_t n, std::align_val_t) { return h_alloc(n); }
void* operator new(std::size_t n, const std::nothrow_t&) noexcept { return h_alloc(n); }
void* operator new[](std::size_t n, const std::nothrow_t&) noexcept { return h_alloc(n); }
void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t) noexcept { std::free(p); }
void operator delete(void* p, std::align_val_t) noexcept { std::free(p); }
void operator delete[](void* p, std::align_val_t) noexcept { std::free(p); }
void operator delete(void* p, std::size_t, std::align_val_t) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t, std::align_val_t) noexcept { std::free(p); }

struct h_guard {
    bool on;
    explicit h_guard(bool heap_free) : on(heap_free) { h_forbid = on; }
    ~h_guard() { h_forbid = false; }
    h_guard(const h_guard&) = delete;
    h_guard& operator=(const h_guard&) = delete;
};
"#;

/// The helpers every case calls: one `h_run` per packet type.
const PRELUDE: &str = r#"
static std::string h_q(std::string_view s) {
    std::string o = "\"";
    for (char ch : s) {
        const auto c = static_cast<unsigned char>(ch);
        if (ch == '"' || ch == '\\') { o += '\\'; o += ch; }
        else if (c < 0x20) { char t[8]; std::snprintf(t, sizeof t, "\\u%04x", static_cast<unsigned>(c)); o += t; }
        else o += ch;
    }
    return o + "\"";
}
static std::string h_hex(pb::Bytes b) {
    static const char d[] = "0123456789abcdef";
    std::string o = "\"";
    for (std::byte x : b) { o += d[static_cast<unsigned>(x) >> 4]; o += d[static_cast<unsigned>(x) & 15]; }
    return o + "\"";
}
static std::vector<std::byte> h_unhex(const char* h) {
    const std::size_t n = std::strlen(h) / 2;
    std::vector<std::byte> out(n);
    for (std::size_t i = 0; i < n; ++i) { unsigned v = 0; std::sscanf(h + 2 * i, "%2x", &v); out[i] = static_cast<std::byte>(v); }
    return out;
}
static void h_err(const char* pre, const pb::Error& e) {
    std::printf("\"%serror\":%s,\"%skind\":%s,\"%spath\":%s", pre, h_q(e.to_string()).c_str(), pre,
                h_q(pb::to_string(e.kind)).c_str(), pre, h_q(e.path.view()).c_str());
}
[[noreturn]] static void h_fail(const char* what) { std::fprintf(stderr, "harness check failed: %s\n", what); std::abort(); }

struct h_case {
    const char* hex;
    bool source;
    std::size_t unread_from, unread_to;
    bool heap_free;
};

template <class P>
struct h_hooks {
    pb::Result<P> (*decode)(pb::Reader&);
    void (*mutate)(P&);
    pb::Status (*encode)(const P&, pb::Writer&);
    pb::Result<pb::Progress<P>> (*try_decode)(std::span<const std::byte>);
    pb::Result<std::optional<std::size_t>> (*frame)(std::span<const std::byte>);
};

template <class P> static void h_nop(P&) {}

// Encode `p` three ways: into a growing writer (printed), into a fixed buffer
// (which must give the same bytes, without allocating when the packet is heap
// free), and into a buffer one byte too small (which must fail).
template <class P>
static void h_encode(const P& p, const h_case& c, const h_hooks<P>& h, const std::string& json) {
    pb::GrowingWriter w;
    const pb::Status st = h.encode(p, w);
    if (!st) { std::printf("{\"ok\":true,\"value\":%s,", json.c_str()); h_err("encode_", st.error()); std::printf("}\n"); return; }
    std::vector<std::byte> fixed(w.bytes().size() + 16, std::byte{0xAA});
    {
        h_guard guard(c.heap_free);
        pb::Writer fw(std::span<std::byte>(fixed.data(), fixed.size()));
        if (!h.encode(p, fw)) h_fail("encoding into a fixed buffer failed");
        const pb::Bytes a = w.bytes(), b = fw.bytes();
        if (a.size() != b.size() || (!a.empty() && std::memcmp(a.data(), b.data(), a.size()) != 0)) h_fail("fixed buffer differs");
    }
    if (!w.bytes().empty()) {
        std::vector<std::byte> small(w.bytes().size() - 1);
        pb::Writer sw(std::span<std::byte>(small.data(), small.size()));
        if (h.encode(p, sw)) h_fail("a buffer one byte too small was accepted");
    }
    std::printf("{\"ok\":true,\"value\":%s,\"encoded\":%s}\n", json.c_str(), h_hex(w.bytes()).c_str());
}

template <class P>
static void h_run(const h_case& c, const h_hooks<P>& h) {
    const std::vector<std::byte> in = h_unhex(c.hex);
    std::optional<pb::Source> src;
    if (c.source) {
        src.emplace(in.size(), 4, [&in, c](std::uint64_t at, std::span<std::byte> buf) -> const char* {
            const std::size_t a = static_cast<std::size_t>(at);
            if (std::max(a, c.unread_from) < std::min(a + buf.size(), c.unread_to)) return "fetched an unread byte";
            std::memcpy(buf.data(), in.data() + a, buf.size());
            return nullptr;
        });
    }
    pb::Reader r = c.source ? pb::Reader(*src) : pb::Reader(std::span<const std::byte>(in));
    auto res = [&] { h_guard guard(c.heap_free && !c.source); return h.decode(r); }();
    if (!res) {
        std::printf("{\"ok\":false,");
        h_err("", res.error());
        std::printf("}\n");
    } else {
        P p = std::move(*res);
        h.mutate(p);
        h_encode(p, c, h, p.to_json());
    }
    if (h.try_decode == nullptr) { std::printf("{}\n"); return; }
    h_guard guard(c.heap_free);
    const auto t = h.try_decode(in);
    if (!t) std::printf("{\"try\":\"error\"");
    else if (const auto* d = std::get_if<pb::Done<P>>(&*t)) std::printf("{\"try\":\"done\",\"n\":%zu", d->used);
    else std::printf("{\"try\":\"incomplete\",\"n\":%zu", std::get<pb::Incomplete>(*t).needed);
    if (h.frame != nullptr) {
        const auto f = h.frame(in);
        if (!f) std::printf(",\"frame\":\"error\"");
        else if (!*f) std::printf(",\"frame\":null");
        else std::printf(",\"frame\":%zu", **f);
    }
    std::printf("}\n");
}
"#;

/// The stem of member `m`'s accessors (`<stem>_kind`), or None when the
/// generator leaves them out because a member already has one of their names.
fn accessor_stem(p: &Packet, m: &Member, what: &str) -> Option<String> {
    let stem = ident(&m.name).trim_end_matches('_').to_string();
    let (get, set) = (format!("{}_{}", stem, what), format!("set_{}_{}", stem, what));
    (!p.members.iter().any(|x| ident(&x.name) == get || ident(&x.name) == set)).then_some(stem)
}

/// The key of a case's hooks: packet, arguments, version, and whether it starts from defaults.
type HookKey = (String, Vec<i64>, Option<u32>, bool);

impl CppTarget {
    /// Names of the shared hook functions of one (packet, arguments, version) kind.
    fn hooks(s: &mut String, module: &Module, cases: &[Case]) -> HashMap<HookKey, usize> {
        let mut kinds: HashMap<HookKey, usize> = HashMap::new();
        for c in cases {
            let key = (c.packet.clone(), c.args.clone(), c.version, c.defaults);
            if kinds.contains_key(&key) {
                continue;
            }
            let k = kinds.len();
            kinds.insert(key, k);
            let p = packet(module, &c.packet);
            let name = ident(&p.name);
            let version = c.versions(module);
            let set_r = version.map_or(String::new(), |(v, min, latest)| {
                format!("if (auto s = r.set_version({}, {}, {}); !s) return s.error(); ", v, min, latest)
            });
            let set_w = version.map_or(String::new(), |(v, min, latest)| {
                format!("if (auto s = w.set_version({}, {}, {}); !s) return s; ", v, min, latest)
            });
            if c.defaults {
                let _ = writeln!(
                    s,
                    "static pb::Result<{0}> h_dec{1}(pb::Reader&) {{ return pb::Result<{0}>({0}{{}}); }}",
                    name, k
                );
            } else {
                let _ = writeln!(
                    s,
                    "static pb::Result<{0}> h_dec{1}(pb::Reader& r) {{ {2}return {0}::decode_from(r{3}); }}",
                    name,
                    k,
                    set_r,
                    c.more_args()
                );
            }
            let _ = writeln!(
                s,
                "static pb::Status h_enc{1}(const {0}& p, pb::Writer& w) {{ {2}return p.encode(w{3}); }}",
                name,
                k,
                set_w,
                c.more_args()
            );
            if c.args.is_empty() {
                let try_call = match c.version {
                    Some(v) => format!("{}::try_decode_v(d, {})", name, v),
                    None => format!("{}::try_decode(d)", name),
                };
                let _ = writeln!(
                    s,
                    "static pb::Result<pb::Progress<{}>> h_try{}(std::span<const std::byte> d) {{ return {}; }}",
                    name, k, try_call
                );
                if super::has_frame(module, p) {
                    let _ = writeln!(
                        s,
                        "static pb::Result<std::optional<std::size_t>> h_frame{}(std::span<const std::byte> d) {{ return {}::frame_len(d); }}",
                        k, name
                    );
                }
            }
        }
        kinds
    }
}

impl Target for CppTarget {
    fn language(&self) -> Option<Language> {
        Some(Language::Cpp)
    }

    fn unavailable(&self) -> Option<String> {
        compiler().is_none().then(|| "no C++ compiler (clang++, g++, c++) on PATH".into())
    }

    fn harness(&self, module: &Module, cases: &[Case], zero_copy: bool) -> String {
        let mut s = String::from(
            "#include \"packets.hpp\"\n#include <cstdio>\n#include <cstdlib>\n#include <cstring>\n#include <new>\n\nusing namespace packets;\n",
        );
        s.push_str(ALLOCATION_GUARD);
        s.push_str(PRELUDE);
        let types = Types::new(module, zero_copy);
        let kinds = Self::hooks(&mut s, module, cases);
        s.push_str("\nint main() {\n");
        for c in cases {
            let p = packet(module, &c.packet);
            let name = ident(&p.name);
            let k = kinds[&(c.packet.clone(), c.args.clone(), c.version, c.defaults)];
            let (from, to) = c.unread.unwrap_or((0, 0));
            let heap_free = zero_copy && is_heap_free(module, p, &types);
            let mut m = String::new();
            // Getters feed setters: re-encoding must still give the input.
            for (member, _) in accessors::category_members(module, p) {
                if let Some(stem) = accessor_stem(p, member, "kind") {
                    let _ = write!(m, "if (auto k = p.{0}_kind()) p.set_{0}_kind(*k); ", stem);
                }
            }
            for (member, _) in accessors::scaled_members(p) {
                if let Some(stem) = accessor_stem(p, member, "value") {
                    let _ = write!(m, "p.set_{0}_value(p.{0}_value()); ", stem);
                }
            }
            for (path, v) in &c.set {
                let target = super::accessor(module, p, path, |_, m| ident(&m.name));
                if v.is_string() {
                    let _ = write!(m, "p.{} = {}; ", target, set_literal(v));
                } else {
                    let member = super::resolve_path(module, p, path).last().unwrap().1;
                    let _ = write!(
                        m,
                        "p.{0} = static_cast<std::remove_cvref_t<decltype(p.{0})>>({1}); ",
                        target,
                        set_literal_for(v, member)
                    );
                }
            }
            for (field, kind) in &c.set_kind {
                let member = super::member(p, field);
                let cat = module.categories.iter().find(|x| Some(&x.name) == member.category.as_ref()).unwrap();
                let value = cat.members.iter().find(|x| &x.name == kind).unwrap().value;
                let stem = accessor_stem(p, member, "kind").expect("a kind setter");
                let _ = write!(
                    m,
                    "p.set_{}_kind(*{}_from_number(static_cast<std::underlying_type_t<{}>>({}LL))); ",
                    stem,
                    ident(&cat.name),
                    ident(&cat.name),
                    value
                );
            }
            for (field, v) in &c.set_value {
                let stem = accessor_stem(p, super::member(p, field), "value").expect("a value setter");
                let _ = write!(m, "p.set_{}_value({:?}); ", stem, v);
            }
            let mutate = if m.is_empty() { format!("h_nop<{}>", name) } else { format!("+[]({}& p) {{ {}}}", name, m) };
            let stream = if c.args.is_empty() {
                let frame = if super::has_frame(module, p) { format!("h_frame{}", k) } else { "nullptr".into() };
                format!("h_try{}, {}", k, frame)
            } else {
                "nullptr, nullptr".into()
            };
            let _ = writeln!(
                s,
                "    h_run<{}>({{{}, {}, {}, {}, {}}}, {{h_dec{}, {}, h_enc{}, {}}});",
                name,
                quote(&c.hex),
                c.source,
                from,
                to,
                heap_free,
                k,
                mutate,
                k,
                stream
            );
        }
        s.push_str("    return 0;\n}\n");
        s
    }

    fn build_and_run(&self, dir: &Path, generated: &str, harness: &str) -> Result<String, String> {
        fs::write(dir.join("packets.hpp"), generated).unwrap();
        fs::write(dir.join("main.cpp"), harness).unwrap();
        let cxx = compiler().unwrap();
        // The header compiles on its own in another translation unit, and links with the
        // harness's (nothing may be defined twice).
        fs::write(dir.join("lib.cpp"), "#include \"packets.hpp\"\n").unwrap();
        let strict = ["-std=c++20", "-Wall", "-Wextra", "-Werror", "-pedantic"];
        let sanitize = std::env::var("PB_CPP_NO_SANITIZE").is_err();
        let mut flags: Vec<&str> = strict.to_vec();
        flags.extend(["-g", "-fno-exceptions"]);
        if sanitize {
            flags.extend(["-fsanitize=address,undefined", "-fno-sanitize-recover=all"]);
        }
        run(
            Command::new(cxx).current_dir(dir).args(&flags).args(["-c", "lib.cpp", "-o", "lib.o"]),
            "c++ (header alone)",
        )?;
        run(Command::new(cxx).current_dir(dir).args(&flags).args(["-c", "main.cpp", "-o", "main.o"]), "c++")?;
        run(Command::new(cxx).current_dir(dir).args(&flags).args(["main.o", "lib.o", "-o", "harness"]), "c++ (link)")?;
        run(&mut Command::new(dir.join("harness")), "c++ harness")
    }
}
