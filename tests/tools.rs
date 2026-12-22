//! The `doc`, `diff` and `fuzz` tools.

#[allow(dead_code)]
mod harness;

use std::fs;
use std::path::Path;
use std::process::Command;

use packet_builder::tools::{diff, doc, fuzz};
use packet_builder::{compile, compile_file};

#[test]
fn doc_draws_bit_diagrams() {
    let m = compile_file(Path::new("examples/oscar.packet")).unwrap();
    let text = doc::document(&m, "OSCAR");
    assert!(text.starts_with("# OSCAR\n"), "{}", text);
    assert!(text.contains("|     start     |    channel    |           sequence            |"), "{}", text);
    assert!(text.contains("/                          payload ...                          /"), "{}", text);
    assert!(text.contains("| 1 | 1 | `channel` | u8 : Channel strict |"), "{}", text);
    assert!(text.contains("### Channel (u8)"), "{}", text);

    // Sub-byte fields share a line.
    let m = compile("packet Bits be { a u4, b u4, c u16, d u8 }").unwrap();
    let d = doc::diagram(&m.layout(&m.packets[0]));
    assert!(d.contains("|   a   |   b   |               c               |       d       |"), "{}", d);
}

fn changes(old: &str, new: &str) -> Vec<(bool, String)> {
    let (a, b) = (compile(old).unwrap(), compile(new).unwrap());
    diff::diff(&a, &b).into_iter().map(|c| (c.compatible, c.message)).collect()
}

#[test]
fn diff_finds_wire_changes() {
    let base = "const Kind uint8 { a = 1, b = 2 }\npacket P be { k uint8 : Kind, n uint16, body switch k { 1 => x uint8, _ => rest bytes[] } }";
    assert!(changes(base, base).is_empty());
    let c = changes(base, &base.replace("n uint16", "n uint32"));
    assert!(
        c.contains(&(false, "P: field `n` changed from 2 bytes big-endian to 4 bytes big-endian".into())),
        "{:?}",
        c
    );
    let c = changes(base, &base.replace("P be", "P le"));
    assert!(c.iter().any(|(ok, m)| !ok && m.contains("little-endian")), "{:?}", c);
    let c = changes(base, &base.replace("k uint8 : Kind, n uint16", "n uint16, k uint8 : Kind"));
    assert!(c.iter().any(|(ok, m)| !ok && m.contains("moved")), "{:?}", c);
    let c = changes(base, &base.replace(", n uint16", ""));
    assert!(c.contains(&(false, "P: field `n` was removed".into())), "{:?}", c);
    let c = changes(base, &base.replace("b = 2", "b = 2, c = 3"));
    assert_eq!(c, [(true, "new Kind.c = 3".to_string())]);
    let c = changes(base, &base.replace("b = 2", "b = 4"));
    assert_eq!(c, [(false, "Kind.b changed from 2 to 4".to_string())]);
    let c = changes(base, &base.replace("1 => x uint8,", "1 => x uint8, 2 => y uint16,"));
    assert_eq!(c, [(true, "PBody: new arm `y` for [2]".to_string())]);
    let c = changes(base, &format!("{}\npacket Q {{ z uint8 }}", base));
    assert_eq!(c, [(true, "new packet `Q`".to_string())]);
}

/// Changes to a packet that keep its fields' names and mostly their sizes:
/// (old, new, what the report says).
#[test]
fn diff_finds_changes_in_how_fields_are_read() {
    let cases = [
        ("packet P be { n uint8, a bytes[n] }", "packet P be { n uint8, a bytes[n * 2] }", "`n * 2` of them"),
        ("packet P { a uint8[] until last == 0 }", "packet P { a uint8[] until last == 1 }", "until `last == 1`"),
        ("packet P { a bytes term 0xff }", "packet P { a bytes term 0x00 }", "up to 00"),
        ("packet P { a bytes term 0xff }", "packet P { a bytes term 0xff optional }", "or the end"),
        ("packet P { n uint8, a uint8[] size n }", "packet P { n uint8, a uint8[] size n + 1 }", "size of `a`"),
        ("packet P { a uint8[] size 4 }", "packet P { a uint8[] size 4 exact }", "`4 exact`"),
        (
            "packet P { c uint32 = crc32(d), d bytes[] }",
            "packet P { c uint32 = crc32c(d), d bytes[] }",
            "derivation of `c` changed from `= crc32(d)` to `= crc32c(d)`",
        ),
        ("packet P { c uint8 = 1 }", "packet P { c uint8 = 1 lenient }", "`= 1 lenient`"),
        (
            "packet P { c uint8 = len(d) placeholder 0, d bytes[] }",
            "packet P { c uint8 = len(d) placeholder 1, d bytes[] }",
            "derivation of `c`",
        ),
        ("packet P { c uint32 == 1 }", "packet P { c uint32 == 2 }", "checks of `c` changed from `c == 1` to `c == 2`"),
        ("packet P { c uint32 == 1 }", "packet P { c uint32 }", "to none"),
        ("packet P { c uint8 in {1, 5} }", "packet P { c uint8 in {1, 6} }", "`c in {1, 6}`"),
        (
            "packet H { a uint8, b uint8 } packet P { h H, d bytes[h.a] }",
            "packet H { a uint8, b uint8 } packet P { h H, d bytes[h.b] }",
            "`h.b` of them",
        ),
        (
            "packet P { k uint8, b switch k { 1..3 => a uint8, _ => n } }",
            "packet P { k uint8, b switch k { 1..4 => a uint8, _ => n } }",
            "[1, 2, 3, 4] instead of [1, 2, 3]",
        ),
        ("packet P { c uint8 in 1..9 }", "packet P { c uint8 in 1..5 }", "`c >= 1 and c <= 5`"),
        ("packet P { m bytes[2] == \"AB\" }", "packet P { m bytes[2] == \"AC\" }", "x\"4143\""),
        ("packet P { s string(uint8) latin1 }", "packet P { s string(uint8) utf16le }", "text encoding of `s`"),
        (
            "packet P { a uint8, b uint8, u switch a { 1 => x uint8, _ => y } }",
            "packet P { a uint8, b uint8, u switch b { 1 => x uint8, _ => y } }",
            "picked by `b`",
        ),
        (
            "packet P { a uint8, u switch a { 1 => x uint8 } }",
            "packet P { a uint8, u switch a { 1 => x int8 } }",
            "arm `x` changed from 1 byte to 1 byte signed",
        ),
        (
            "packet P { a uint8, u switch a { 1 => x uint8 } }",
            "packet P { a uint8, u switch a { 2 => x uint8 } }",
            "arm `x` is now picked by [2] instead of [1]",
        ),
        (
            "packet E { x uint8 } packet P { a uint8, e E at a }",
            "packet E { x uint8 } packet P { a uint8, e E at a + 4 }",
            "at `a + 4`",
        ),
        ("packet P { a uint8 }", "packet P { a int8 }", "from 1 byte to 1 byte signed"),
        ("packet P { a uint8 }", "packet P { a bool }", "1 byte bool"),
        ("packet P { a uint8 scale 0.1 }", "packet P { a uint8 scale 0.2 }", "scale of `a`"),
        (
            "packet Q(x uint8) { a bytes[x] } packet P { a uint8, b uint8, q Q(a) }",
            "packet Q(x uint8) { a bytes[x] } packet P { a uint8, b uint8, q Q(b) }",
            "to packet Q(b)",
        ),
        (
            "packet Q(x uint8) { a bytes[x] }",
            "packet Q(x uint16) { a bytes[x] }",
            "parameters changed from (u8) to (u16)",
        ),
        ("packet P { a uint8, assert a < 3 }", "packet P { a uint8, assert a < 5 }", "`assert a < 5` was added"),
        ("packet P { a uint8[4], b uint8 }", "packet P { a uint8[5], b uint8 }", "`5` of them"),
        (
            "packet P { n uint8, calc m uint8 = n * 2, a bytes[m] }",
            "packet P { n uint8, calc m uint8 = n * 3, a bytes[m] }",
            "`m` is now calculated as",
        ),
        ("version 2 packet P { a uint8, @2 b uint8 }", "version 3 packet P { a uint8, @3 b uint8 }", "(version 2)"),
        ("version 2 packet P { a uint8 }", "version 1 packet P { a uint8 }", "version 2 was removed"),
        (
            "const K uint8 { a = 1 } packet P { k uint8 : K strict }",
            "const K uint8 { a = 1, b = 2 } packet P { k uint8 : K strict }",
            "checks of `k`",
        ),
    ];
    for (old, new, says) in cases {
        for text in [old, new] {
            assert!(changes(text, text).is_empty(), "{} differs from itself", text);
        }
        let c = changes(old, new);
        assert!(c.iter().any(|(ok, m)| !ok && m.contains(says)), "{} -> {}: {:?}", old, new, c);
    }
}

#[test]
fn diff_accepts_compatible_changes() {
    let same = [
        // The name of a parameter, a calculated field nothing reads, notes
        // and relaxed checks are not on the wire.
        ("packet Q(x uint8) { a bytes[x] }", "packet Q(n uint8) { a bytes[n] }"),
        ("packet P { a uint8 }", "packet P { a uint8, calc b uint8 = a + 1 }"),
        ("packet P { a uint8 == 1 lenient }", "packet P { a uint8 == 2 lenient }"),
        ("packet P { a uint8, b bytes[(a + 1) * 2] }", "packet P { a uint8, b bytes[((a + 1)) * 2] }"),
    ];
    // The same set of values, however it is written.
    let set = |values: &str| format!("packet P {{ a uint8 in {} }}", values);
    let arm = |values: &str| format!("packet P {{ k uint8, b switch k {{ {} => a uint8, _ => n }} }}", values);
    for (old, new) in
        [(set("{5, 1}"), set("{1, 5, 1}")), (set("{3, 1, 2}"), set("1..3")), (arm("1..3"), arm("3, 1, 2"))]
    {
        assert_eq!(changes(&old, &new), [], "{} -> {}", old, new);
    }
    for (old, new) in same {
        assert_eq!(changes(old, new), [], "{} -> {}", old, new);
    }
    // A new latest version leaves the earlier ones alone.
    let base = |latest: u32, extra: &str| {
        format!(
            "version {} const M uint8 = 1 {} packet P {{ ver uint8 = version, m uint8 == M, k uint8, \
             body switch k {{ 1 => a uint8, @2.. 2 => b uint16, _ => c bytes[] }} }}",
            latest, extra
        )
    };
    let c = changes(&base(2, ""), &base(3, "@3 const M uint8 = 7"));
    assert_eq!(c, [(true, "new version 3".to_string())]);
    // A new member of a family changes its tags' derivation, not the wire.
    let family = |more: &str| {
        format!("switch F be {{ version 2 header {{ t uint8 }} packet A when t = 1 {{ x uint8 }} {} }}", more)
    };
    let c = changes(&family(""), &family("@2.. packet B when t = 2 { y uint8 }"));
    assert!(!c.is_empty() && c.iter().all(|(ok, _)| *ok), "{:?}", c);
}

#[test]
fn every_description_is_the_same_as_itself() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut checked = 0;
    for dir in ["examples", "examples/net", "tests/specs"] {
        for entry in fs::read_dir(root.join(dir)).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "packet") {
                let m = packet_builder::compile_file(&path).unwrap();
                assert_eq!(diff::diff(&m, &m), [], "{}", path.display());
                checked += 1;
            }
        }
    }
    assert!(checked > 10);
}

#[test]
fn diff_command_fails_on_incompatible_changes() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("diff");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("a.packet"), "packet P { n uint16 }").unwrap();
    fs::write(dir.join("b.packet"), "packet P { n uint32 }").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_packet_builder"))
        .args(["diff", dir.join("a.packet").to_str().unwrap(), dir.join("b.packet").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("incompatible: P: field `n` changed"));
}

/// Every vector of every spec (with the truncated and bit-flipped variants):
/// (spec name, packet, bytes).
fn vectors() -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for spec in harness::load_specs() {
        for c in &spec.cases {
            out.push((spec.name.clone(), c.packet.clone(), c.hex.clone()));
        }
    }
    out
}

#[test]
fn rust_fuzz_round_trips_hold_for_every_vector() {
    if harness::which("rustc").is_none() {
        return;
    }
    let all = vectors();
    for spec in harness::load_specs() {
        let dir = harness::work_dir("fuzz-rust", &spec.name);
        let files = fuzz::rust_project(&spec.module, "spec");
        for (name, text) in &files {
            let path = dir.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        assert!(
            files.iter().any(|(n, _)| n == "Cargo.toml") && files.iter().any(|(n, _)| n.starts_with("fuzz_targets/"))
        );
        let mut main = String::from(
            "#[path = \"src/packets.rs\"]\nmod packets;\n#[path = \"src/roundtrip.rs\"]\nmod roundtrip;\n\n",
        );
        main.push_str("fn unhex(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }\n\nfn main() {\n");
        for (_, packet, hex) in all.iter().filter(|v| v.0 == spec.name) {
            if spec.module.packets.iter().any(|p| &p.name == packet && p.params.is_empty()) {
                main.push_str(&format!("    roundtrip::roundtrip_{}(&unhex(\"{}\"));\n", packet, hex));
            }
        }
        main.push_str("}\n");
        fs::write(dir.join("main.rs"), main).unwrap();
        harness::run(
            Command::new("rustc").current_dir(&dir).args([
                "--edition",
                "2024",
                "-A",
                "warnings",
                "main.rs",
                "-o",
                "run",
            ]),
            "rustc",
        )
        .unwrap_or_else(|e| panic!("{}: {}", spec.name, e));
        harness::run(&mut Command::new(dir.join("run")), "round trips")
            .unwrap_or_else(|e| panic!("{}: {}", spec.name, e));
    }
}

#[test]
fn c_fuzz_harnesses_build_and_hold_for_every_vector() {
    let Some(cc) = ["cc", "clang", "gcc"].into_iter().find(|c| harness::which(c).is_some()) else { return };
    let spec = harness::load_specs().into_iter().find(|s| s.name == "oscar").unwrap();
    let dir = harness::work_dir("fuzz-c", "oscar");
    for (name, text) in fuzz::c_harnesses(&spec.module, "oscar") {
        fs::write(dir.join(name), text).unwrap();
    }
    let mut inputs = Vec::new();
    for (i, (_, packet, hex)) in vectors().iter().filter(|v| v.0 == "oscar" && v.1 == "Flap").enumerate() {
        let bytes: Vec<u8> =
            (0..hex.len()).step_by(2).map(|j| u8::from_str_radix(&hex[j..j + 2], 16).unwrap()).collect();
        let path = dir.join(format!("in{}-{}", i, packet));
        fs::write(&path, bytes).unwrap();
        inputs.push(path);
    }
    harness::run(
        Command::new(cc).current_dir(&dir).args([
            "-g",
            "-std=c11",
            "-Wall",
            "-Werror",
            "-DPB_FUZZ_MAIN",
            "-fsanitize=address,undefined",
            "fuzz_flap.c",
            "-o",
            "run_flap",
            "-lm",
        ]),
        "cc",
    )
    .unwrap();
    harness::run(Command::new(dir.join("run_flap")).args(&inputs), "fuzz harness").unwrap();
}
