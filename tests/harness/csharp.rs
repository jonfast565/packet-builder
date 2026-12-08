use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use packet_builder::generators::common::accessors;
use packet_builder::generators::csharp::{accessor_names, namespace, prop_name};
use packet_builder::ir::{Module, ValueType};
use packet_builder::{GenOptions, Language};

use super::{Case, Target, packet, quote, run, set_literal_for, which};

pub struct CSharpTarget;

/// (dotnet executable, csc.dll, reference assembly directory)
fn toolchain() -> Option<(PathBuf, PathBuf, PathBuf)> {
    let dotnet = which("dotnet")?;
    // `dotnet --list-sdks` prints "10.0.401 [/root/sdk]"; Homebrew keeps the
    // root under libexec rather than next to the `dotnet` binary.
    let listed = Command::new(&dotnet).arg("--list-sdks").output().ok().and_then(|o| {
        let text = String::from_utf8_lossy(&o.stdout).into_owned();
        let line = text.lines().last()?.to_string();
        let path = line.split_once('[')?.1.trim_end_matches(']');
        Some(PathBuf::from(path).parent()?.to_path_buf())
    });
    let root = match listed {
        Some(root) => root,
        None => fs::canonicalize(&dotnet).ok()?.parent()?.to_path_buf(),
    };
    // Highest version directory ("10.0.1" sorts after "8.0.31").
    let newest = |dir: PathBuf| -> Option<PathBuf> {
        let version = |p: &PathBuf| -> Vec<u64> {
            let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            name.split(|c: char| !c.is_ascii_digit()).filter_map(|x| x.parse().ok()).collect()
        };
        let mut entries: Vec<PathBuf> = fs::read_dir(dir).ok()?.filter_map(|e| e.ok().map(|e| e.path())).collect();
        entries.sort_by_key(version);
        entries.pop()
    };
    let csc = newest(root.join("sdk"))?.join("Roslyn").join("bincore").join("csc.dll");
    let refs = newest(newest(root.join("packs").join("Microsoft.NETCore.App.Ref"))?.join("ref"))?;
    (csc.is_file() && refs.is_dir()).then_some((dotnet, csc, refs))
}

impl Target for CSharpTarget {
    fn language(&self) -> Option<Language> {
        Some(Language::CSharp)
    }

    fn unavailable(&self) -> Option<String> {
        toolchain().is_none().then(|| "dotnet SDK (csc.dll and reference assemblies) not found".into())
    }

    fn harness(&self, module: &Module, cases: &[Case], _zero_copy: bool) -> String {
        let mut s = String::from("using System;\nusing System.Globalization;\nusing System.Linq;\n");
        let _ = writeln!(s, "using {};\n", namespace(&GenOptions::default()));
        s.push_str("static class Harness\n{\n");
        s.push_str(
            "    static string Hx(byte[] b) => \"\\\"\" + Convert.ToHexString(b).ToLowerInvariant() + \"\\\"\";\n",
        );
        s.push_str("    static string Q(string s) => \"\\\"\" + s.Replace(\"\\\\\", \"\\\\\\\\\").Replace(\"\\\"\", \"\\\\\\\"\") + \"\\\"\";\n");
        s.push_str("    static string E(PbException e, string pre) => \",\\\"\" + pre + \"error\\\":\" + Q(e.Message) + \",\\\"\" + pre + \"kind\\\":\" + Q(e.Kind.ToString().ToLowerInvariant()) + \",\\\"\" + pre + \"path\\\":\" + Q(e.Path);\n\n");
        s.push_str("    static void Main()\n    {\n");
        for c in cases {
            let p = packet(module, &c.packet);
            s.push_str("        {\n");
            let _ = writeln!(s, "            {} p;", p.name);
            let ver = c.version.map(|v| format!(", version: {}", v)).unwrap_or_default();
            if c.source {
                let check = match c.unread {
                    Some((from, to)) => format!(
                        "if (Math.Max(at, {}L) < Math.Min(at + buf.Length, {}L)) throw new System.IO.IOException(\"fetched an unread byte\"); ",
                        from, to
                    ),
                    None => String::new(),
                };
                let _ = writeln!(
                    s,
                    "            try {{ var sd = Convert.FromHexString({}); var src = new PbSource(sd.Length, {}, (at, buf) => {{ {}sd.AsSpan((int)at, buf.Length).CopyTo(buf); }}); p = {}.DecodeFrom(new PbReader(src)); }}",
                    quote(&c.hex),
                    super::SOURCE_PAGE,
                    check,
                    p.name
                );
            } else if c.defaults {
                let _ = writeln!(s, "            try {{ p = new {}(); }}", p.name);
            } else {
                let _ = writeln!(
                    s,
                    "            try {{ p = {}.Decode(Convert.FromHexString({}){}{}); }}",
                    p.name,
                    quote(&c.hex),
                    c.more_args(),
                    ver
                );
            }
            s.push_str("            catch (PbException e) { Console.WriteLine(\"{\\\"ok\\\":false\" + E(e, \"\") + \"}\"); goto done; }\n");
            // Getters feed setters: re-encoding must still give the input.
            for (m, _) in accessors::category_members(module, p) {
                if let Some((get, set)) = accessor_names(p, m, "kind") {
                    let _ = writeln!(s, "            {{ var k = p.{}(); if (k != null) p.{}(k); }}", get, set);
                }
            }
            for (m, _) in accessors::scaled_members(p) {
                if let Some((get, set)) = accessor_names(p, m, "value") {
                    let _ = writeln!(s, "            p.{}(p.{}());", set, get);
                }
            }
            for (name, v) in &c.set {
                let m = super::resolve_path(module, p, name).last().unwrap().1;
                let mut lit = set_literal_for(v, m);
                if m.ty == (ValueType::Float { width: 32 }) && v.is_number() {
                    lit.push('f');
                }
                let _ = writeln!(
                    s,
                    "            p.{} = {};",
                    super::accessor(module, p, name, |o, m| prop_name(&o.name, &m.name)),
                    lit
                );
            }
            for (name, kind) in &c.set_kind {
                let (_, set) = accessor_names(p, super::member(p, name), "kind").expect("category setter");
                let _ = writeln!(s, "            p.{}({});", set, quote(kind));
            }
            for (name, v) in &c.set_value {
                let (_, set) = accessor_names(p, super::member(p, name), "value").expect("scale setter");
                let _ = writeln!(s, "            p.{}({:?});", set, v);
            }
            s.push_str("            var v = p.ToJson();\n");
            s.push_str("            byte[] b;\n");
            let enc = c.args_then(&ver);
            let _ = writeln!(s, "            try {{ b = p.Encode({}); }}", enc);
            s.push_str("            catch (PbException e) { Console.WriteLine(\"{\\\"ok\\\":true,\\\"value\\\":\" + v + E(e, \"encode_\") + \"}\"); goto done; }\n");
            s.push_str("            Console.WriteLine(\"{\\\"ok\\\":true,\\\"value\\\":\" + v + \",\\\"encoded\\\":\" + Hx(b) + \"}\");\n");
            s.push_str("            done:;\n        }\n");
            if !c.args.is_empty() {
                s.push_str("        Console.WriteLine(\"{}\");\n");
                continue;
            }
            s.push_str("        {\n");
            let _ = writeln!(s, "            var d = Convert.FromHexString({});", quote(&c.hex));
            s.push_str("            string s;\n");
            let _ = writeln!(
                s,
                "            try {{ var st = {}.TryDecode(d{}); s = st.IsDone ? \"{{\\\"try\\\":\\\"done\\\",\\\"n\\\":\" + st.Consumed : \"{{\\\"try\\\":\\\"incomplete\\\",\\\"n\\\":\" + st.Needed; }}",
                p.name, ver
            );
            s.push_str("            catch (PbException) { s = \"{\\\"try\\\":\\\"error\\\"\"; }\n");
            if super::has_frame(module, p) {
                let _ = writeln!(
                    s,
                    "            try {{ var f = {}.FrameLen(d); s += f == null ? \",\\\"frame\\\":null\" : \",\\\"frame\\\":\" + f; }}",
                    p.name
                );
                s.push_str("            catch (PbException) { s += \",\\\"frame\\\":\\\"error\\\"\"; }\n");
            }
            s.push_str("            Console.WriteLine(s + \"}\");\n        }\n");
        }
        s.push_str("    }\n}\n");
        s
    }

    fn build_and_run(&self, dir: &Path, generated: &str, harness: &str) -> Result<String, String> {
        let (dotnet, csc, refs) = toolchain().unwrap();
        fs::write(dir.join("Packets.cs"), generated).unwrap();
        fs::write(dir.join("Main.cs"), harness).unwrap();
        fs::write(
            dir.join("harness.runtimeconfig.json"),
            r#"{"runtimeOptions":{"tfm":"net8.0","rollForward":"LatestMajor","framework":{"name":"Microsoft.NETCore.App","version":"8.0.0"}}}"#,
        )
        .unwrap();
        let mut cmd = Command::new(&dotnet);
        cmd.current_dir(dir).arg(&csc).args(["-nologo", "-warnaserror+", "-nowarn:CS0164", "-out:harness.dll"]);
        for r in fs::read_dir(&refs).unwrap() {
            let r = r.unwrap().path();
            if r.extension().map(|e| e == "dll").unwrap_or(false) {
                cmd.arg(format!("-r:{}", r.display()));
            }
        }
        cmd.args(["Packets.cs", "Main.cs"]);
        run(&mut cmd, "csc")?;
        run(Command::new(&dotnet).current_dir(dir).arg("harness.dll"), "c# harness")
    }
}
