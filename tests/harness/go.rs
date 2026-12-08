use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;

use packet_builder::Language;
use packet_builder::generators::common::{accessors, pascal_case};
use packet_builder::generators::go::field_name;
use packet_builder::ir::Module;

use super::{Case, Target, packet, quote, run, set_literal_for, which};

pub struct GoTarget;

impl Target for GoTarget {
    fn language(&self) -> Option<Language> {
        Some(Language::Go)
    }

    fn unavailable(&self) -> Option<String> {
        which("go").is_none().then(|| "go not found on PATH".into())
    }

    fn harness(&self, module: &Module, cases: &[Case], _zero_copy: bool) -> String {
        let mut s = String::from(
            "package main\n\nimport (\n\t\"encoding/hex\"\n\t\"encoding/json\"\n\t\"fmt\"\n\t\"strconv\"\n\t\"strings\"\n\n\t. \"harness/packets\"\n)\n\n",
        );
        s.push_str("var _ = strings.Join\n\n");
        s.push_str("func js(v string) string { b, _ := json.Marshal(v); return string(b) }\n\n");
        s.push_str("func pbE(err error, pre string) string {\n\te := err.(*PbError)\n\treturn fmt.Sprintf(\"\\\"%serror\\\":%s,\\\"%skind\\\":%s,\\\"%spath\\\":%s\", pre, strconv.Quote(e.Error()), pre, js(e.Kind.String()), pre, js(e.Path))\n}\n\n");
        s.push_str("func hx(b []byte) string { return \"\\\"\" + hex.EncodeToString(b) + \"\\\"\" }\n\n");
        s.push_str("func main() {\n");
        for c in cases {
            let p = packet(module, &c.packet);
            s.push_str("\tfunc() {\n");
            let _ = writeln!(s, "\t\tdata, _ := hex.DecodeString({})", quote(&c.hex));
            match c.version {
                _ if c.defaults => {
                    let _ = writeln!(s, "\t\tp, err := New{}(), error(nil)", p.name);
                    s.push_str("\t\t_ = data\n");
                }
                _ if c.source => {
                    let _ = writeln!(
                        s,
                        "\t\tsrc := NewPbSource(len(data), {}, func(at int64, buf []byte) error {{",
                        super::SOURCE_PAGE
                    );
                    if let Some((from, to)) = c.unread {
                        let _ = writeln!(
                            s,
                            "\t\t\tif int(at) < {} && int(at)+len(buf) > {} {{\n\t\t\t\treturn fmt.Errorf(\"fetched an unread byte\")\n\t\t\t}}",
                            to, from
                        );
                    }
                    s.push_str("\t\t\tcopy(buf, data[at:])\n\t\t\treturn nil\n\t\t})\n");
                    let _ = writeln!(s, "\t\tp := &{}{{}}", p.name);
                    s.push_str("\t\terr := p.DecodeFrom(NewPbReaderFromSource(src))\n");
                }
                Some(v) => {
                    let _ = writeln!(s, "\t\tp, err := Decode{}V(data, {}{})", p.name, v, c.more_args());
                }
                None => {
                    let _ = writeln!(s, "\t\tp, err := Decode{}(data{})", p.name, c.more_args());
                }
            }
            s.push_str("\t\tif err != nil {\n\t\t\tfmt.Printf(\"{\\\"ok\\\":false,%s}\\n\", pbE(err, \"\"))\n\t\t\treturn\n\t\t}\n");
            // Getters feed setters: re-encoding must still give the input.
            let free = |name: &str| !p.members.iter().any(|m| field_name(&m.name) == name);
            for (m, _) in accessors::category_members(module, p) {
                let stem = pascal_case(&m.name);
                if free(&format!("{}Kind", stem)) && free(&format!("Set{}Kind", stem)) {
                    let _ = writeln!(s, "\t\tif k, ok := p.{0}Kind(); ok {{\n\t\t\tp.Set{0}Kind(k)\n\t\t}}", stem);
                }
            }
            for (m, _) in accessors::scaled_members(p) {
                let stem = pascal_case(&m.name);
                let _ = writeln!(s, "\t\tp.Set{0}Value(p.{0}Value())", stem);
            }
            for (name, v) in &c.set {
                let m = super::resolve_path(module, p, name).last().unwrap().1;
                let _ = writeln!(
                    s,
                    "\t\tp.{} = {}",
                    super::accessor(module, p, name, |_, m| field_name(&m.name)),
                    set_literal_for(v, m)
                );
            }
            for (name, kind) in &c.set_kind {
                let _ = writeln!(s, "\t\tp.Set{}Kind({})", pascal_case(name), quote(kind));
            }
            for (name, v) in &c.set_value {
                let _ = writeln!(s, "\t\tp.Set{}Value({:?})", pascal_case(name), v);
            }
            s.push_str("\t\tv := p.ToJSON()\n");
            match c.version {
                Some(v) => {
                    let _ = writeln!(s, "\t\tb, err := p.EncodeV({}{})", v, c.more_args());
                }
                None => {
                    let _ = writeln!(s, "\t\tb, err := p.Encode({})", c.arg_list());
                }
            }
            s.push_str("\t\tif err != nil {\n\t\t\tfmt.Printf(\"{\\\"ok\\\":true,\\\"value\\\":%s,%s}\\n\", v, pbE(err, \"encode_\"))\n\t\t\treturn\n\t\t}\n");
            s.push_str("\t\tfmt.Printf(\"{\\\"ok\\\":true,\\\"value\\\":%s,\\\"encoded\\\":%s}\\n\", v, hx(b))\n");
            s.push_str("\t}()\n");
            if !c.args.is_empty() {
                s.push_str("\tfmt.Println(\"{}\")\n");
                continue;
            }
            s.push_str("\tfunc() {\n");
            let _ = writeln!(s, "\t\tdata, _ := hex.DecodeString({})", quote(&c.hex));
            s.push_str("\t\ts := \"\"\n");
            match c.version {
                Some(v) => {
                    let _ = writeln!(s, "\t\tif p, n, err := TryDecode{}V(data, {}); err != nil {{", p.name, v);
                }
                None => {
                    let _ = writeln!(s, "\t\tif p, n, err := TryDecode{}(data); err != nil {{", p.name);
                }
            }
            s.push_str("\t\t\ts = `{\"try\":\"error\"`\n\t\t} else if p == nil {\n\t\t\ts = fmt.Sprintf(`{\"try\":\"incomplete\",\"n\":%d`, n)\n\t\t} else {\n\t\t\ts = fmt.Sprintf(`{\"try\":\"done\",\"n\":%d`, n)\n\t\t}\n");
            if super::has_frame(module, p) {
                let _ = writeln!(s, "\t\tif size, ok, err := FrameLen{}(data); err != nil {{", p.name);
                s.push_str("\t\t\ts += `,\"frame\":\"error\"`\n\t\t} else if !ok {\n\t\t\ts += `,\"frame\":null`\n\t\t} else {\n\t\t\ts += fmt.Sprintf(`,\"frame\":%d`, size)\n\t\t}\n");
            }
            s.push_str("\t\tfmt.Println(s + \"}\")\n\t}()\n");
        }
        s.push_str("}\n");
        s
    }

    fn build_and_run(&self, dir: &Path, generated: &str, harness: &str) -> Result<String, String> {
        fs::create_dir_all(dir.join("packets")).unwrap();
        fs::write(dir.join("go.mod"), "module harness\n\ngo 1.21\n").unwrap();
        fs::write(dir.join("packets").join("packets.go"), generated).unwrap();
        fs::write(dir.join("main.go"), harness).unwrap();
        let unformatted = run(Command::new("gofmt").current_dir(dir).args(["-l", "packets"]), "gofmt")?;
        if !unformatted.trim().is_empty() {
            let diff = Command::new("gofmt")
                .current_dir(dir)
                .args(["-d", "packets"])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_default();
            return Err(format!("generated Go code is not gofmt-clean:\n{}", diff));
        }
        run(Command::new("go").current_dir(dir).args(["vet", "./..."]).env("GOFLAGS", "-mod=mod"), "go vet")?;
        run(
            Command::new("go").current_dir(dir).args(["build", "-o", "harness", "."]).env("GOFLAGS", "-mod=mod"),
            "go build",
        )?;
        run(&mut Command::new(dir.join("harness")), "go harness")
    }
}
