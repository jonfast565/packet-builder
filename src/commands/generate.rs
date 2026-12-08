//! The `generate` command.

use std::fs;
use std::path::PathBuf;

use clap::Args;
use packet_builder::{GenOptions, Language, generate_module};

use crate::{load, package_from, parse_versions};

#[derive(Args)]
pub struct GenerateArgs {
    /// Packet description file.
    input: PathBuf,

    /// Output directory (required unless --stdout).
    #[arg(short, long, required_unless_present = "stdout", conflicts_with = "stdout")]
    out: Option<PathBuf>,

    /// Target languages, comma separated (all when omitted). See `languages`.
    #[arg(short, long = "lang", value_delimiter = ',', value_parser = parse_language)]
    langs: Vec<Language>,

    /// Output file stem; also the Go package, C# namespace and C header guard.
    /// Taken from the input file name when omitted (`oscar.packet` → `oscar`).
    #[arg(short, long)]
    package: Option<String>,

    /// Print the generated code to stdout instead of writing files (one language only).
    #[arg(long)]
    stdout: bool,

    /// Decoded byte buffers (and strings, where the language allows) refer
    /// to the input instead of copying it.
    #[arg(long)]
    zero_copy: bool,

    /// Random access: also generate a view `<Packet>_<field>` per field,
    /// which reads that field without decoding the rest of the packet.
    #[arg(long)]
    access: bool,

    /// Only these protocol versions (`2..3`, or `3`), for files with
    /// `version N`: code for other versions is left out, and they are rejected.
    #[arg(long, value_parser = parse_versions)]
    versions: Option<(u32, u32)>,
}

fn parse_language(s: &str) -> Result<Language, String> {
    Language::from_name(s.trim()).ok_or_else(|| {
        let names: Vec<&str> = Language::ALL.iter().map(|l| l.name()).collect();
        format!("unknown language `{}` (expected one of: {})", s, names.join(", "))
    })
}

pub fn generate(args: GenerateArgs) -> Result<(), String> {
    let mut module = load(&args.input)?;
    if let Some((min, latest)) = args.versions {
        module.restrict_versions(min, latest)?;
    }
    if args.access {
        module.add_views()?;
    }
    let langs = if args.langs.is_empty() { Language::ALL.to_vec() } else { args.langs };
    let opts =
        GenOptions { package: args.package.unwrap_or_else(|| package_from(&args.input)), zero_copy: args.zero_copy };

    if args.stdout {
        if langs.len() != 1 {
            return Err("--stdout needs exactly one --lang".into());
        }
        print!("{}", generate_module(&module, langs[0], &opts));
        return Ok(());
    }

    let out = args.out.expect("clap requires --out unless --stdout");
    fs::create_dir_all(&out).map_err(|e| format!("cannot create {}: {}", out.display(), e))?;
    for lang in langs {
        let path = out.join(lang.file_name(&opts.package));
        fs::write(&path, generate_module(&module, lang, &opts))
            .map_err(|e| format!("cannot write {}: {}", path.display(), e))?;
        println!("wrote {}", path.display());
    }
    Ok(())
}
