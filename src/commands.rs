//! The `encode`, `doc`, `fuzz` and `diff` commands; the others are in
//! submodules (`generate`, `layout` for `check` and `layout`, `decode` and
//! `dissector`).

mod decode;
mod dissector;
mod generate;
mod layout;

use std::fs;
use std::path::{Path, PathBuf};

use clap::Args;
use packet_builder::tools;

use crate::{check_version, load, package_from};
pub use decode::{DecodeArgs, decode};
pub use dissector::{DissectorArgs, dissector};
pub use generate::{GenerateArgs, generate};
pub use layout::{check, layout};

#[derive(Args)]
pub struct EncodeArgs {
    /// Packet description file.
    input: PathBuf,
    /// The packet to encode.
    #[arg(short = 'k', long = "packet")]
    packet: String,
    /// A JSON file holding the packet's value (`-` reads standard input):
    /// what `decode --json` prints. Several values (a list, or one per
    /// line) are encoded back to back.
    #[arg(long, required_unless_present = "value", conflicts_with = "value")]
    json: Option<PathBuf>,
    /// The value as JSON text on the command line.
    #[arg(long)]
    value: Option<String>,
    /// Write the raw bytes to this file instead of printing hex.
    #[arg(short, long)]
    out: Option<PathBuf>,
    /// Encode as this protocol version (files with `version N`).
    #[arg(long)]
    version: Option<u32>,
    /// Also accept the views of `generate --access`.
    #[arg(long)]
    access: bool,
    /// An argument of a packet with parameters, in order (repeatable).
    #[arg(long = "arg", value_name = "N", allow_hyphen_values = true)]
    args: Vec<i64>,
}

/// Encode JSON values with a packet description: the inverse of
/// `decode --json`.
pub fn encode(args: EncodeArgs) -> Result<(), String> {
    use packet_builder::ir::interp::{self, Json, Value};
    use std::io::Read;

    let mut module = load(&args.input)?;
    if args.access {
        module.add_views()?;
    }
    let Some(p) = module.packets.iter().find(|p| p.name == args.packet) else {
        return Err(format!("no packet named `{}` in {}", args.packet, args.input.display()));
    };
    check_version(p.versions, args.version)?;
    let text = match (&args.value, &args.json) {
        (Some(v), _) => v.clone(),
        (None, Some(path)) if path.as_os_str() == "-" => {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s).map_err(|e| format!("cannot read standard input: {}", e))?;
            s
        }
        (None, Some(path)) => fs::read_to_string(path).map_err(|e| format!("cannot read {}: {}", path.display(), e))?,
        (None, None) => unreachable!("clap requires --json or --value"),
    };
    let docs = Json::parse_stream(&text)?;
    let values: Vec<&Json> = match docs.as_slice() {
        [Json::List(items)] => items.iter().collect(),
        docs => docs.iter().collect(),
    };
    if values.is_empty() {
        return Err("no JSON value to encode".into());
    }
    let mut out = Vec::new();
    for (i, json) in values.iter().enumerate() {
        let at = |e: String| if values.len() > 1 { format!("value {}: {}", i + 1, e) } else { e };
        let value = Value::from_json_value(&module, &args.packet, json).map_err(at)?;
        let bytes = interp::encode_args(&module, &args.packet, &value, args.version, &args.args)
            .map_err(|e| at(e.to_string()))?;
        out.extend(bytes);
    }
    match args.out {
        Some(path) => {
            fs::write(&path, &out).map_err(|e| format!("cannot write {}: {}", path.display(), e))?;
            println!("wrote {} byte(s) to {}", out.len(), path.display());
        }
        None => println!("{}", out.iter().map(|b| format!("{:02x}", b)).collect::<String>()),
    }
    Ok(())
}

#[derive(Args)]
pub struct DocArgs {
    /// Packet description file.
    input: PathBuf,
    /// Output file (stdout when omitted).
    #[arg(short, long)]
    out: Option<PathBuf>,
    /// Document title (the file name when omitted).
    #[arg(long)]
    title: Option<String>,
}

pub fn doc(args: DocArgs) -> Result<(), String> {
    let module = load(&args.input)?;
    let title = args
        .title
        .unwrap_or_else(|| args.input.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
    let text = tools::doc::document(&module, &title);
    match args.out {
        None => print!("{}", text),
        Some(path) => {
            fs::write(&path, text).map_err(|e| format!("cannot write {}: {}", path.display(), e))?;
            println!("wrote {}", path.display());
        }
    }
    Ok(())
}

#[derive(Args)]
pub struct FuzzArgs {
    /// Packet description file.
    input: PathBuf,
    /// `rust` (a cargo-fuzz project) or `c` (libFuzzer harnesses).
    #[arg(short, long = "lang", default_value = "rust")]
    lang: String,
    /// Output directory.
    #[arg(short, long)]
    out: PathBuf,
    /// Package / file stem (the input file name when omitted).
    #[arg(short, long)]
    package: Option<String>,
}

pub fn fuzz(args: FuzzArgs) -> Result<(), String> {
    let module = load(&args.input)?;
    let package = args.package.unwrap_or_else(|| package_from(&args.input));
    let files = match args.lang.as_str() {
        "rust" => tools::fuzz::rust_project(&module, &package),
        "c" => tools::fuzz::c_harnesses(&module, &package),
        other => return Err(format!("fuzzing harnesses exist for rust and c, not `{}`", other)),
    };
    write_files(&args.out, &files)
}

fn write_files(dir: &Path, files: &[(String, String)]) -> Result<(), String> {
    for (name, text) in files {
        let path = dir.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("cannot create {}: {}", parent.display(), e))?;
        }
        fs::write(&path, text).map_err(|e| format!("cannot write {}: {}", path.display(), e))?;
        println!("wrote {}", path.display());
    }
    Ok(())
}

#[derive(Args)]
pub struct DiffArgs {
    /// The old description.
    old: PathBuf,
    /// The new description.
    new: PathBuf,
}

/// Fails (exit status 1) when a change is wire-incompatible.
pub fn diff(args: DiffArgs) -> Result<(), String> {
    let (old, new) = (load(&args.old)?, load(&args.new)?);
    let changes = tools::diff::diff(&old, &new);
    if changes.is_empty() {
        println!("no wire changes");
        return Ok(());
    }
    for c in &changes {
        println!("{}: {}", if c.compatible { "compatible" } else { "incompatible" }, c.message);
    }
    if changes.iter().any(|c| !c.compatible) {
        return Err(String::new());
    }
    Ok(())
}
