//! The `dissector` command.

use std::fs;
use std::path::PathBuf;

use clap::Args;

use crate::{load, package_from, parse_versions};

#[derive(Args)]
pub struct DissectorArgs {
    /// Packet description file.
    input: PathBuf,

    /// Output directory (required unless --stdout); writes <package>.lua.
    #[arg(short, long, required_unless_present = "stdout", conflicts_with = "stdout")]
    out: Option<PathBuf>,

    /// Print the dissector to stdout.
    #[arg(long)]
    stdout: bool,

    /// Only this packet's dissector; declared on the command line if the
    /// file has none for it.
    #[arg(short = 'k', long = "packet")]
    packet: Option<String>,

    /// The protocol's name (with --packet).
    #[arg(long, requires = "packet")]
    name: Option<String>,

    /// The protocol's filter name and field prefix (with --packet).
    #[arg(long, requires = "packet")]
    abbrev: Option<String>,

    /// Register in a dissector table, e.g. --table tcp.port=5190 (with --packet; repeatable).
    #[arg(long = "table", requires = "packet")]
    tables: Vec<String>,

    /// Also try the dissector on any TCP/UDP payload (with --packet).
    #[arg(long, requires = "packet")]
    heuristic: bool,

    /// Only these protocol versions (`2..3`, or `3`), for files with `version N`.
    #[arg(long, value_parser = parse_versions)]
    versions: Option<(u32, u32)>,

    /// The global table the file exports (packet_builder_<package>); taken
    /// from the input file name when omitted.
    #[arg(short, long)]
    package: Option<String>,
}

pub fn dissector(args: DissectorArgs) -> Result<(), String> {
    use packet_builder::ir::Dissector;
    let mut module = load(&args.input)?;
    if let Some((min, latest)) = args.versions {
        module.restrict_versions(min, latest)?;
    }
    let mut list = module.dissectors.clone();
    if let Some(packet) = &args.packet {
        let p = module
            .packets
            .iter()
            .find(|p| &p.name == packet)
            .ok_or_else(|| format!("no packet named `{}` in {}", packet, args.input.display()))?;
        if !p.params.is_empty() {
            return Err(format!("packet `{}` takes parameters, so it cannot have a dissector of its own", packet));
        }
        let mut d = list.iter().find(|d| &d.packet == packet).cloned().unwrap_or_else(|| Dissector::new(packet));
        if let Some(name) = args.name {
            d.name = name;
        }
        if let Some(abbrev) = args.abbrev {
            Dissector::check_abbrev(&abbrev)?;
            d.abbrev = abbrev;
        }
        for t in &args.tables {
            let (table, value) = t.split_once('=').ok_or_else(|| format!("--table {}: expected TABLE=VALUE", t))?;
            let value = parse_number(value).ok_or_else(|| format!("--table {}: bad value", t))?;
            d.tables.push((table.to_string(), value));
        }
        d.heuristic |= args.heuristic;
        list = vec![d];
    }
    if list.is_empty() {
        return Err(format!(
            "{} declares no dissector; add one (dissector Packet {{ abbrev \"proto\" }}) or pass --packet",
            args.input.display()
        ));
    }
    let package = args.package.unwrap_or_else(|| package_from(&args.input));
    let lua = packet_builder::generate_dissector(&module, &list, &package);
    if args.stdout {
        print!("{}", lua);
        return Ok(());
    }
    let out = args.out.expect("clap requires --out unless --stdout");
    fs::create_dir_all(&out).map_err(|e| format!("cannot create {}: {}", out.display(), e))?;
    let path = out.join(format!("{}.lua", package));
    fs::write(&path, lua).map_err(|e| format!("cannot write {}: {}", path.display(), e))?;
    println!("wrote {}", path.display());
    Ok(())
}

/// A decimal or 0x-prefixed hex number.
fn parse_number(s: &str) -> Option<u64> {
    match s.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => s.parse().ok(),
    }
}
