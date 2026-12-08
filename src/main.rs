mod commands;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use packet_builder::ir::Module;
use packet_builder::{Language, compile_file};

/// Generate binary packet parsers and serializers from packet descriptions.
#[derive(Parser)]
#[command(name = "packet_builder", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate code.
    #[command(visible_alias = "gen")]
    Generate(commands::GenerateArgs),
    /// Validate packet descriptions without writing anything.
    Check {
        /// Packet description files.
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
    },
    /// Show the byte/bit offset and size of every field, including padding.
    Layout {
        /// Packet description file.
        input: PathBuf,
        /// Only show these packets.
        #[arg(short = 'k', long = "packet")]
        packets: Vec<String>,
        /// Show the layout of this protocol version only.
        #[arg(long)]
        version: Option<u32>,
    },
    /// Decode bytes with a packet description and print the fields.
    Decode(commands::DecodeArgs),
    /// Encode a JSON value (what `decode --json` prints) into bytes.
    Encode(commands::EncodeArgs),
    /// Generate a Wireshark Lua dissector from the file's `dissector`
    /// declarations (or from --packet and the other options).
    Dissector(commands::DissectorArgs),
    /// Write a Markdown reference with bit diagrams.
    Doc(commands::DocArgs),
    /// Write fuzzing harnesses that round-trip every packet.
    Fuzz(commands::FuzzArgs),
    /// Report wire-incompatible changes between two versions of a description.
    Diff(commands::DiffArgs),
    /// List the supported target languages.
    Languages,
}

/// `2..3` or `3`.
fn parse_versions(s: &str) -> Result<(u32, u32), String> {
    let num = |t: &str| t.trim().parse::<u32>().map_err(|_| format!("bad version range `{}` (expected e.g. 2..3)", s));
    match s.split_once("..") {
        Some((a, b)) => Ok((num(a)?, num(b)?)),
        None => num(s).map(|v| (v, v)),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Generate(args) => commands::generate(args),
        Command::Check { inputs } => commands::check(&inputs),
        Command::Layout { input, packets, version } => commands::layout(&input, &packets, version),
        Command::Decode(args) => commands::decode(args),
        Command::Encode(args) => commands::encode(args),
        Command::Dissector(args) => commands::dissector(args),
        Command::Doc(args) => commands::doc(args),
        Command::Fuzz(args) => commands::fuzz(args),
        Command::Diff(args) => commands::diff(args),
        Command::Languages => {
            for l in Language::ALL {
                println!("{:<8} .{}", l.name(), l.extension());
            }
            Ok(())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            if !message.is_empty() {
                eprintln!("{}", message.trim_end());
            }
            ExitCode::FAILURE
        }
    }
}

/// A package name from the input file stem: characters that are not valid
/// in identifiers become `_` (`my-proto.packet` → `my_proto`).
fn package_from(input: &Path) -> String {
    let stem = input.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let mut name: String = stem.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
    if !name.starts_with(|c: char| c.is_ascii_alphabetic()) {
        name.insert(0, 'p');
    }
    name
}

/// Read and compile a file; errors are rendered with source snippets.
fn load(input: &Path) -> Result<Module, String> {
    compile_file(input).map_err(|e| e.render())
}

/// `--version`, which needs a file with versions and one of them.
fn check_version(versions: Option<packet_builder::ir::Versions>, version: Option<u32>) -> Result<(), String> {
    match (version, versions) {
        (None, _) => Ok(()),
        (Some(_), None) => Err("--version needs a file with versions (`version N`)".into()),
        (Some(v), Some(vs)) if v < vs.min || v > vs.latest => {
            Err(format!("version {} is not one of the versions {}..{}", v, vs.min, vs.latest))
        }
        _ => Ok(()),
    }
}
