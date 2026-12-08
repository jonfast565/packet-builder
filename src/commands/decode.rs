//! The `decode` command.

use std::fs;
use std::path::{Path, PathBuf};

use clap::Args;

use crate::{check_version, load};

#[derive(Args)]
pub struct DecodeArgs {
    /// Packet description file.
    input: PathBuf,

    /// The packet to decode.
    #[arg(short = 'k', long = "packet")]
    packet: String,

    /// The bytes as hex (spaces and colons are ignored).
    #[arg(long, required_unless_present_any = ["file", "pcap", "seek"], conflicts_with_all = ["file", "pcap", "seek"])]
    hex: Option<String>,

    /// A file holding the raw bytes.
    #[arg(long, conflicts_with = "pcap")]
    file: Option<PathBuf>,

    /// A pcap or pcapng capture; every frame is decoded.
    #[arg(long, conflicts_with = "seek")]
    pcap: Option<PathBuf>,

    /// A file read on demand, a page at a time: only the parts the packet
    /// needs are read (with `--access`, a view skips the rest).
    #[arg(long, conflicts_with = "file")]
    seek: Option<PathBuf>,

    /// Skip this many bytes at the start of each input (54 skips Ethernet,
    /// IPv4 and TCP headers without options).
    #[arg(long, default_value_t = 0)]
    offset: usize,

    /// Decode packets back to back until the input ends (a stream of frames).
    #[arg(long)]
    all: bool,

    /// Print JSON, one object per decoded packet, instead of a tree.
    #[arg(long)]
    json: bool,

    /// Decode as this protocol version (files with `version N`); without
    /// it, a version field in the data or else the latest version applies.
    #[arg(long)]
    version: Option<u32>,

    /// Also accept the views of `generate --access` (`-k Ipv4_ttl`).
    #[arg(long)]
    access: bool,

    /// An argument of a packet with parameters, in order (repeatable):
    /// `--access -k DnsMessage_answers_at --arg 2` reads answer 2.
    #[arg(long = "arg", value_name = "N", allow_hyphen_values = true)]
    args: Vec<i64>,
}

fn parse_hex(text: &str) -> Result<Vec<u8>, String> {
    let digits: String = text.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
    let digits = digits.strip_prefix("0x").unwrap_or(&digits);
    if !digits.len().is_multiple_of(2) {
        return Err("hex input has an odd number of digits".into());
    }
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).map_err(|_| format!("invalid hex `{}`", &digits[i..i + 2])))
        .collect()
}

pub fn decode(args: DecodeArgs) -> Result<(), String> {
    use packet_builder::ir::interp;

    let mut module = load(&args.input)?;
    if args.access {
        module.add_views()?;
    }
    if !module.packets.iter().any(|p| p.name == args.packet) {
        return Err(format!("no packet named `{}` in {}", args.packet, args.input.display()));
    }
    let versions = module.packets.iter().find(|p| p.name == args.packet).and_then(|p| p.versions);
    check_version(versions, args.version)?;
    if let Some(path) = &args.seek {
        use std::io::{Read, Seek, SeekFrom};
        let mut file = fs::File::open(path).map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
        let size = file.seek(SeekFrom::End(0)).map_err(|e| e.to_string())? as usize;
        let skip = args.offset.min(size);
        let fetched = std::cell::Cell::new(0usize);
        let src = interp::Source::new(size - skip, 4096, |at, buf| {
            fetched.set(fetched.get() + buf.len());
            file.seek(SeekFrom::Start(at + skip as u64))?;
            file.read_exact(buf)
        });
        let ok = decode_input(&module, &args, String::new(), interp::Reader::from_source(&src));
        if !args.json {
            println!("(read {} of {} byte(s))", fetched.get(), size - skip);
        }
        return if ok { Ok(()) } else { Err(String::new()) };
    }
    let read = |path: &Path| fs::read(path).map_err(|e| format!("cannot read {}: {}", path.display(), e));
    let inputs: Vec<(String, Vec<u8>)> = if let Some(hex) = &args.hex {
        vec![(String::new(), parse_hex(hex)?)]
    } else if let Some(path) = &args.file {
        vec![(String::new(), read(path)?)]
    } else {
        let path = args.pcap.as_ref().expect("clap requires an input");
        let frames = packet_builder::pcap::read(&read(path)?).map_err(|e| format!("{}: {}", path.display(), e))?;
        frames.into_iter().enumerate().map(|(i, f)| (format!("frame {}", i + 1), f.data)).collect()
    };

    let mut failed = false;
    for (label, data) in inputs {
        let data = data.get(args.offset..).unwrap_or(&[]);
        failed |= !decode_input(&module, &args, label, interp::Reader::new(data));
    }
    if failed { Err(String::new()) } else { Ok(()) }
}

/// Decode one input (back to back with `--all`); false on an error.
fn decode_input(
    module: &packet_builder::ir::Module,
    args: &DecodeArgs,
    label: String,
    mut r: packet_builder::ir::interp::Reader,
) -> bool {
    use packet_builder::ir::interp;

    let versions = module.packets.iter().find(|p| p.name == args.packet).and_then(|p| p.versions);
    if let (Some(v), Some(vs)) = (args.version, versions)
        && let Err(e) = r.set_version(v as i64, vs.min, vs.latest)
    {
        eprintln!("error: {}", e);
        return false;
    }
    let mut n = 0;
    let mut ok = true;
    loop {
        let at = r.position_bits() / 8;
        let heading = match (label.is_empty(), args.all) {
            (true, false) => String::new(),
            (true, true) => format!("packet {} at byte {}", n + 1, at),
            (false, false) => label.clone(),
            (false, true) => format!("{}, packet {} at byte {}", label, n + 1, at),
        };
        match interp::decode_from_args(module, &args.packet, &mut r, &args.args) {
            Ok(v) if args.json => println!("{}", v.to_json()),
            Ok(v) => {
                if !heading.is_empty() {
                    println!("{}:", heading);
                }
                print!("{}", interp::render(module, &v));
            }
            Err(e) => {
                let prefix = if heading.is_empty() { String::new() } else { format!("{}: ", heading) };
                eprintln!("{}error: {}", prefix, e);
                ok = false;
                break;
            }
        }
        n += 1;
        if !args.all || r.remaining_bits() == 0 {
            break;
        }
    }
    let left = r.remaining_bits() / 8;
    if ok && !args.all && left > 0 && !args.json {
        println!("({} trailing byte(s) not decoded)", left);
    }
    if !args.json {
        println!();
    }
    ok
}
