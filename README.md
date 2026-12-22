# packet-builder

A small language for describing binary packets, similar to Protocol Buffers but
aimed at *existing* wire formats: you describe the bytes (and bits) a protocol
already uses, and packet-builder generates a decoder and encoder for

| language | output | toolchain used by the tests |
|----------|--------|-----------------------------|
| C        | single-header library (`<package>.h`, C99) | `cc` with ASan + UBSan |
| Rust     | one module (`<package>.rs`, edition 2024), no dependencies | `rustc --edition 2024` |
| Go       | one file (`<package>.go`), standard library only (Go 1.18+) | `go vet`, `gofmt`, `go build` |
| Python   | one module (`<package>.py`), standard library only | `python3` |
| C#       | one file (`<package>.cs`), base class library only | `dotnet` / `csc` |
| Zig      | one file (`<package>.zig`, Zig 0.13) | `zig build-exe` with a leak-checking allocator |
| Object Pascal | one unit (`<package>.pas`) for Free Pascal 3.2 (`{$MODE DELPHIUNICODE}`) and Delphi, SysUtils and Math only | `fpc` with heaptrc leak checks |
| TypeScript | one ES module (`<package>.ts`), no dependencies; erasable syntax, so Node 22.18+ runs it as is | `node`, plus `deno check` (strict) when Deno is installed |
| Lua | one module (`<package>.lua`) for Lua 5.3 to 5.5, no C modules | `lua` (or `$LUA`) |
| Java     | one class (`<Package>.java`, Java 17) with nested static classes, `java.base` only | `javac --release 17 -Xlint:all -Werror`, `java` |
| Swift    | one file (`<package>.swift`, Swift 5.9+), Foundation only | `swiftc -swift-version 5` |
| C++      | one header (`<package>.hpp`, C++20, `#pragma once`), standard library only; no exceptions, no macros | `clang++ -std=c++20 -Wall -Wextra -Werror -pedantic` with ASan + UBSan, and an allocation-counting `operator new` |
| Fortran  | one module (`<package>.f90`, Fortran 2008), intrinsic modules only | `gfortran -std=f2008 -fcheck=all` |
| Ada      | one file (`<package>.ada`, Ada 2012) holding the package spec and body, standard library only; `gnatchop` splits it into `<package>.ads` and `<package>.adb` | `gnatchop`, then `gnatmake -gnat2012` (`$GNATMAKE` overrides) |
| COBOL    | one source file (`<package>.cob`, free format) for GnuCOBOL 3.x: a main program that reads a `.dat` file of packets, the runtime and the programs of every packet (see [COBOL](#cobol)) | `cobc -free -x` |

```
packet Flap be {
  start uint8,
  channel uint8,
  sequence uint16,
  length uint16,
  payload bytes[length],
  calc valid uint8 = start == 0x2a and channel >= 1 and channel <= 5
}

packet Ipv4 be {
  version u4, ihl u4, dscp u6, ecn u2,
  total_length uint16,
  identification uint16,
  _ u1, dont_fragment u1, more_fragments u1, fragment_offset u13,
  ttl uint8, protocol uint8, checksum uint16,
  source uint8[4], destination uint8[4],
  options bytes[ihl * 4 - 20]
}
```

Real protocol descriptions live in [`examples/`](examples):

* [`examples/oscar.packet`](examples/oscar.packet): **OSCAR**, the AIM/ICQ
  protocol (FLAP framing, SNAC headers with their flag bits, TLV chains,
  instant messages, rate limits). [`docs/oscar.md`](docs/oscar.md) walks through
  decoding a captured AIM session and sending a reply.
* [`examples/p3.packet`](examples/p3.packet): **P3**, the link protocol of
  the original AOL client (framing with a bitfield type byte, INIT, DATA
  packets with tokens, FDO91 atom streams).
  [`docs/p3.md`](docs/p3.md) decodes a session that includes a captured INIT
  packet, checks the CRCs and builds a reply.
* [`examples/network.packet`](examples/network.packet): Ethernet, IPv4, TCP
  and UDP headers (with their option lists), all heavy users of sub-byte
  fields, and DNS messages with compressed names (parameters, `at root` and
  recursion).

The same descriptions generate **Wireshark dissectors**:
`dissector Flap { name "AIM OSCAR", abbrev "oscar", tcp.port 5190 }` in
`oscar.packet` becomes a Lua plugin that shows every field with a filter
name, reassembles FLAPs split across TCP segments and flags bad lengths and
checksums as expert info. See [`docs/wireshark.md`](docs/wireshark.md).

## Usage

```sh
cargo run -- generate examples/oscar.packet -o out            # every language, files named oscar.*
cargo run -- gen examples/oscar.packet -l rust,go -o out       # a subset (`gen` is short for `generate`)
cargo run -- gen examples/oscar.packet -p aim -o out           # file stem / Go package / C# namespace / Java class
cargo run -- gen examples/oscar.packet -l python --stdout      # print instead of writing files
cargo run -- check examples/*.packet                   # validate only
cargo run -- layout tests/specs/types.packet -k CStruct
cargo run -- decode examples/oscar.packet -k Flap --hex "2a01 1f3a 0004 00000001"
cargo run -- decode examples/oscar.packet -k Flap --all --hex "..."   # frames back to back
cargo run -- decode examples/oscar.packet -k Flap --pcap capture.pcapng --offset 54 --json
cargo run -- encode examples/oscar.packet -k Flap --value '{"channel": "snac", "sequence": 7}'
cargo run -- gen examples/oscar.packet --zero-copy -o out     # decoded buffers borrow the input
cargo run -- gen examples/network.packet --access -o out      # plus a view per field (random access)
cargo run -- dissector examples/oscar.packet -o out          # Wireshark Lua dissector, out/oscar.lua
cargo run -- doc examples/network.packet -o network.md         # Markdown reference with bit diagrams
cargo run -- fuzz examples/oscar.packet -l rust -o fuzz       # cargo-fuzz project (or -l c: libFuzzer)
cargo run -- diff old.packet new.packet                        # wire-incompatible changes (exit status 1)
cargo run -- languages
cargo run -- --help
```

`layout` prints where every field ends up, including padding inserted by
alignment:

```
packet CStruct: 32 byte(s), alignment 8
    offset    size  field                    type
         0       1  a                        u8
         1       3  _                        padding to 4 byte(s)
         4       4  b                        u32
         8       2  c                        u16
        10       6  _                        padding to 8 byte(s)
        16       8  d                        u64
        24       1  e                        u8
        25       7  _                        padding to 8 byte(s)
```

Errors are reported with the offending source location:

```
Error: uint16 `b` starts 3 bit(s) into a byte; standard integer types must be byte aligned
   ╭─[bad.packet:1:18]
 1 │ packet P { a u3, b uint16 }
   │                  ────┬────
   │                      ╰────── uint16 `b` starts 3 bit(s) into a byte; ...
   │ Note: use a uN type for integers that live in the bit stream, or add `_ uN` padding before this field
```

`decode` runs a description directly, without generating code, and prints
what each field holds (category names included), or where decoding stopped:

```
$ cargo run -- decode examples/oscar.packet -k Flap --hex "2a01 1f3a 0004 00000001"
Flap
  start: 42 (0x2a)
  channel: 1 (Channel.signon)
  sequence: 7994 (0x1f3a)
  length: 4
  payload: 00000001 (4 bytes)
  valid (calculated): 1
```

Input comes from `--hex`, a raw `--file`, or a `--pcap` capture (pcap or
pcapng; every frame is decoded). `--offset` skips lower-layer headers.

`encode` goes the other way: it reads JSON in the shape `decode --json`
prints (`--json file`, `-` for standard input, or `--value text`) and prints
the bytes as hex (`-o file` writes them raw). Members left out keep their
defaults, so magic values and derived fields (lengths, checksums) need not
be given; an integer tagged with a category may be a member name (`"snac"`
or `"Channel.snac"`); byte buffers are hex strings or lists of bytes; unions
are `{"kind": arm, "value": ...}`. Several values, as a list or one per line
(`decode --all --json`), are encoded back to back:

```
$ cargo run -- decode examples/oscar.packet -k Flap --all --json --hex "..." | cargo run -- encode examples/oscar.packet -k Flap --json -
```

The crate is also a library: `packet_builder::generate(source, Language::Go, &GenOptions::default())`,
and `packet_builder::ir::interp::{decode, encode}` decode and encode with a
compiled module directly (`Value::from_json` builds a value from JSON).

## Language reference

A file contains one or more packets. A packet has an optional default byte
order (`le` or `be`; little-endian if omitted) and a comma-separated list of
fields. `//` starts a comment that runs to the end of the line, and `/* ... */`
encloses one (they do not nest).

### Types

| type | meaning |
|------|---------|
| `uint8` `uint16` `uint32` `uint64`, `int8` ... `int64` | byte-aligned integers in the packet's (or field's) byte order |
| `u1` ... `u64`, `i2` ... `i64` | **integers of any bit width**, read most-significant-bit first from the bit stream, with no alignment requirement |
| `float32` `float64` | IEEE 754, byte aligned |
| `float16` | IEEE 754 half precision on the wire (2 bytes, byte aligned), a 32-bit float in memory; encoding rounds to nearest, ties to even (too large becomes infinity, and every NaN is written as `7e00`) |
| `bool` | one byte holding a boolean: decoding reads any nonzero byte as true, encoding writes 1 or 0; one bit inside a `bitfield` (`ready bool`). Bools cannot be arrays, derived, checked or tagged; in expressions they are conditions (`calc both bool = a and b`) |
| `uleb128` (alias `varint`), `sleb128`, `zigzag`, `vlq`, `quic_varint`, `varint15` | **variable-length integers**, see [Variable-length integers](#variable-length-integers) |
| `macaddress` | 6 bytes |
| `datetime` | 64-bit signed integer |
| `bytes` | a byte buffer (always used with a length, or as the last field) |
| `char[n]`, `string[n]`, `string(uint8)`, `cstring`, `string term ...` | text, see [Strings](#strings) |
| `OtherPacket` | another packet from the same file, decoded in place |

C and assembly-style names are aliases for the types above:

| alias | same as |
|-------|---------|
| `char` (single) | `uint8` (`char[n]` is a string) |
| `unsigned char`, `uchar`, `byte` | `uint8` |
| `short` / `unsigned short`, `ushort` | `int16` / `uint16` |
| `int` / `unsigned int`, `uint` | `int32` / `uint32` |
| `half word`, `halfword` | half a word, unsigned |
| `word` | one word, unsigned |
| `double word`, `doubleword`, `dword` | two words, unsigned |
| `quad word`, `quadword`, `qword` | four words, unsigned |

A word is 16 bits by default (x86 naming: half word 8, word 16, double word
32, quad word 64). Start a file with `wordsize 32` for ARM-style naming (half
word 16, word 32, double word 64); a quad word would then be 128 bits, so it
is rejected. Type names are not reserved: a field may be called `word` or
`string`.

A field may override the byte order: `b uint16 le`. A `uN` whose width is a
multiple of 8 and that starts on a byte boundary also honours the byte order,
which is how you write a 24-bit little-endian integer: `x u24 le`.

### Bit fields

There are two ways to split bytes into bits.

**Bit-stream fields.** `uN` / `iN` fields follow each other bit by bit and can
cross byte boundaries freely:

```
packet BitStream be { a u3, b u7, c i6, d u13, e u35, _ u4 }
```

**Bitfield containers.** A `bitfield` reads one integer (with its byte order)
and splits it into named members. Bits that no member covers are padding:

```
packet Flags8 {
  flags bitfield uint8 {
    one u1,     // bit 7 (0x80)
    two u2,     // bits 6..5
    three u3    // bits 4..2; bits 1..0 are padding
  }
}
```

* Members are taken from the most significant bit by default; write
  `bitfield uint16 le lsb { ... }` to start from the least significant bit
  (the layout C compilers use on x86).
* The container can be any integer type, including a `uN`: TCP's nine flag
  bits are `flags bitfield u9 { ns u1, cwr u1, ... fin u1 }`.
* Signed members (`delta i5`) are sign-extended.
* A `bool` member is one bit: `flags bitfield uint8 { syn bool, ack bool, _ u6 }`.
* Members become ordinary fields of the packet (`p.one`, `p.two`, ...).

**Padding.** A field or member named `_` is not stored. It is skipped when
decoding and written as zeros when encoding: `_ u3`, `_ uint16`, `_ bytes[n]`.

**Alignment rules** are checked at compile time. Standard integer types,
floats, MAC addresses, byte buffers and nested packets must start on a byte
boundary, and every packet must be a whole number of bytes. The checker tracks
variable-length arrays too: `u12[n * 2]` is always a whole number of bytes,
while `u12[n]` might not be.

### Variable-length integers

Variable-length integers take as many bytes as their value needs. They are
byte aligned, hold up to 64 bits, and take no byte order.

| type | encoding | used by |
|------|----------|---------|
| `uleb128`, `varint` | unsigned, 7 bits per byte, least significant group first, high bit = more | Protocol Buffers, DWARF, WebAssembly |
| `sleb128` | the same, two's complement (sign taken from bit 6 of the last byte) | DWARF, WebAssembly |
| `zigzag` | `uleb128` of the zigzag mapping (0, -1, 1, -2, ... to 0, 1, 2, 3, ...) | Protocol Buffers `sint64` |
| `vlq` | unsigned, 7 bits per byte, most significant group first | MIDI, Git packfiles |
| `quic_varint` | the top two bits of the first byte give the length (1, 2, 4 or 8 bytes) | QUIC (RFC 9000) |
| `varint15` | one byte below 0x80; otherwise two big-endian bytes with the top bit set, 15 bits | AOL FDO argument lengths |

Decoding accepts non-minimal encodings and rejects values wider than 64
bits (`invalid`); encoding always writes the shortest form, and a value
above 2^62 - 1 in a `quic_varint`, or above 0x7fff in a `varint15`, is a
`range` error. A varint can be a
derived field computed from values (`count varint = len(items)`), but not
from the encoded bytes (`sizeof`, `offsetof`, checksums), because its own
size would depend on the result.

### Strings

Strings hold Unicode text, UTF-8 unless the field names another encoding.
Invalid text (including overlong forms and unpaired surrogates) is a decode
error in every language, and strings that don't fit are encode errors.

| syntax | on the wire | decode | encode |
|--------|-------------|--------|--------|
| `name char[16]` | exactly 16 bytes (the count may be any expression) | text up to the first NUL | NUL-padded to 16 bytes; error if longer |
| `name string[len]` | exactly `len` bytes | all of them | length must equal `len` |
| `name string(uint8)` | a length (any unsigned integer type, e.g. `string(uint16 le)`), then the bytes | | the length is written from the string; error if it doesn't fit |
| `name cstring` | bytes up to a NUL terminator | error if there's no terminator | NUL appended; error if the text contains NUL |
| `name string term 0x0d 0x0a` | bytes up to a terminator of one or more bytes | error if there's no terminator | terminator appended; `invalid` error if the text contains it |
| `name string term 0x00 optional` | the same, but the end of the input (or window) may stand in for the terminator | | terminator always appended |
| `name string`, `name string[]` | the rest of the input (last field only) | | |

```
packet Login be {
  user char[16],
  password_length uint8,
  password string[password_length],
  client string(uint16),
  motd cstring
}
```

A text encoding after the length (or terminator) changes how the characters
are stored; the value is still a native string in every language:

| encoding | characters | on the wire |
|----------|------------|-------------|
| `utf8` | all (the default) | 1 to 4 bytes each |
| `ascii` | U+0000 to U+007F | 1 byte each; a byte above 0x7F is a `text` error |
| `latin1` | U+0000 to U+00FF | 1 byte each (ISO 8859-1) |
| `utf16le`, `utf16be` | all | 2 bytes each, 4 for characters outside the BMP (surrogate pairs) |

```
packet Smb be {
  share char[32] utf16le,        // 32 bytes, NUL-padded UTF-16
  name string(uint8) latin1,     // the length counts bytes, not characters
  banner string term 0x0d 0x0a ascii
}
```

Lengths always count bytes. A character the encoding cannot hold is a
`text` error when encoding. UTF-16 strings cannot use `cstring` or `term`,
since their characters contain zero bytes.

### Alignment

Alignment is in bytes and counted from the start of the packet. The padding
is skipped when decoding and written as zeros when encoding. If the offset
depends on the data, the padding is computed at run time.

* `b uint32 align 4`: pad before this field to a multiple of 4.
* `align 8` on its own line inside a packet: pad to a multiple of 8 at that point.
* `packet P le align 8 { ... }`: lay the packet out like a C struct compiled
  with `#pragma pack(8)`. Each field is aligned to the smaller of its natural
  alignment and 8, and the packet is padded to a multiple of its own
  alignment. Nested packets use their alignment, so arrays of them match C
  arrays of structs.

Without any `align`, nothing is padded and fields follow each other exactly
(including bit fields).

### Arrays

| syntax | meaning |
|--------|---------|
| `x uint16[4]` | fixed count |
| `x uint16[count]`, `x bytes[length - 10]` | count from any integer expression over earlier fields |
| `h Header, x bytes[h.length]` | the same, with a field of a nested packet (see Expressions) |
| `x Tlv[]`, `x bytes[]`, `x bytes` | repeat until the input ends (last field only); a trailing partial element is an error |
| `x Opt[flag]` | an optional field: a count of 0 or 1 taken from a flag |
| `x Opt[] until last.kind == 0` | repeat until a condition on the element just decoded holds (the element is kept), or the input or window ends |
| `x uint8[] until last == 0` | the same for integer elements: `last` is the element itself |
| `x bytes term 0xff` | bytes up to a terminator, like `string term` (also with `optional`) |

`until` conditions are any boolean expression; `last` names the element
just decoded, and earlier fields may be used too
(`codes uint16[] until last == stop`). Encoding writes the elements as they
are, so the last one should satisfy the condition. If the input (or the
field's window) ends before the condition holds, the list ends there; TCP and
IPv4 option lists end with END or with the space the header leaves them:

```
packet TcpOption be {
  kind uint8 : TcpOptionKind,
  body switch kind {
    TcpOptionKind.end => end,
    TcpOptionKind.nop => nop,
    _ => data OptionData
  }
}

packet Tcp be {
  ...
  data_offset u4 = offsetof(payload) / 4,
  ...
  options TcpOption[] until last.kind == TcpOptionKind.end size data_offset * 4 - 20,
  align 4,
  payload bytes[]
}
```

`uint8` arrays and `bytes` are byte buffers in every language. Strings are
native strings (`String`, `string`, `str`; `[]const u8` in Zig; Lua strings,
which also hold byte buffers, in Lua; in C a
NUL-terminated `char *` plus a `_len` member). Lengths are
validated before anything is allocated: a negative length, or one larger than
the remaining input, is a decode error. When encoding, an array whose length
does not match its length expression is an encode error.

### Sized fields

`size n` after a field gives it a window of exactly `n` bytes (any
expression over earlier fields):

```
packet Tlv be {
  type uint16,
  length uint16 = sizeof(value),
  value Item[] size length,      // as many Items as fit in `length` bytes
  next uint8                     // a field may follow
}
```

* Decoding cannot read past the window, and whatever the field leaves
  unread is skipped, so a newer peer that appends fields does not break an
  older decoder. `size n exact` makes leftover bytes an `invalid` error.
* Inside a window, `[]` arrays, `bytes[]` and packets whose last field is
  `[]` run to the end of the window, so they need not be the last field.
* Encoding pads the field with zeros up to `n` bytes, and fails with a
  `range` error if it does not fit (or with `mismatch` if `exact` and it
  does not fill the window). When `n` is derived from the encoded bytes
  (`length = sizeof(value)`), the window is whatever the field takes.
* `sizeof(f)` of a sized field measures the whole window.

### Tagged unions

A `switch` field holds one of several arms, picked by a selector:

```
packet Message be {
  kind uint8 : Kind,
  length uint16 = sizeof(body),
  body switch kind {
    Kind.text => text bytes[],             // an arm with bytes
    Kind.number, Kind.count => number uint32,  // several values, one arm
    Kind.pair => pair Pair,                // an arm with a packet
    Kind.ping => ping,                     // an empty arm
    _ => other bytes[]                     // any other value (optional)
  } size length
}
```

* The selector is any integer expression over earlier fields
  (`family << 16 | subtype`); arm values are constant expressions. `lo..hi`
  stands for every value from `lo` to `hi` (`1..5, 9 => low uint8`); an arm
  lists at most 256 values.
* Arms hold a packet, an integer, bytes, or nothing; put lists and strings
  in a packet. Without a `_` arm, a value no arm lists is an `invalid` error.
* An arm may run to the end of the input (or of the union's window), like
  `bytes[]`.
* Encoding writes the arm the value holds, after checking that the
  selector picks it (`mismatch` otherwise).

Each union becomes a type named after the packet and field (`MessageBody`):

| language | type | example |
|----------|------|---------|
| C | struct with `int kind` and a `union u`; kinds `MESSAGEBODY_TEXT`, ... | `m.body.kind == MESSAGEBODY_PAIR`, `m.body.u.pair.a`; bytes arms are `{ uint8_t *data; size_t len; }` |
| Rust | `enum MessageBody { Text(Vec<u8>), Number(u32), Pair(Pair), Ping, Other(Vec<u8>) }` | `if let MessageBody::Pair(p) = &m.body` |
| Go | struct with `Kind MessageBodyKind` and one field per arm (packets by pointer) | `m.Body.Kind == MessageBodyPair`, `m.Body.Pair.A` |
| Python | dataclass with `kind` (the arm's name) and `value` | `m.body.kind == "pair"`, `m.body.value.a`; build with `MessageBody("pair", Pair(a=1, b=2))` |
| C# | abstract class with a sealed subclass per arm holding `Value` | `if (m.Body is MessageBody.Pair p) ... p.Value.A` |
| Zig | `union(enum)` | `switch (m.body) { .pair => |p| ..., else => {} }` |
| Pascal | abstract class `TMessageBody` with a subclass per arm holding `Value` (`TMessageBody_Pair`) | `if m.Body is TMessageBody_Pair then ... TMessageBody_Pair(m.Body).Value.A` |
| TypeScript | discriminated union `{ kind: "pair"; value: Pair } \| ...`, plus an object `MessageBody` with `pbDefault()` and `toJson(u)` | `if (m.body.kind === "pair") m.body.value.a`; build with `{ kind: "pair", value: p }` |
| Lua | table with `kind` (the arm's name) and `value` | `m.body.kind == "pair"`, `m.body.value.a`; build with `packets.MessageBody.new("pair", packets.Pair.new({ a = 1, b = 2 }))` |
| Java | abstract static class with a final subclass per arm holding `value` | `if (m.body instanceof MessageBody.Pair pr) ... pr.value.a` |
| Swift | `enum MessageBody { case text([UInt8]), number(UInt32), pair(Pair), ping, other([UInt8]) }` | `if case .pair(let p) = m.body { ... p.a }` |
| C++ | `std::variant` of one struct per arm holding `value` (`MessageBody_Pair`) | `if (auto* p = std::get_if<MessageBody_Pair>(&m.body)) ... p->value.a` |
| Fortran | derived type `MessageBody` with `pb_arm` (one of `MessageBody_text`, ...) and a component per arm (packets `allocatable`) | `if (m%body%pb_arm == MessageBody_pair) ... m%body%pair%a` |
| Ada | variant record `MessageBody (Kind : MessageBody_Kind := MessageBody_Text)` with a component per arm | `if M.Body_F.Kind = MessageBody_Pair then ... M.Body_F.Pair.A`; build with `MessageBody'(Kind => MessageBody_Pair, Pair => X)` |
| COBOL | group with `-K` (the arm's index) and one item per arm (`-A0`, `-A1`, ...) | `IF F3-BODY-K = 2 ... F3-BODY-A2`; bytes arms are `-A1-P` (pointer) and `-A1-N` (length) |

### Packet families

A protocol often carries a subprotocol: a shared header whose fields pick
one of many messages. A top-level `switch` block declares such a family:

```
switch Snac be {
  header {                                  // ordinary packet rules
    family uint16 : SnacFamily,
    subtype uint16,
    length uint16 = sizeof(body),
  }
  body size length                          // optional window for the member
  otherwise other bytes[]                   // optional: tags no member claims

  const Status uint8 { ok = 0, busy = 1 }   // scoped to the family

  packet Ready when family = SnacFamily.service, subtype = 3 {
    versions uint16[],
  }
  packet Versions when family = SnacFamily.service, subtype in {17, 24} {
    status uint8 : Status,                  // unqualified inside the family
  }
  packet Request when family = 1, subtype = 1 { id uint32 }
  packet Item { value uint8 }               // untagged: scoped only
  @2.. packet Motd when family = 1, subtype = 9 { text bytes[] }   // versioned member
}

packet Flap be {
  channel uint8,
  length uint16 = sizeof(payload),
  payload switch channel { 2 => snac Snac, _ => other bytes[] } size length,
}
```

* The family name is a packet: it decodes the header, then the member its
  tags pick (into the union field `body`). Without `otherwise`, an unknown
  tag is an `invalid` error.
* Every tagged member tags the same header fields, which must be plain
  integers. With several, the selector packs them, the first in the
  highest bits; together they must fit in 63 bits.
* Encoding derives each `field = value` tag from the member held, so a
  value never needs its tags set by hand. A member tagged `field in {...}`
  (and the `otherwise` arm) keeps the stored value, which encoding checks
  (`mismatch`).
* Members inherit the family's byte order and alignment, take no
  parameters, and can also be decoded alone (body only). Inside the family
  its members and constants are named plainly; outside, they are
  `Snac.Request`, `Snac.Status` and `Snac.Status.ok`. Two families may both
  have a `Request`.
* Versions work as in any packet: `@range` items in the header and member
  bodies, tags from versioned constants (encoding derives the tag for the
  version it writes), and `@range packet` members that exist only in some
  versions.

In generated code, `Snac.Request` is the packet `Snac_Request`, the
constant `Snac.Status` is `Snac_Status`, and the family packet `Snac` holds
the union `SnacBody` (arms named after the members in snake case:
`ready`, `versions`, `request`, ...).

#### Family versions

A subprotocol often has versions of its own, apart from the protocol that
carries it (SNAC family versions inside FLAP). `version N` as the first item
of a family gives it versions 1..N, whatever the file's are (the file need
not have any):

```
version 2                                    // the file's (Frame's) versions

switch Snac be {
  version 4                                  // the family's: 1..4
  header { ver uint8 = version, kind uint8 }
  const Kind uint8 { hello = 1, @3 hello = 7 }   // family constants follow its versions
  packet Hello when kind = Kind.hello { n uint8, @2.. extra uint8 }
  @3.. packet Motd when kind = 2 { text bytes[] }
}

packet Frame be { ver uint8 = version, @2 flags uint8, snac Snac }
```

* Inside the family's packets (the family packet and its members), `@range`,
  `version` and versioned constants mean the family's versions. Unversioned
  file constants are shared; a versioned one belongs to the file's versions
  and is unknown inside the family (and the family's to the file).
* Each family keeps its own version while coding. Entering a family's packet
  starts it unset (the latest, unless an in-band field like `ver` above
  gives it), and leaving it restores the outer packet's version. A file
  packet nested inside a family member uses the file's version again, and a
  family nested in itself (through a file packet) keeps the version it had.
* The version a caller gives (`decode_v`, `--version`, ...) is the version of
  the packet decoded or encoded: `Frame.decode_v(data, 2)` codes Frame at 2
  and Snac at its own; `Snac.decode_v(data, 3)` codes Snac at 3.
  `generate --versions` restricts the file's versions only.
* Files without a versioned family generate the same code as before;
  otherwise each packet's decoder and encoder calls `enter_scope` /
  `leave_scope` on the reader or writer.

### Parameters

A packet can take integer parameters from the packet that contains it.
Its expressions use them like fields, but they are not stored:

```
packet Body(version uint8, length uint16) be {
  data bytes[length],
  extra uint8[when version >= 2 then 1 otherwise 0]
}

packet Message be {
  version uint8,
  length uint16,
  body Body(version, length),       // arguments: any expressions over earlier fields
  items Item(version)[count],       // also in arrays and union arms
}
```

An argument is converted to its parameter's type (wrapping, like a
calculated field). Generated `decode`, `decode_from`, `encode` and
`encode_to` take the parameters as extra arguments (`Body::decode(&data,
version, length)`), and nested packets pass them along. To keep a value,
store it with a calculated field (`calc v uint8 = version`).

### Protocol versions

`version N` at the top of a file says the protocol has versions 1..N (N
is the latest). Any declaration can then start with the versions it applies
to: `@2` (from 2 on, the same as `@2..`), `@..2` (up to 2) or `@2..3`.
Declaring a name again from a later version replaces it from then on, and it
may sit elsewhere (the field moves). One generated parser speaks every
version at once:

```
version 3

const MAGIC uint8 = 0x10
@3 const MAGIC uint8 = 0x30          // a constant's value changes in v3
const Kind uint8 { ping = 1, @2.. data = 2, @..2 legacy = 9 }

packet Frame be {
  ver uint8 = version,               // the version, in-band
  magic uint8 == MAGIC,              // checked against the version's value
  count uint16,
  @3 count uint32,                   // widened in v3
  @2.. flags uint8 : Kind strict,    // added in v2 (and Kind.legacy is gone in v3)
  @..2 legacy uint8,                 // removed in v3
  retries uint8 = 3,
  @3 retries = 5,                    // only the derivation changes (`== x` and `in a..b` too)
  @3 tag bitfield uint8 { lo u4, hi u4 },   // a bitfield or a union can be declared again too
  kind uint8,
  body switch kind {
    1 => one uint8,
    @2.. 2 => two uint16,            // an arm for v2 on; before, 2 falls to `_`
    _ => raw bytes[]
  },
}
```

* **One member per name.** Its type holds every declaration's value: an
  integer becomes the widest of them (keeping its signedness); a string,
  byte buffer or array may change its length, prefix, encoding or byte order;
  a union keeps one type with every arm (arms of different versions may share
  a selector value). Other changes need a new name.
* **Absent fields** keep their default when decoded and are skipped when
  encoded.
* **`version`** is the version being coded, usable in any expression
  (`when version >= 2 then ...`). A field derived from it (`ver uint8 =
  version`) carries it in-band: decoding adopts its value (for the rest of
  the packet and everything nested in it); encoding writes the caller's
  version, or else the value's own, so a decoded v1 message re-encodes as
  v1. It must come before the fields that depend on it. A field or
  parameter called `version` takes precedence over the builtin in its
  packet (so existing descriptions keep their `version` fields).
* **Where the version comes from** otherwise: the caller (default: the
  latest).

| language | decode / encode / try_decode at a version |
|----------|-------------------------------------------|
| C | `P_decode_v(&p, data, len, v)`, `P_encode_v(&p, &buf, &len, v)`, `P_try_decode_v(...)`; or `pb_set_version(&reader.tr, v, min, latest)` |
| Rust | `P::decode_v(&data, v)`, `p.encode_v(v)`, `P::try_decode_v(&data, v)`; or `reader.set_version(v, min, latest)` |
| Go | `DecodePV(data, v)`, `p.EncodeV(v)`, `TryDecodePV(data, v)`; or `r.SetVersion(v, min, latest)` |
| Python | `P.decode(data, version=v)`, `p.encode(version=v)`, `P.try_decode(data, version=v)` |
| C# | `P.Decode(data, version: v)`, `p.Encode(version: v)`, `P.TryDecode(data, version: v)` |
| Zig | `P.decodeV(allocator, data, v)`, `p.encodeV(allocator, v)`, `P.tryDecodeV(allocator, data, v)` |
| Pascal | `TP.Decode(data, v)`, `p.Encode(v)`, `TP.TryDecode(data, p, n, v)` |
| TypeScript | `P.decode(data, v)`, `p.encode(v)`, `P.tryDecode(data, v)` |
| Lua | `P.decode(data, v)`, `P.encode(p, v)`, `P.try_decode(data, v)` (after any packet parameters) |
| Java | `P.decode(data, v)`, `p.encode(v)`, `P.tryDecode(data, v)` |
| Swift | `P.decode(data, version: v)`, `p.encode(version: v)`, `P.tryDecode(data, version: v)`; or `reader.setVersion(v, min, latest)` |
| C++ | `P::decode_v(data, v)`, `p.encode_v(v)`, `P::try_decode_v(data, v)`; or `reader.set_version(v, min, latest)` |
| Fortran | `call P_decode(p, data, err, pb_version=v)`, `call P_encode(p, out, err, pb_version=v)`, `call P_try_decode(data, p, n, err, pb_version=v)` |
| Ada | `Decode (Data, Version => V)`, `Encode (P, Version => V)`, `Try_Decode (Data, P, N, Version => V)` |
| COBOL | `MOVE v TO PB-A1`, the packet's first and latest versions to `PB-A2`, `PB-A3`, `CALL "PB-SETVER"` after `PB-RINIT` / `PB-WINIT`; `@v` on a `.dat` line |

The version lives on each reader and writer, never in global state, so one
parser decodes connections of different versions side by side, and a stream
of frames that each carry their version. Another version is a `constraint`
error. Constants keep their latest value under their name and each earlier
value as `NAME_V<first version>` (`name_v<n>` for lowercase names).

`generate --versions 2..3` (and `dissector --versions`) leaves out what only
other versions have; those versions are then rejected. `decode --version N`
and `layout --version N` work on one version, `doc` draws each version of a
packet that changes, and the Wireshark dissector has a `version` preference
(0: the version in the data, or the latest).

Fields that exist in some versions only can be measured (`sizeof`,
`offsetof`, checksums): one a version skips takes no bytes, and one declared
again elsewhere is measured where its version has it; a length field may be
widened even when it is patched from `sizeof`. Frame lengths (streams, TCP
reassembly) follow the version field when the header changes between
versions. An arm's selector values may change between versions, and come from
versioned constants.

Two rules stay: a name keeps one kind of value (an integer cannot become a
string; use a new name, so that the generated struct keeps one plain type per
field), and a header that changes between versions needs an in-band version
field for a frame length.

### Absolute offsets

`at` reads a packet from somewhere else instead of where the field is
declared; the cursor does not move:

```
packet Table be {
  first uint8,
  second uint8,
  a Entry at first,                  // `first` bytes from the start of Table
  b Entry at root second             // from the start of the whole input
}
```

* The field must be a single packet (it may take arguments). Windows do not
  apply at the offset, which may point anywhere in the input; an offset
  past the end is an `invalid` error.
* Encoding writes each such packet at its offset once the whole input is
  written: past the end, the gap is zero-filled; over bytes already
  written (by the sequential fields, or another `at` field), the bytes
  must match, or encoding fails with `mismatch`. Several fields may point
  at the same data, as compressed DNS names do. This happens in the
  top-level `encode`; code that calls `encode_to` with its own writer
  finishes it with the writer's `finish` (`pb_writer_finish` in C).

### Recursion

A packet may contain itself, directly or through other packets, as long as
every cycle goes through an array (`[n]`, `[]`, `until`) or an `at` field,
which are stored out of line:

```
packet Node be {
  value uint8,
  count uint8 = len(children),
  children Node[count]
}
```

Decoding fails with `invalid` beyond 64 nested packets, which also stops
offsets that loop. `examples/network.packet` decodes DNS messages with
name compression this way: a name is a list of labels `until` an empty
label or a pointer, and a pointer label holds the rest of the name `at
root` its offset.

### Calculated fields

```
calc header_length uint8 = ihl * 4,
calc valid uint8 = start == 0x2a and channel >= 1,
calc warning_percent float64 = warning_level / 10.0
```

Calculated fields are computed after decoding and stored in the struct. They
are not written when encoding. They may be used in array lengths (also before
their own declaration), and are evaluated as soon as their inputs are known.

#### Bytes left: `remaining`

In a calculated field, `remaining` is the number of whole bytes left before
the end of the enclosing window (`size n`), or of the input outside any
window. Such a field is evaluated where it is declared, and lets a layout
depend on how much data follows when nothing else says:

```
packet RateInfo be {
  class_count uint16 = len(classes),
  // the groups after the classes take a multiple of 4 bytes
  calc version uint8 = when (remaining - 35 * class_count) & 3 == 0 then 2 otherwise 1,
  classes RateClass(version)[class_count],
  groups RateGroup[]
}
```

* Encoders do not recompute it: they use the stored value, so a decoded
  value re-encodes the way it was read, and a value built by hand says which
  layout to write (here `version`).
* Outside a window, `remaining` also counts trailing bytes, and for
  `try_decode` it stops where a partial buffer does; inside a window (a FLAP
  frame's payload, say) it is exact. Use it inside one.
* It cannot be used anywhere else: a field's length or a union selector uses
  it through a calculated field.

### Scaled values

`scale a` (and optionally `offset b`) after an integer field's type says the
raw integer stands for a real number, `raw * a + b`:

```
packet Reading be {
  temp int16 scale 0.1 offset -40,    // 0.1 degree steps from -40
  gain uint8 scale -0.5,
  bits bitfield uint8 { level u4 scale 0.25, _ u4 }
}
```

The field still holds the raw integer (on the wire, in `to_json` and in
`decode` output), and generated packets gain two accessors per scaled field:
`<field>_value()` gives `raw * a + b` as a 64-bit float, and
`set_<field>_value(v)` stores `(v - b) / a` rounded to the nearest integer,
halves away from zero, clamped to the field's range (NaN stores 0). Names
follow each language's casing (`temp_value`, `TempValue`, `tempValue`); C and
Fortran, where they are free functions, name the getter `P_get_temp_value`,
and COBOL generates programs `P<k>-<PACKET>-TEMP-VALUE` / `-SET-TEMP-VALUE`
that pass the value in `PB-FZ` / `PB-FX`. Scales
apply to single integers and bitfield members of at most 32 bits; `scale` and
`offset` are not reserved words.

### Derived fields and checksums

A field can say how its value follows from the rest of the packet. Encoding
computes it (ignoring whatever the struct holds), and decoding checks it,
failing with a `mismatch` error when it disagrees:

```
packet Frame be {
  crc uint16 = crc16_arc(length..payload),  // a checksum over a range of fields
  length uint16 = len(payload),             // element count (bytes of a string)
  total uint16 = sizeof(self),              // encoded size of the whole packet
  payload bytes[length],
}

packet Ipv4Header be {
  version u4 == 4,
  ihl u4 = (20 + len(options)) / 4,
  ...
  checksum uint16 = internet(self),         // the field's own bytes count as zero
  options bytes[ihl * 4 - 20]
}
```

| function | value |
|----------|-------|
| `len(f)` | elements of array `f`, or bytes of string `f` |
| `sizeof(f)`, `sizeof(a..b)`, `sizeof(self)` | encoded bytes of a field, of the fields `a` through `b`, or of the packet |
| `offsetof(f)` | bytes from the start of the packet to field `f` |
| `crc8`, `crc16_arc`, `crc16_ccitt_false`, `crc16_xmodem`, `crc16_kermit`, `crc16_modbus`, `crc32`, `crc32c` | CRCs from the catalogue of parametrised CRC algorithms (`crc8` is CRC-8/SMBUS, `crc16_ccitt_false` is CRC-16/IBM-3740, `crc32` is the zlib/Ethernet CRC, `crc32c` is Castagnoli) |
| `internet` | the RFC 1071 ones' complement checksum (IPv4, TCP, UDP, ICMP) |
| `fletcher16`, `sum8`, `xor8` | Fletcher-16, byte sum and byte XOR |
| `adler32` | Adler-32 (RFC 1950, the zlib checksum) |
| `crc64` | CRC-64/XZ (the ECMA-182 polynomial reflected, all-ones initial value and final XOR; `crc64("123456789")` is `0x995dc9bbdf1939fa`), for a `uint64` field |
| `sum16` | byte sum modulo 65536 |
| `sum32_fold16` | sum of big-endian 32-bit words (the last one zero-padded) modulo 2^32, then its two 16-bit halves added modulo 65536 |

Checksums take a field, a range `a..b` or `self`. When the range includes
the checksum field itself, its bytes count as zero, which is what IPv4 and
UDP expect.

* Derived fields are single integers (bit-stream `uN` fields included).
* `len()` works anywhere in an expression. `sizeof`, `offsetof` and the
  checksums measure the encoded bytes, so they may only derive a field, and
  their ranges must start and end on byte boundaries.
* Encoding computes values that only depend on other fields (such as
  `len()`) before writing anything, so lengths built from them are checked
  as usual. Values that depend on the encoded bytes are written as zeros and
  patched at the end, in dependency order: a CRC over a length is computed
  after the length is patched. A length check that depends on such a value
  is skipped when encoding, since the value is computed from the data.
* A value that does not fit its field is a `range` error when encoding.
* `lenient` turns off the check when decoding; encoding still computes the
  value.
* `placeholder value` lets the field hold a fixed stand-in instead of the
  computed value, as AOL 4.0 sends `**` where P3's CRC goes:
  `crc uint16 = crc16_arc(length..body) placeholder 0x2a2a`. Decoding
  accepts the computed value or the placeholder (anything else is still a
  `mismatch`); encoding writes the placeholder when the field holds it and
  computes the value otherwise, so decoded packets re-encode byte for byte.
  The placeholder is a constant that fits the field.

**Pseudo-headers.** TCP and UDP checksums also cover fields of the IP header.
Pass their sum as a parameter and add it in ones' complement arithmetic:

```
packet Udp(pseudo uint32) be {      // the sum of the pseudo-header's 16-bit words, without the length
  source_port uint16,
  destination_port uint16,
  length uint16 = sizeof(self),
  checksum uint16 = 65534 - (65535 - internet(self) + pseudo + sizeof(self) - 1) % 65535 placeholder 0,
  payload bytes[length - 8]
}
```

`placeholder 0` accepts datagrams sent without a checksum. It also means that
a packet whose `checksum` is left at 0 is sent without one: set it to any
other value to have it computed, or drop the placeholder. A packet with
parameters has no `try_decode` or `frame_len`, which is why
`examples/net/ip.packet` leaves these checksums as plain fields.

### Imports

A file can use the packets and constants of other files:

```
import "net/ip.packet"        // relative to this file

packet Ethernet be {
  ...
  payload switch ethertype { EtherType.ipv4 => ipv4 Ipv4, _ => other bytes[] }
}
```

Imports come first in a file, before any constant or packet. Each file is
loaded once however many files import it; an import cycle is an error.
Names share one namespace, so a packet or constant declared in two files
is an error, reported in the file that declares it second. Generated code
is still one self-contained file holding the packets of every file
imported. `examples/network.packet` imports `examples/net/*.packet`.

### Constants

Name a protocol's magic numbers instead of leaving them in comments. A
`const` declaration sits at file level, next to the packets:

```
const FLAP_START uint8 = 0x2a "first byte of every frame"

const Channel uint8 {               // a category of related values
  signon = 1   "sign-on",
  snac = 2     "SNAC data",
  keep_alive = 5,
}

packet Flap be {
  start uint8,
  channel uint8 : Channel,          // this field's values come from Channel
  length uint16,
  payload bytes[length],
  calc valid uint8 = start == FLAP_START and channel <= Channel.keep_alive
}
```

* The type is any integer type (`uint16`, `u7`, `int8`, ...); the value is
  any constant integer expression, may use constants declared before it, and
  must fit the type.
* The optional string after a value is a note. It becomes a doc comment in
  the generated code and is listed by `layout`.
* Expressions refer to a standalone constant by name and to a category member
  as `Category.member`. A field may not have the same name as a standalone
  constant.
* `: Category` after a field or bitfield member records where its values come
  from. Every value of the category must fit the field. `layout` shows the
  tag, and the generated struct member gets a doc comment pointing at the
  category. It does not restrict the values a field may hold.
* Category names start with an uppercase letter, since they become type names.
* Generated names change case and drop underscores, so two names that only
  differ that way (`keep_alive` and `KeepAlive`, a category and a packet) are
  rejected, as are names the generated code already uses (`Math`, `EOF`,
  `INT8_MAX`, anything starting with `pb`, ...).

**Named ranges.** A bounded part of a category can be a category of its own,
by value range or by member names:

```
const FcpError uint16 { no_error = 0, bad_name = 1028, bad_password = 1029, busy = 2001 }
const LoginRefusal = FcpError in 1000..1999      // bad_name, bad_password
const Retryable = FcpError { busy }
```

It takes the parent's type and members (which must be declared before it), so
fields can be tagged with it (`rc uint16 : LoginRefusal strict`) and every
backend lists it like any category.

**Flags.** `const Mode uint8 flags { read = 0x1, write = 0x2 }` marks members
as bits of one word.

**In Rust**, a category is a `#[repr(<type>)]` enum with one variant per value
(`keep_alive` → `KeepAlive`): `ALL`, `NAMES` (every name with its number),
`number()`, `from_number()`, `name()`, `Default` (the first member),
`TryFrom<int>` (the error is the number) and `From<enum> for int`. A second name
for a value already listed becomes an associated constant (`Channel::Alias`).
A named range also converts to its parent (`From`) and back (`TryFrom`), and a
`flags` category gets `<Name>Set`, a word of its bits that keeps the bits it
does not name (`contains`, `with`, `without`, `set`, `flags()`). A packet field
tagged `: Category` keeps the raw integer and gains `<field>_kind()` (the member,
if the category names the value) and `set_<field>_kind()`. C++ does the same
with its `enum class` (`std::optional<Color> color_kind()`).

**In the other languages**, categories stay plain constants (so existing code
that uses them as integers keeps working), and a tagged field gets name-based
accessors: the getter returns the name as written in the description
(`"blue"`; for a value with aliases, the first declared) or the language's
null when the value has none, and the setter takes any member name, aliases
included, stores its value and returns true (false, with the field unchanged,
for an unknown name). These are the same names `encode --json` accepts.

| language | getter / setter for `color : Color` |
|----------|--------------------------------------|
| C | `const char *P_get_color_kind(const P *)` (NULL), `bool P_set_color_kind(P *, const char *)` |
| Go | `ColorKind() (name string, ok bool)`, `SetColorKind(name string) bool` |
| Python | `color_kind() -> Optional[str]`, `set_color_kind(name) -> bool` |
| TypeScript | `colorKind(): "red" \| "green" \| ... \| undefined`, `setColorKind(name): boolean` |
| Java / C# | `colorKind()` / `ColorKind()` (null), `setColorKind` / `SetColorKind` returning a boolean |
| Swift | `colorKind: String?`, `setColorKind(_:) -> Bool` |
| Zig | `colorKind() ?[]const u8`, `setColorKind(name) bool` |
| Pascal | `ColorKind: string` (`''`), `SetColorKind(const pbName: string): Boolean` |
| Lua | `p:color_kind()` (nil), `p:set_color_kind(name)` |
| Fortran | `P_get_color_kind(p)` (`''`), `P_set_color_kind(p, name)` (logical) |
| Ada | `Color_Kind (P) return String` (`""`), `Set_Color_Kind (P, Name) return Boolean` |
| COBOL | level-88 names on the field (`88 COLOR-IS-BLUE VALUE 3.`), and programs `P<k>-<PACKET>-COLOR-KIND` / `-SET-COLOR-KIND` with the name in `PB-KNAME` and the result in `PB-A1` |

An accessor whose name would clash with a member is left out.

### Validation

Fields can say which values are valid. Decoding fails with a `constraint`
error (naming the field) as soon as a value breaks a check, and encoding
checks before writing:

```
packet Flap be {
  start uint8 == FLAP_START,        // a magic value
  channel uint8 : Channel strict,   // one of the category's values
  ttl uint8 in 1..64,               // an inclusive range of constants
  rate uint8 in {1, 2, 5},          // one of a few constants
  version uint8 == 2 lenient,       // documented, but not enforced
  flags bitfield uint8 { mode u3 in 0..5, _ u5 },
  length uint16,
  payload bytes[length],
  assert length <= 1024 "payload too large"
}
```

* `== value` declares a magic value. Members with one start out holding
  it (struct defaults in Rust, Python, C#, Zig, Swift; member initializers in C++; `P_init()` in C; `NewP()` in
  Go; the constructor in Pascal; field initializers in TypeScript; `P.new()` in Lua; field initializers in Java; component defaults in Fortran; record defaults in Ada), so building a packet only takes the fields that vary.
* `in lo..hi`, `in {a, b}` and `== value` take constant expressions that must
  fit the field. Checks apply to single integer fields and bitfield members.
* **Magic sequences.** A byte buffer (`bytes[n]`, `uint8[n]`) can be
  checked against a byte string: `x"89 50 4e 47"` in hex (spaces are
  ignored) or `"RIFF"` for the UTF-8 bytes of a text (JSON escapes such as
  `\u0001` work). The buffer must hold exactly those bytes, so a length
  read from the data is checked too; a fixed length that differs from the
  sequence is a compile error. Like integer magic values, the buffer starts
  out holding the sequence. Where buffers can share read-only data it is a
  constant (C, C++ views, Rust zero-copy, Zig, Swift, Python, Lua, COBOL);
  languages whose buffers are mutable and not copy-on-write give each packet
  its own copy (Go, Java, C#, TypeScript, Pascal, Ada, owned Rust and C++
  buffers). Fortran cannot give allocatable components a default, so packets
  with magic sequences get `<T>_init(p)`, which sets every default.

  ```
  packet Png be { signature bytes[8] == x"89 50 4e 47 0d 0a 1a 0a", ... }
  packet Wav le { riff bytes[4] == "RIFF", size uint32, wave bytes[4] == "WAVE", ... }
  ```
* `: Category strict` accepts only the values listed in the category.
* `lenient` keeps the checks in the description (`layout` and the Wireshark
  dissector show them) without enforcing them in generated codecs.
* `assert expr "message"` checks any condition over the packet's fields
  (calculated ones included) as soon as its inputs are decoded, and before
  encoding writes anything. The message is optional.

### Expressions

* literals: `42`, `0x2a`, `0b1010`, `1.5`
* named constants `FLAP_START`, `Channel.snac`
* field references `x`, array elements `x[i]`, `sumof x`, `productof x`,
  `len(x)` (and, in derived fields, `sizeof`, `offsetof` and checksums)
* fields of an earlier nested packet: `h.length` (see below)
* arithmetic `+ - * / % ^` (power), unary `-`
* bitwise `&`, `|`, `xor`, `~`, shifts `<<` `>>`
* comparisons `== != <> < <= > >=` (not chained), `and`, `or`, `not`
* `when cond then a otherwise b`
* `sqrt(x)`, `min(a, b)`, `max(a, b)`

From loosest to tightest: `or`, `and`, `not`, comparisons, `|`, `xor`, `&`,
`<< >>`, `+ -`, `* / %`, unary `-` and `~`, `^`. So `a & 0xf == 3` compares
`a & 0xf`, and `-2 ^ 2` is `-4`.

Integer arithmetic is 64-bit two's complement with wrap-around. Integer
division truncates toward zero, `%` keeps the sign of the dividend, and
dividing by zero gives 0 for both. `>>` is an arithmetic shift; shifting by a
negative count gives 0, and by 64 or more gives 0 (`<<`) or the sign (`>>`).
An out-of-range array index gives 0. If any operand is a float the operation
is done in `float64`, and comparisons yield 1 or 0; `%`, shifts and bitwise
operators need integers. Every backend implements exactly these semantics,
and the test suite checks that they agree.

`h.length` reads a field of a nested packet decoded earlier, wherever an
expression can read an earlier field:

```
packet Header be { kind uint8, length uint16 }

packet Message be {
  h Header,
  data bytes[h.length],
  body switch h.kind { 1 => id uint32, _ => raw bytes[] },
}
```

* The field must be a single stored number, `bool` or bitfield member, one
  level down. Fields the nested packet derives or calculates cannot be read,
  because their value is not known yet when the outer packet is encoded;
  nor can fields of arrays, of `at` fields, of union arms, or of a packet
  that can hold the outer packet again.
* Encoding uses the value held in `h`, so set it before encoding: data of
  another length is a `mismatch` error.
* A category with the same name as the field wins (`Kind.num`).
* A packet whose size depends on a nested field has no frame length
  (`frame_len`); `try_decode` works.

## Generated API

Every packet `P` gets a struct/class with one member per field, plus decode
from bytes, decode from a shared reader (for streams and nesting), encode,
and encode into a shared writer. Decoding ignores trailing bytes. A packet
with parameters takes them as extra arguments to each of these.

| language | decode | encode | errors |
|----------|--------|--------|--------|
| C | `P_decode(&p, data, len)`, `P_decode_from(&p, &reader)`; release with `P_free(&p)` | `P_encode(&p, &buf, &len)` (caller `free`s), `P_encode_to(&p, &writer)` | `PB_OK` / negative `PB_ERR_*`, `pb_strerror(rc)`; details on the reader/writer |
| Rust | `P::decode(&data)?`, `P::decode_from(&mut PbReader::new(&data))?` | `p.encode()?`, `p.encode_to(&mut writer)?` | `Result<_, PbError>` |
| Go | `DecodeP(data)`, `p.DecodeFrom(NewPbReader(data))` | `p.Encode()`, `p.EncodeTo(w)` | `error` (`*PbError`) |
| Python | `P.decode(data)`, `P.decode_from(PbReader(data))` | `p.encode()`, `p.encode_to(w)` | raises `PbError` |
| C# | `P.Decode(data)`, `P.DecodeFrom(new PbReader(data))` | `p.Encode()`, `p.EncodeTo(w)` | throws `PbException` |
| Zig | `P.decode(allocator, data)`, `P.decodeFrom(allocator, &reader)`; release with `p.deinit(allocator)` | `p.encode(allocator)`, `p.encodeTo(&writer)` | `PbError!T` |
| Pascal | `TP.Decode(data)`, `TP.DecodeFrom(reader)`; release with `p.Free` (frees nested packets and unions) | `p.Encode`, `p.EncodeTo(writer)` | raises `EPbError` |
| TypeScript | `P.decode(data)`, `P.decodeFrom(new PbReader(data))` | `p.encode()`, `p.encodeTo(w)` | throws `PbError` |
| Lua | `P.decode(data)`, `P.decode_from(reader)`; `P.decode_safe(data)` returns `nil, err` instead of raising | `P.encode(p)` (or `p:encode()`), `P.encode_to(p, writer)`; `P.encode_safe(p)` | raises a `PbError` table with `error`; catch it with `pcall` |
| Java | `P.decode(data)`, `P.decodeFrom(new PbReader(data))` | `p.encode()`, `p.encodeTo(w)` | throws `PbException` (unchecked) |
| Swift | `try P.decode(data)`, `try P.decodeFrom(PbReader(data))` | `try p.encode()`, `try p.encodeTo(writer)` | throws `PbError` |
| C++ | `P::decode(data)`, `P::decode_from(reader)` (`pb::Result<P>`) | `p.encode()` (`pb::Result<std::vector<std::byte>>`), `p.encode(writer)` into a caller's `pb::Writer` (a fixed span; a full buffer is a `range` error) | `pb::Result<T>`: no exceptions |
| Fortran | `call P_decode(p, data, err)`, `call P_decode_from(p, reader)` (allocatables free themselves) | `call P_encode(p, out, err)`, `call P_encode_to(p, writer)` | `err%kind` (`type(pb_error)`); the reader's or writer's `%e` |
| Ada | `P : T := Decode (Data)` (overloaded on the result type: `T'(Decode (Data))`), `Decode_From (R'Access)`; values are records whose packet arrays free themselves | `Encode (P)` (a `Pb_Byte_Array`), `Encode_To (P, W'Access)` | raises `Pb_Error` (and nothing else); details in `Last_Error` |
| COBOL | bytes in `PB-IN`, count in `PB-LEN`, `CALL "PB-RINIT"`, then `CALL "P2-IPV4-DEC" USING rec`; release with `P2-IPV4-FREE` | `CALL "PB-WINIT"`, `CALL "P2-IPV4-ENC" USING rec`, `CALL "PB-WFINISH"`: `PB-WLEN` bytes in `PB-OUT` | `PB-RC` (0 or the kind), `PB-EMSG`, `PB-EPATH` |

Every packet and union also gets a **JSON dump** (`to_json()` in Rust and
Python, `ToJSON()` in Go, `ToJson()` in C#, `P_to_json(&p)` in C (a
malloc'ed string), `p.toJson(writer)` in Zig, `p.ToJson` in Pascal, `p.toJson()` in TypeScript, `P.to_json(p)` in Lua, `p.toJson()` in Java, `p.toJson()` in Swift, `p.to_json()` in C++, `P_to_json(p)` in Fortran, `To_Json (P)` in Ada, `P2-IPV4-JSON` in COBOL (to standard output)): integers are numbers, byte
buffers hex strings, unions `{"kind": arm, "value": ...}`.

### Streams

For data that arrives in pieces (a TCP stream), every packet without
parameters can be decoded from a buffer that may end mid-packet:

| language | try to decode | size from the header |
|----------|---------------|----------------------|
| C | `P_try_decode(&p, data, len, &used)`: `PB_OK` (used = bytes taken) or `PB_ERR_INCOMPLETE` (used = bytes still needed) | `P_frame_len(data, len, &size)` |
| Rust | `P::try_decode(&data)?`: `PbStatus::Done(p, used)` or `PbStatus::Incomplete(needed)` | `P::frame_len(&data)?`: `Some(size)` or `None` |
| Go | `TryDecodeP(data)`: `(p, used, nil)`, or `(nil, needed, nil)` | `FrameLenP(data)`: `(size, ok, err)` |
| Python | `P.try_decode(data)`: `(p, used)` or `(None, needed)` | `P.frame_len(data)`: size or `None` |
| C# | `P.TryDecode(data)`: `IsDone`, `Value`, `Consumed`, `Needed` | `P.FrameLen(data)`: size or `null` |
| Zig | `P.tryDecode(allocator, data)`: `.done` (value, consumed) or `.incomplete` (needed) | `P.frameLen(data)`: size or `null` |
| Pascal | `TP.TryDecode(data, p, n)`: True (n = bytes taken) or False (n = bytes needed) | `TP.FrameLen(data, size)`: False until the header is there |
| TypeScript | `P.tryDecode(data)`: `[p, used]` or `[null, needed]` | `P.frameLen(data)`: size or `null` |
| Lua | `P.try_decode(data)`: `p, used` or `nil, needed` | `P.frame_len(data)`: size or `nil` |
| Java | `P.tryDecode(data)`: a `PbStatus` with `isDone()`, `value()`, `consumed()`, `needed()` | `P.frameLen(data)`: an `OptionalInt` |
| Swift | `try P.tryDecode(data)`: `.done(p, used)` or `.incomplete(needed)` | `try P.frameLen(data)`: size or `nil` |
| C++ | `P::try_decode(data)`: a `pb::Progress<P>`, `pb::Done` (value, used) or `pb::Incomplete` (needed) | `P::frame_len(data)`: size or `std::nullopt` |
| Fortran | `call P_try_decode(data, p, n, err)`: `err%kind` `PB_OK` (n = bytes taken) or `PB_INCOMPLETE` (n = bytes needed) | `call P_frame_len(data, n, err)`: `PB_INCOMPLETE` until the header is there |
| Ada | `Try_Decode (Data, P, N)`: True (N = bytes taken) or False (N = bytes needed) | `T_Frame_Len (Data, Size)`: False until the header is there |
| COBOL | `P2-IPV4-DEC`: `PB-RC` = 1 (incomplete) with `PB-ENEED` bits still needed, else `PB-POS` bits taken | `P2-IPV4-FRAME`: `PB-FRC` = 0 and `PB-FLEN`, 1 until the header is there |

A packet has a frame length when its size follows from fixed-offset header
fields (FLAP: 6 bytes plus `length`; UDP: `length`): read that many bytes,
then decode. The same analysis drives TCP reassembly in the Wireshark
dissectors.

### Zero-copy

`generate --zero-copy` makes decoded byte buffers refer to the input
instead of copying it; the input must then outlive the value:

| language | byte buffers | strings |
|----------|--------------|---------|
| C | `const uint8_t *` into the input; `P_free` leaves them | copied (NUL-terminated) |
| Rust | `Cow<'a, [u8]>`, borrowed when decoded; packets holding them get `<'a>` | `Cow<'a, str>`, borrowed when UTF-8 |
| Go | slices of the input | copied |
| Python | `memoryview`s of the input | copied |
| C# | `ReadOnlyMemory<byte>` over the input | copied |
| Zig | slices of the input; `deinit` leaves them | copied |
| Pascal | copied (`TBytes`; the option changes nothing) | copied |
| TypeScript | `Uint8Array` views (`subarray`) of the input | copied |
| Lua | strings, which are immutable and shared (the option changes nothing) | strings |
| Java | read-only `java.nio.ByteBuffer` views of the input (otherwise copied `byte[]`) | copied |
| Swift | `ArraySlice<UInt8>`s sharing the input's storage | copied |
| C++ | `std::span<const std::byte>` and `std::string_view` over the input | copied (`std::vector`, `std::string`) |
| Fortran | copied (allocatable `integer(int8)` arrays; the option changes nothing) | copied |
| Ada | copied (`Pb_Bytes` vectors; the option changes nothing) | copied (`Unbounded_String`) |
| COBOL | pointers into `PB-IN`; `-FREE` leaves them | copied |

Byte lists read with `until` are built element by element, so they stay
copies, except in C and Zig, where they point into the input too.

### Random access

`generate --access` adds a **view** for every field of every packet:
a packet named `<Packet>_<field>` that reads that one field without decoding
the rest. You decode a view like any other packet, in every language:

```rust
let ttl = Ipv4_ttl::decode(&frame)?.ttl;      // reads one byte at offset 8
```

Everything before the field whose size is known from values already read is
skipped. That covers fixed-size fields, arrays of fixed-size elements
(`[n]`), nested packets of fixed size, and whole `size n` windows, unions
inside them included. The view reads the values those sizes depend on, and
it keeps them as members, so `Header_tail` also holds `n` when `items u16[n]`
comes before `tail`. Fields whose size is only known by reading them are
read too: strings, `until` and `term` arrays, and unions outside a window.
With those, a view is still correct, just no longer constant-time.
`layout` gives each field's offset, and a `?` there shows where reading
starts to be needed.

Views only decode:

* derived members are not verified;
* checks (`==`, `in`, `strict`) and assertions are not enforced;
* encoding a view writes zeros for the bits it skipped.

Version gates, windows, `at` fields and parameters work as they do in the
packet. `decode --access -k Ipv4_ttl` runs a view through the interpreter.
A view's name must not clash with another packet's.

Arrays with a count (`[n]`) or that run to the end (`[]`) also get an
**element view**, `<Packet>_<field>_at`, which reads element `index` (a
`uint32` parameter) and nothing after it:

```rust
let third = DnsMessage_answers_at::decode(&msg, 2)?.answers;   // one element
```

Elements of a fixed size are skipped (`index * size` bits). Variable-size
elements before it are read into `<field>_before`, since their sizes are
only known by reading them. An index past the count is a `constraint` error;
for `[]` arrays, reading past the end is `incomplete`. Arrays of strings and
arrays read with `until` or `term` have no element view, nor does an array
whose element view's name is taken (by a field named `<field>_at`). Like
other packets with parameters, element views have no `try_decode` or
`frame_len`.
`decode --access -k DnsMessage_answers_at --arg 2` reads one with the
interpreter.

Fields that can change without moving anything else also get a **setter
view**, `<Packet>_<field>_set`. Decode it, change the field, encode it, and
you get the input back with only that field changed:

```rust
let mut v = Ipv4_ttl_set::decode(&frame)?;
v.ttl -= 1;
let frame = v.encode()?;                       // same bytes, new ttl and checksum
```

The bytes the view does not interpret are kept in hidden members
(`skipped`, `skipped2`, ... and `rest` for everything after the field), so
padding, reserved bits and trailing data come back unchanged. When a checksum
covers the packet, the view decodes the whole packet instead, so encoding
recomputes the checksum (and derived lengths). A field gets a setter when it
is stored (not derived, calculated or the version field), has a size that
does not depend on its value (a fixed-size scalar, a bit field part, or an
array with a constant count), and nothing in its packet reads it: no count,
size, selector, offset, derived value, assertion or other field's check. The
field's own checks still apply when encoding. Checksums of an enclosing
packet are not recomputed. Packets that are not a whole number of bytes have
no setters.

#### Seekable sources

Every runtime can also decode from a **source**, input read on demand,
instead of a buffer: you give its length and a function that fills a buffer
with the bytes at an offset, and the reader fetches pages (4 KiB from a
file) only when it reaches them. Together with views this reads one field of
a large file without loading the rest: the pages a view skips are never
fetched, and `at` offsets can point anywhere in the file.

```rust
let src = PbSource::from_file(File::open("capture.bin")?)?;
let tail = Header_tail::decode_from(&mut PbReader::from_source(&src))?.tail;
```

A fetch that fails is an `invalid` error ("cannot read the input: ...");
running past the end is `incomplete`, as with a buffer. Fetched pages stay
in memory while the source lives, so zero-copy fields stay valid.
`decode --seek <file>` decodes through a source with the interpreter and
says how many bytes it read.

| Language | Source | From a file | Reader |
|----------|--------|-------------|--------|
| Rust | `PbSource::new(len, page, \|at, buf\| ...)` | `PbSource::from_file(f)` | `PbReader::from_source(&src)` |
| C | `pb_source_init(&s, len, page, fetch, user)` (free with `pb_source_free`) | `pb_source_open(&s, FILE *)` | `pb_reader_from_source(&r, &s)` |
| Go | `NewPbSource(len, page, func(off, buf) error)` | `NewPbFileSource(f)` | `NewPbReaderFromSource(src)` |
| Python | `PbSource(len, page, fetch)` | `PbSource.from_file(f)` | `PbReader.from_source(src)` |
| C# | `new PbSource(len, page, (off, span) => ...)` | `PbSource.FromStream(s)` | `new PbReader(src)` |
| Zig | `PbSource.init(alloc, len, page, ctx, fetch)` | `PbSource.fromFile(alloc, &file)` | `PbReader.fromSource(&src)` |
| Pascal | `TPbSource.Create(len, page, fetch)` (a method) | `TPbSource.CreateFile(name)` | `TPbReader.CreateFromSource(src)` |
| TypeScript | `new PbSource(len, page, (off, buf) => ...)` | `PbSource.fromFile(fs, fd)` | `PbReader.fromSource(src)` |
| Lua | `PbSource.new(len, page, function(off, n) ... end)` (returns the bytes) | `PbSource.from_file(f)` | `PbReader.from_source(src)` |
| Java | `new PbSource(len, page, (off, buf) -> ...)` | `PbSource.fromChannel(ch)` | `new PbReader(src)` |
| Swift | `PbSource(count:page:fetch:)` | `PbSource(file: FileHandle)` | `PbReader(source: src)` |
| C++ | `pb::Source(len, page, fetch)` (fetch returns an error message or `nullptr`) | `pb::Source::open(FILE*)` | `pb::Reader(src)` |
| Fortran | `type(pb_source)` with a `fetch` procedure pointer and `ctx` | `pb_source_open(src, path, iostat)` | `pb_reader_from_source(r, src)` |
| Ada | a type derived from `Pb_Source` overriding `Pb_Fetch`, then `Pb_Open` | — | `Pb_Init (R, Src)` |
| COBOL | `PB-SOPEN` with a fetch program named in `PB-SFETCH` (at most 65537 bytes) | `PB-SFILE` (`PB-SF-PATH`) | `PB-RINIT` |

A fetch fails by returning an error, raising an exception, or setting an
error code, as is usual in the language. Swift returns copies for zero-copy
fields read from a source.

### COBOL

The COBOL backend writes one free-format source file for GnuCOBOL 3.x
holding separate programs. The main program is named after the package
(`NETWORK`). Then come the runtime (`PB-*`), and for every packet `P<k>-<NAME>`:

* `-INIT`, `-DEC`, `-ENC`, `-JSON` and `-FREE`, which take the packet's record
  (`USING rec`, then its parameters);
* for packets without parameters, also `-FRAME` and `-RUN`.

Decoders and encoders are `RECURSIVE` and keep their locals in
`LOCAL-STORAGE`, so packets can contain themselves.

Every packet has one fixed-size record layout. Its fields are named
`F<i>-<NAME>`:

* integers are `BINARY-DOUBLE`, with an unsigned view `-U`;
* floats are `FLOAT-LONG` (`FLOAT-SHORT` for `f32`);
* bytes, strings and arrays are a pointer `-P` with a length `-N`;
* nested packets are their record inline.

All the programs share the runtime's `EXTERNAL` state record `PB-STATE`, which
holds the input (`PB-IN`), the output (`PB-OUT`) and the error. Every call is
followed by a check of `PB-RC`. Running past a buffer is an error (kind 4,
"other"), never a crash.

The main program reads a `LINE SEQUENTIAL` file. Its path is the first
command-line argument (default `PACKETS.DAT`). Each line holds one packet:

```
* comment
<Packet> <hex bytes, or - for none> [@version] [%PROGRAM] [path=integer | path=#hexbytes]...
```

* Blank lines, and lines starting with `*`, are skipped.
* Spaces between hex digits are not allowed, since a space separates the
  items.
* `@version` decodes and encodes at that protocol version.
* `%PROGRAM` calls that program, with the line's bytes in `PB-IN`, before
  decoding: it can call `PB-SOPEN` so the line is decoded through a source
  (see [Seekable sources](#seekable-sources)).
* `path=value` overwrites an integer, float or string member before
  re-encoding, and `#hex` sets a string. Dotted paths reach three levels
  into nested packets; array elements cannot be set.

For each line the program decodes the bytes and prints two JSON lines:

* first `{"ok":true,"value":{...},"encoded":"<hex>"}` (or `"ok":false` with
  `error`, `kind` and `path`, or `encode_error` when re-encoding fails);
* then `{"try":"done","n":<bytes>,"frame":<frame length>}` (or
  `"incomplete"` with the bytes needed).

Unknown packets, packets that take parameters and malformed lines print an
error of kind `other`. [`examples/network.dat`](examples/network.dat) is
an input for `examples/network.packet`:

```sh
cargo run -- gen examples/network.packet -l cobol -o out
cobc -free -x -o out/network out/network.cob
out/network examples/network.dat
```

Limits:

* inputs and encoded packets are at most 65536 bytes, and so is a record;
* strings set from a `.dat` line are at most 4096 bytes;
* named constants appear only as comments, because COBOL has no typed
  constants to export;
* a packet cannot hold itself by value through `at` (only through arrays),
  because its record would have no fixed size.

## Tools

* `doc` writes a Markdown reference: per packet, an RFC-style bit diagram
  of its fixed-offset fields, a field table, and the file's constants and
  categories.
* `fuzz` writes fuzzing harnesses (`-l rust`: a cargo-fuzz project, run with
  `cargo +nightly fuzz run --fuzz-dir <dir> <packet>`; `-l c`: libFuzzer
  programs, which also build with `-DPB_FUZZ_MAIN` to replay saved inputs).
  For every packet, a value decoded from any bytes, once encoded, must
  decode again and encode to the same bytes.
* `diff old.packet new.packet` lists what changed on the wire, and exits with
  status 1 if any change is incompatible: one that makes old and new peers
  disagree about bytes, about which values are valid, or about what they
  mean.
  * Incompatible: removed, added, moved or resized fields; a changed type,
    byte order, sign, length, terminator, window, offset, selector, argument
    or text encoding; a changed derivation, `scale`, check or `assert`
    (tightened or relaxed); changed constant or category values; removed or
    changed union arms; removed protocol versions.
  * Compatible: new packets, union arms, category members and protocol
    versions. A new member of a category some field uses with `strict` also
    changes that field's check, which is incompatible.
  * Not reported: `lenient` checks, notes, parameter names, and calculated
    fields that nothing on the wire depends on.
  * Files with protocol versions are compared version by version, for the
    versions both have.

### Errors

Every error has a **kind**, the **path** of the field it happened in
(`Snac.tlvs[3].length`) and the **bit offset** of the reader or writer:

| kind | meaning |
|------|---------|
| incomplete | the input ended before the packet did; also says how many more bits are needed at least, so a stream reader knows to wait for more data |
| invalid | malformed data: a negative length, a field that overruns its window, nesting deeper than 64 packets, ... |
| range | a value does not fit in its field (encoding) |
| text | a string is not valid text, or contains a NUL where none is allowed |
| mismatch | an array's length does not match its length expression (encoding) |
| constraint | a value breaks a declared constraint |

| language | kind | path, offset |
|----------|------|--------------|
| C | the return code: `PB_ERR_INCOMPLETE`, `PB_ERR_INVALID`, `PB_ERR_RANGE`, `PB_ERR_TEXT`, `PB_ERR_MISMATCH`, `PB_ERR_CONSTRAINT`, `PB_ERR_NOMEM` | after `P_decode_from(&p, &r)`: `r.err.bit_offset`, `r.err.needed_bits`, `pb_reader_path(&r, buf, n)`, `pb_reader_describe(&r, buf, n)` (the writer has the same) |
| Rust | `e.kind` (`PbErrorKind::Incomplete`, ...) | `e.path`, `e.bit_offset`, `e.needed_bits`; `Display` shows all three |
| Go | `err.(*PbError).Kind` (`PbIncomplete`, ...) | `.Path`, `.BitOffset`, `.NeededBits` |
| Python | `e.kind` (`PbError.INCOMPLETE`, ...) | `e.path`, `e.bit_offset`, `e.needed_bits` |
| C# | `e.Kind` (`PbErrorKind.Incomplete`, ...) | `e.Path`, `e.BitOffset`, `e.NeededBits` |
| Pascal | `E.Kind` (`pekIncomplete`, ...) | `E.Path`, `E.BitOffset`, `E.NeededBits` |
| TypeScript | `e.kind` (`PbError.INCOMPLETE`, ...) | `e.path`, `e.bitOffset`, `e.neededBits` |
| Lua | `e.kind` (`"incomplete"`, ...) | `e.path`, `e.bit`, `e.needed`; `tostring(e)` shows the path and message |
| Java | `e.kind()` (`PbErrorKind.INCOMPLETE`, ...) | `e.path()`, `e.bitOffset()`, `e.neededBits()` |
| Swift | `e.kind` (`.incomplete`, ...) | `e.path`, `e.bitOffset`, `e.neededBits`; `description` shows all three |
| C++ | `pb::Result<T>` / `pb::Status`: `r.error().kind` (`pb::ErrorKind::incomplete`, ...) | `.path` (fixed capacity), `.bit_offset`, `.needed_bits`, `.message`, `to_string()` |
| Fortran | `err%kind` (`PB_INCOMPLETE`, ...; `PB_OK` when none) | `err%path`, `err%bit_offset`, `err%needed_bits`; `err%message` (path, reason and bit offset) |
| Ada | after `Pb_Error`: `Last_Error.Kind` (`Pb_Incomplete`, ...) | `Last_Error.Path`, `.Bit_Offset`, `.Needed_Bits`, `.Message` (one record for the whole program: not task-safe) |
| COBOL | `PB-RC`: 1 incomplete, 2 invalid, 3 range, 4 other, 5 text, 6 mismatch, 7 constraint | `PB-EPATH` (`PB-EPLEN` characters), `PB-EBIT`, `PB-ENEED`, `PB-EMSG` |
| Zig | the error (`error.Incomplete`, `error.Invalid`, `error.Range`, `error.InvalidText`, `error.Mismatch`, `error.Constraint`, `error.OutOfMemory`) | `reader.trace.diag` (`bit_offset`, `needed_bits`), `reader.trace.writePath(writer)` |

Named constants are exported with their declared type:

| language | `const FLAP_START uint8 = 0x2a` | `Channel.snac` |
|----------|--------------------------------|----------------|
| C | `FLAP_START` (`#define`) | `CHANNEL_SNAC` |
| Rust | `FLAP_START: u8` | `Channel::Snac` |
| Go | `FlapStart uint8` | `ChannelSnac` |
| Python | `FLAP_START` | `Channel.SNAC` |
| C# | `Constants.FlapStart` | `Channel.Snac` |
| Zig | `FLAP_START: u8` | `Channel.snac` |
| Pascal | `FlapStart` | `TChannel.Snac` |
| TypeScript | `FLAP_START` | `Channel.SNAC` |
| Lua | `packets.FLAP_START` | `packets.Channel.SNAC` |
| Java | `Constants.FLAP_START` (`int`) | `Channel.SNAC` |
| Swift | `FLAP_START: UInt8` | `Channel.SNAC` |
| C++ | `inline constexpr std::uint8_t FLAP_START` | `enum class Channel { snac, ... }` with `number(c)`, `Channel_from_number(n)` |
| Fortran | `FLAP_START` (an `integer(int16), parameter`) | `Channel_snac` |
| Ada | `FlapStart` | `Channel.Snac` (a nested package) |
| COBOL | a comment in the file header (`*>   FLAP_START = 0x2a`) | a comment (`*>   snac = 2`) |

For C, define `PACKETS_IMPLEMENTATION` (the upper-cased `-p` name followed by
`_IMPLEMENTATION`) in exactly one `.c` file before including the header. Go,
C# and Pascal member names are PascalCase (`total_length` becomes `TotalLength`);
Pascal types are prefixed with `T` (`TFlap`). Names that are
keywords in a target language are escaped (`type` becomes `r#type` in Rust,
`type_` in C and C++, `@"type"` in Zig, and `Type_` in Pascal, which also escapes
names that would hide the RTL routines the generated code calls, such as
`Length_`). Ada names are Mixed_Case (`total_length` becomes `Total_Length`, `Flap` stays `Flap`),
and reserved or clashing names get `_F` (`Body_F`, `Length_F`). Swift escapes keywords with backticks (`` `repeat` ``) and adds `_`
to names that would clash with `self`, `Type` or the generated methods
(`encode_`); Lua keeps every name and indexes keywords as strings (`p["end"]`). Java member names are camelCase (`totalLength`, keywords become
`type_`), and every class is nested in one outer class named after the
package (`Packets.Flap`); unsigned 8- and 16-bit fields are `int`, 32- and
64-bit ones `long` (a `uint64` holds the bit pattern). In Zig, bit-sized fields use exact-width
types (`u3`, `i12`), so out-of-range values are compile errors. The other
languages check ranges when encoding. In TypeScript, integers of up to 32 bits
are `number`s and wider ones `bigint`s, which also hold every intermediate value
of an expression; byte buffers and MAC addresses are `Uint8Array`s. Lua integers are 64-bit, so a `uint64`
above 2^63-1 is held as its bit pattern (a negative integer: compare with
`math.ult`; `to_json` prints it unsigned), and integer and float fields stay
distinct (`math.type`).

Fortran has no unsigned integers: an unsigned field is stored in the next
wider kind (`uint8` in `integer(int16)`, `uint32` in `integer(int64)`), except
64-bit ones, which keep their bit pattern in an `int64` (JSON prints them
unsigned). Arrays are `allocatable` and indexed from 1, strings are
`character(len=:), allocatable`. A type or constant named like a keyword, an
intrinsic or the runtime (anything starting with `pb`) gets a trailing `_`,
as does a constant whose name, ignoring case, is taken.

## Tests

```sh
cargo test
```

* `tests/validation.rs` checks that malformed descriptions are rejected with
  the right message.
* `tests/cli.rs` covers the command line.
* `tests/codegen.rs` is the cross-language suite. For every
  `tests/specs/*.json` file it generates a parser in each language, writes a
  driver program in that language, **compiles it with the real toolchain**,
  runs every test vector through decode → JSON dump → re-encode, and compares
  the results with the expectations. Every vector is also replayed truncated
  at every length and with random bit flips. Any outcome is accepted there as
  long as the decoder fails cleanly, which, with sanitizers in C and C++ (plus a no-allocation check on heap-free packets with `--zero-copy`) and a
  leak-checking allocator in Zig, heaptrc in Pascal and `-fcheck=all` in Fortran, covers the error paths. The same vectors
  also run through the reference interpreter (`ir::interp`), which needs no
  toolchain.
* `tests/examples.rs` runs the OSCAR and P3 demo programs.

Languages whose toolchain is missing are skipped with a message. Set
`PB_REQUIRE_ALL=1` to turn a missing toolchain into a failure (CI does). C++ needs `clang++`, `g++` or `c++` (`PB_CPP_NO_SANITIZE=1` skips the sanitizers). Zig is
looked up as `zig` on `PATH` or through `$ZIG`; C# needs a .NET SDK (`dotnet`); Pascal needs Free Pascal
(`fpc`); TypeScript needs Node (`node`) and is type-checked when `deno` is on `PATH`; Lua needs Lua 5.3 or later (`lua` on `PATH`, or `$LUA`); Java needs a JDK 17 or later (`javac` and `java` from `$JAVA_HOME/bin`, else `PATH`); Swift needs `swiftc`; Fortran needs `gfortran` (or the compiler in `$FC`). Ada needs GNAT: `gnatchop` on `PATH` and `gnatmake` there or through `$GNATMAKE`; the
harness runs `gnatchop -w packets.ada`, then `gnatmake -gnat2012 -gnata harness.adb`. COBOL needs GnuCOBOL (`cobc`, or `$COBC`).

A spec file looks like this:

```json
{ "spec": "features.packet",
  "cases": [
    { "name": "flags", "packet": "Flags8", "hex": "b0",
      "expect": { "one": 1, "two": 1, "three": 4 } },
    { "name": "truncated", "packet": "Flags16", "hex": "a8",
      "error_kind": "incomplete", "error_path": "Flags16.ctl" },
    { "name": "too wide", "packet": "Flags8", "hex": "b0",
      "set": { "two": 4 }, "encode_error": true },
    { "name": "padding dropped", "packet": "Flags8", "hex": "b3",
      "encoded": "b0" }
  ] }
```

`expect` lists decoded members (nested packets as objects, arrays as lists,
byte buffers as hex). `set` overwrites members (dotted paths reach into nested
packets) before re-encoding. Unless `encoded` or an error is given, re-encoding
must reproduce the input exactly. `"error": true` accepts any decode error;
`error_kind` and `error_path` (and `encode_error_kind`, `encode_error_path`)
also check what the error reports.
