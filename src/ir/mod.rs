//! Semantic analysis: turns the parsed packet list into a validated,
//! language-independent layout that every code generator consumes.
//!
//! - [`model`] — the validated packet model (packets, members, unions).
//! - [`wire`] — how fields travel on the wire (codecs, counts, steps).
//! - [`expr`] — type-checked expressions.
//! - `analysis` — builds the model from the parse tree. It resolves packet
//!   references and rejects cycles, tracks the bit offset of every field so
//!   that byte-oriented types are only used where they are byte aligned,
//!   type-checks expressions and decides when each calculated field can be
//!   evaluated while decoding.
//! - [`layout`] — the field-by-field layout report.
//! - `show_expr` — expressions as description text (`Packet::show`), for reports.
//! - [`frame`] — a packet's size from its header (stream framing).
//! - [`views`] — per-member views for random access (`generate --access`).
//! - [`interp`] — a reference interpreter that decodes and encodes with a
//!   module directly.

mod analysis;
pub mod expr;
pub mod frame;
pub mod interp;
pub mod layout;
pub mod model;
pub mod setters;
mod show_expr;
mod subset;
pub mod views;
pub mod wire;

pub use analysis::analyze;
pub use expr::*;
pub use layout::LayoutRow;
pub use model::*;
