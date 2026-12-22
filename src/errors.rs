use std::fmt;

use ariadne::{Color, Label, Report, ReportKind, Source};
use pest::error::{Error, ErrorVariant, InputLocation, LineColLocation};

use crate::ast::Span;
use crate::parser::Rule;
use crate::sources::SourceMap;

/// A semantic problem found after parsing (unknown field, misaligned type, ...).
#[derive(Debug, Clone, PartialEq)]
pub struct Diagnostic {
    pub message: String,
    pub span: Span,
    pub note: Option<String>,
}

impl Diagnostic {
    pub fn new(message: impl Into<String>, span: Span) -> Self {
        Diagnostic { message: message.into(), span, note: None }
    }

    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }
}

#[derive(Debug)]
pub enum CompileError {
    Parse(Box<Error<Rule>>),
    Semantic(Vec<Diagnostic>),
    /// The main file could not be read.
    Load(String),
}

/// A pest error as a diagnostic, in a file starting at `base`.
pub fn parse_diagnostic(e: &Error<Rule>, base: usize) -> Diagnostic {
    let range = span_range(e);
    Diagnostic::new(parse_message(e), Span { start: base + range.start, end: base + range.end })
}

fn parse_message(e: &Error<Rule>) -> String {
    let (LineColLocation::Pos((_, column)) | LineColLocation::Span((_, column), _)) = e.line_col;
    if e.line().chars().skip(column - 1).take(2).eq("/*".chars()) {
        return "this comment has no closing `*/`".into();
    }
    match &e.variant {
        ErrorVariant::ParsingError { positives, .. } if !positives.is_empty() => expected(positives),
        ErrorVariant::CustomError { message } => message.clone(),
        _ => "parse error".to_string(),
    }
}

/// An error from [`compile_file`](crate::compile_file), with the files read.
pub struct FileError {
    pub error: CompileError,
    pub sources: SourceMap,
}

impl FileError {
    /// Render with source snippets from whichever file each error is in.
    pub fn render(&self) -> String {
        self.error.render_sources(&self.sources)
    }
}

impl fmt::Debug for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.error)
    }
}

impl fmt::Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.error)
    }
}

impl std::error::Error for FileError {}

impl From<Error<Rule>> for CompileError {
    fn from(e: Error<Rule>) -> Self {
        CompileError::Parse(Box::new(e))
    }
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompileError::Parse(e) => {
                let (line, column) = match e.line_col {
                    LineColLocation::Pos(at) | LineColLocation::Span(at, _) => at,
                };
                write!(f, "error: {} (line {}, column {})", parse_message(e), line, column)
            }
            CompileError::Load(m) => write!(f, "{}", m),
            CompileError::Semantic(diags) => {
                for (i, d) in diags.iter().enumerate() {
                    if i > 0 {
                        writeln!(f)?;
                    }
                    write!(f, "error: {}", d.message)?;
                    if let Some(note) = &d.note {
                        write!(f, " ({})", note)?;
                    }
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for CompileError {}

impl CompileError {
    /// Render the error with source snippets (ariadne), suitable for a terminal.
    pub fn render(&self, src_name: &str, src: &str) -> String {
        self.render_sources(&SourceMap::single(src_name, src))
    }

    /// Render with snippets from the file of each error.
    pub fn render_sources(&self, sources: &SourceMap) -> String {
        let mut out = Vec::<u8>::new();
        match self {
            CompileError::Load(m) => return format!("error: {}\n", m),
            CompileError::Parse(e) => {
                let Some(file) = sources.files.first() else { return format!("{}\n", e) };
                let name = file.name.as_str();
                let range = span_range(e);
                let _ = Report::build(ReportKind::Error, name, range.start)
                    .with_message("Parse error")
                    .with_label(Label::new((name, range)).with_message(parse_message(e)).with_color(Color::Red))
                    .finish()
                    .write((name, Source::from(file.text.as_str())), &mut out);
            }
            CompileError::Semantic(diags) => {
                for d in diags {
                    let Some(file) = sources.locate(d.span.start) else { continue };
                    let (name, src) = (file.name.as_str(), file.text.as_str());
                    let start = d.span.start - file.base;
                    let end = (d.span.end.saturating_sub(file.base)).max(start + 1).min(src.len().max(1));
                    let mut report = Report::build(ReportKind::Error, name, start)
                        .with_message(&d.message)
                        .with_label(Label::new((name, start..end)).with_message(&d.message).with_color(Color::Red));
                    if let Some(note) = &d.note {
                        report = report.with_note(note);
                    }
                    let _ = report.finish().write((name, Source::from(src)), &mut out);
                }
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }
}

fn span_range(e: &Error<Rule>) -> std::ops::Range<usize> {
    match &e.location {
        InputLocation::Pos(p) => *p..(p.saturating_add(1)),
        InputLocation::Span((s, e)) => *s..*e,
    }
}

/// A grammar rule as the user would write it. Operators and the parts of
/// expressions share a name, so a message lists them once.
fn friendly(r: Rule) -> String {
    let token = match r {
        Rule::lbracket | Rule::value_set => "{",
        Rule::rbracket => "}",
        Rule::larray => "[",
        Rule::rarray => "]",
        Rule::lparen => "(",
        Rule::rparen => ")",
        Rule::comma => ",",
        Rule::colon => ":",
        Rule::dot => ".",
        Rule::dotdot => "..",
        Rule::assign | Rule::derivation => "=",
        Rule::fat_arrow => "=>",
        Rule::default_arm => "_",
        Rule::alignment | Rule::align_directive => "align",
        Rule::window => "size",
        Rule::version_range => "@version",
        Rule::version_directive => "version",
        Rule::wordsize_directive => "wordsize",
        Rule::import_decl => "import",
        Rule::category_tag => ":",
        Rule::scale_clause => "scale",
        Rule::until_clause => "until",
        Rule::term_clause => "term",
        Rule::at_clause => "at",
        Rule::array_specifier => "[",
        Rule::plus
        | Rule::minus
        | Rule::mult
        | Rule::div
        | Rule::pw
        | Rule::modulo
        | Rule::shl
        | Rule::shr
        | Rule::band
        | Rule::bor
        | Rule::gt
        | Rule::gte
        | Rule::lt
        | Rule::lte
        | Rule::eq
        | Rule::neq
        | Rule::and_kw
        | Rule::or_kw
        | Rule::xor_kw => return "an operator".into(),
        Rule::expr
        | Rule::arm_value
        | Rule::bool_or
        | Rule::bool_and
        | Rule::bool_not
        | Rule::cmp
        | Rule::bit_or
        | Rule::bit_xor
        | Rule::bit_and
        | Rule::shift
        | Rule::sum
        | Rule::product
        | Rule::unary
        | Rule::power
        | Rule::primary
        | Rule::not_kw
        | Rule::bnot
        | Rule::literal
        | Rule::accessor
        | Rule::inner_expr
        | Rule::function_call
        | Rule::guard_expression => return "an expression".into(),
        Rule::identifier => return "a name".into(),
        Rule::category_name => return "a category name".into(),
        Rule::field_type | Rule::type_name | Rule::packet_ref => return "a type".into(),
        Rule::bit_type => return "a bit type such as u3".into(),
        Rule::text_encoding => return "a text encoding".into(),
        Rule::endianness => return "`le` or `be`".into(),
        Rule::bit_order => return "`msb` or `lsb`".into(),
        Rule::constraint => return "a check (`== value`, `in lo..hi` or `in {a, b}`)".into(),
        Rule::numeric_constant | Rule::signed_number | Rule::version_bound => return "a number".into(),
        Rule::string => return "a string".into(),
        Rule::bool_bit => "bool",
        Rule::packet | Rule::packets | Rule::family_member => return "a packet declaration".into(),
        Rule::const_decl => return "a `const` declaration".into(),
        Rule::family_decl => return "a `switch` family".into(),
        Rule::dissector_decl => return "a `dissector` declaration".into(),
        Rule::rule | Rule::rule_list | Rule::declaration => return "a field declaration".into(),
        Rule::bitfield_member => return "a bitfield member such as `flag u1`".into(),
        Rule::switch_arm => return "an arm such as `1 => name Type`".into(),
        Rule::const_member => return "a constant such as `name = 1`".into(),
        Rule::EOI => return "end of input".into(),
        // `lenient_kw` is the keyword `lenient`.
        other => {
            let name = format!("{:?}", other);
            return match name.strip_suffix("_kw") {
                Some(kw) => format!("`{}`", kw),
                None => name.replace('_', " "),
            };
        }
    };
    format!("`{}`", token)
}

/// What could have come next, each named once.
fn expected(rules: &[Rule]) -> String {
    let mut names: Vec<String> = Vec::new();
    for r in rules {
        let name = friendly(*r);
        if !names.contains(&name) {
            names.push(name);
        }
    }
    match names.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("expected {} or {}", rest.join(", "), last),
        _ => format!("expected {}", names.concat()),
    }
}
