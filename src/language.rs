//! Target languages.

/// A target language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Language {
    C,
    Cpp,
    Rust,
    Zig,
    CSharp,
    Python,
    Go,
    Pascal,
    TypeScript,
    Lua,
    Java,
    Swift,
    Fortran,
    Ada,
    Cobol,
}

impl Language {
    pub const ALL: [Language; 15] = [
        Language::C,
        Language::Cpp,
        Language::Rust,
        Language::Zig,
        Language::CSharp,
        Language::Python,
        Language::Go,
        Language::Pascal,
        Language::TypeScript,
        Language::Lua,
        Language::Java,
        Language::Swift,
        Language::Fortran,
        Language::Ada,
        Language::Cobol,
    ];

    pub fn from_name(name: &str) -> Option<Language> {
        Some(match name.to_ascii_lowercase().as_str() {
            "c" => Language::C,
            "cpp" | "c++" | "cxx" | "hpp" => Language::Cpp,
            "rust" | "rs" => Language::Rust,
            "zig" => Language::Zig,
            "net" | "csharp" | "cs" | "c#" => Language::CSharp,
            "python" | "py" => Language::Python,
            "go" | "golang" => Language::Go,
            "pascal" | "pas" | "delphi" | "fpc" => Language::Pascal,
            "typescript" | "ts" => Language::TypeScript,
            "lua" => Language::Lua,
            "java" | "jvm" => Language::Java,
            "swift" => Language::Swift,
            "fortran" | "f90" => Language::Fortran,
            "ada" | "gnat" => Language::Ada,
            "cobol" | "cob" => Language::Cobol,
            _ => return None,
        })
    }

    pub fn name(&self) -> &'static str {
        match self {
            Language::C => "c",
            Language::Cpp => "cpp",
            Language::Rust => "rust",
            Language::Zig => "zig",
            Language::CSharp => "csharp",
            Language::Python => "python",
            Language::Go => "go",
            Language::Pascal => "pascal",
            Language::TypeScript => "typescript",
            Language::Lua => "lua",
            Language::Java => "java",
            Language::Swift => "swift",
            Language::Fortran => "fortran",
            Language::Ada => "ada",
            Language::Cobol => "cobol",
        }
    }

    /// File extension of the generated source.
    pub fn extension(&self) -> &'static str {
        match self {
            Language::C => "h",
            Language::Cpp => "hpp",
            Language::Rust => "rs",
            Language::Zig => "zig",
            Language::CSharp => "cs",
            Language::Python => "py",
            Language::Go => "go",
            Language::Pascal => "pas",
            Language::TypeScript => "ts",
            Language::Lua => "lua",
            Language::Java => "java",
            Language::Swift => "swift",
            Language::Fortran => "f90",
            Language::Ada => "ada",
            Language::Cobol => "cob",
        }
    }

    /// Name of the generated file for package `package`: Java files are
    /// named after their class (`Packets.java`).
    pub fn file_name(&self, package: &str) -> String {
        match self {
            Language::Java => format!("{}.java", crate::generators::common::pascal_case(package)),
            _ => format!("{}.{}", package, self.extension()),
        }
    }
}
