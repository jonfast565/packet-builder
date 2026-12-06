//! Generates a parser for every spec in tests/specs in every target language,
//! builds it with the language's own toolchain and runs the test vectors.
//! Languages whose toolchain is not installed are skipped (set
//! PB_REQUIRE_ALL=1 to make that an error).

mod harness;

#[test]
fn rust_parsers_work() {
    harness::run_target(&harness::rust::RustTarget);
}

#[test]
fn c_parsers_work() {
    harness::run_target(&harness::c::CTarget);
}

#[test]
fn cpp_parsers_work() {
    harness::run_target(&harness::cpp::CppTarget);
}

#[test]
fn go_parsers_work() {
    harness::run_target(&harness::go::GoTarget);
}

#[test]
fn python_parsers_work() {
    harness::run_target(&harness::python::PythonTarget);
}

#[test]
fn csharp_parsers_work() {
    harness::run_target(&harness::csharp::CSharpTarget);
}

#[test]
fn pascal_parsers_work() {
    harness::run_target(&harness::pascal::PascalTarget);
}

#[test]
fn fortran_parsers_work() {
    harness::run_target(&harness::fortran::FortranTarget);
}

#[test]
fn ada_parsers_work() {
    harness::run_target(&harness::ada::AdaTarget);
}

#[test]
fn zig_parsers_work() {
    harness::run_target(&harness::zig::ZigTarget);
}

#[test]
fn typescript_parsers_work() {
    harness::run_target(&harness::typescript::TypeScriptTarget);
}

#[test]
fn lua_parsers_work() {
    harness::run_target(&harness::lua::LuaTarget);
}

#[test]
fn java_parsers_work() {
    harness::run_target(&harness::java::JavaTarget);
}

#[test]
fn swift_parsers_work() {
    harness::run_target(&harness::swift::SwiftTarget);
}

#[test]
fn cobol_parsers_work() {
    harness::run_target(&harness::cobol::CobolTarget);
}

#[test]
fn interpreter_works() {
    harness::run_target(&harness::interp::InterpTarget);
}
