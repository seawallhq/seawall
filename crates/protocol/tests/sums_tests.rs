//! The form of the sums files, `HelperSums::matches` and `sha256_hex`.

use protocol::sums::{Arch, HelperSums, SumMatch, SumsError, SumsFile, SumsReason, sha256_hex};

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const C: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const D: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

fn file(x86: &str, arm: &str) -> String {
    format!("{x86}  seawall-helper-x86_64\n{arm}  seawall-helper-aarch64\n")
}

fn bytes(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn refused(current: &str, previous: &str) -> SumsError {
    HelperSums::parse(current, previous).expect_err("parsed")
}

fn error(file: SumsFile, line: usize, reason: SumsReason) -> SumsError {
    SumsError { file, line, reason }
}

#[test]
fn parses_both_files() {
    let sums = HelperSums::parse(&file(A, B), &file(C, D)).unwrap();
    assert_eq!(sums.current.len(), 2);
    assert_eq!(sums.current[&Arch::X86_64], bytes(A));
    assert_eq!(sums.current[&Arch::Aarch64], bytes(B));
    assert_eq!(sums.previous[&Arch::X86_64], bytes(C));
    assert_eq!(sums.previous[&Arch::Aarch64], bytes(D));
}

#[test]
fn parses_an_empty_previous() {
    let sums = HelperSums::parse(&file(A, B), "").unwrap();
    assert_eq!(sums.current.len(), 2);
    assert!(sums.previous.is_empty());
}

#[test]
fn refused_current_files() {
    use SumsFile::Current;
    use SumsReason::*;
    let x86 = |hex: &str| format!("{hex}  seawall-helper-x86_64\n");
    let arm = |hex: &str| format!("{hex}  seawall-helper-aarch64\n");
    let upper = A.to_uppercase();
    let cases: Vec<(String, SumsError)> = vec![
        (String::new(), error(Current, 1, MissingLine)),
        (x86(A), error(Current, 2, MissingLine)),
        (arm(B), error(Current, 1, OutOfOrder)),
        (
            format!("{}{}", arm(B), x86(A)),
            error(Current, 1, OutOfOrder),
        ),
        (format!("{}{}", x86(A), x86(B)), error(Current, 2, Repeated)),
        (
            format!("{}{}", x86(A), arm(B)).trim_end().to_string(),
            error(Current, 2, NoFinalNewline),
        ),
        (
            format!("{}\n{}", x86(A), arm(B)),
            error(Current, 2, BadForm),
        ),
        (
            format!("\n{}{}", x86(A), arm(B)),
            error(Current, 1, BadForm),
        ),
        (file(&upper, B), error(Current, 1, BadForm)),
        (file(&A[..63], B), error(Current, 1, BadForm)),
        (
            format!("{A} seawall-helper-x86_64\n{}", arm(B)),
            error(Current, 1, BadForm),
        ),
        (
            format!("{A}\tseawall-helper-x86_64\n{}", arm(B)),
            error(Current, 1, BadForm),
        ),
        (
            format!("{A}  seawall-helper-riscv64\n{}", arm(B)),
            error(Current, 1, BadForm),
        ),
        (
            format!("{A}  seawall-helper-x86_64 x\n{}", arm(B)),
            error(Current, 1, BadForm),
        ),
        (
            format!("{}{B}  seawall-helper-aarch64 \n", x86(A)),
            error(Current, 2, BadForm),
        ),
        (
            format!("{}{}{}", x86(A), arm(B), arm(B)),
            error(Current, 3, ExtraLine),
        ),
    ];
    for (current, expected) in cases {
        assert_eq!(refused(&current, ""), expected, "{current:?}");
    }
}

#[test]
fn refused_previous_files() {
    use SumsFile::Previous;
    use SumsReason::*;
    let current = file(A, B);
    let cases: Vec<(String, SumsError)> = vec![
        (
            format!("{C}  seawall-helper-x86_64\n"),
            error(Previous, 2, MissingLine),
        ),
        (
            format!("{D}  seawall-helper-aarch64\n"),
            error(Previous, 1, OutOfOrder),
        ),
        ("\n".to_string(), error(Previous, 1, BadForm)),
        (
            file(C, D).trim_end().to_string(),
            error(Previous, 2, NoFinalNewline),
        ),
        (
            format!("{C}  seawall-helper-x86_64\n{D}  seawall-helper-x86_64\n"),
            error(Previous, 2, Repeated),
        ),
    ];
    for (previous, expected) in cases {
        assert_eq!(refused(&current, &previous), expected, "{previous:?}");
    }
}

#[test]
fn errors_name_the_file_and_the_line() {
    assert_eq!(
        error(SumsFile::Previous, 2, SumsReason::MissingLine).to_string(),
        "SHA256SUMS.previous line 2: the line is missing"
    );
}

#[test]
fn matches() {
    let sums = HelperSums::parse(&file(A, B), &file(C, D)).unwrap();
    assert_eq!(sums.matches(A), SumMatch::Current(Arch::X86_64));
    assert_eq!(sums.matches(B), SumMatch::Current(Arch::Aarch64));
    assert_eq!(sums.matches(C), SumMatch::Previous(Arch::X86_64));
    assert_eq!(sums.matches(D), SumMatch::Previous(Arch::Aarch64));
    assert_eq!(sums.matches(&"c".repeat(64)), SumMatch::Unknown);
    assert_eq!(sums.matches(&A.to_uppercase()), SumMatch::Unknown);
    assert_eq!(sums.matches(&A[..63]), SumMatch::Unknown);
    assert_eq!(sums.matches(""), SumMatch::Unknown);

    let both = HelperSums::parse(&file(A, B), &file(C, A)).unwrap();
    assert_eq!(both.matches(A), SumMatch::Current(Arch::X86_64));

    let no_previous = HelperSums::parse(&file(A, B), "").unwrap();
    assert_eq!(no_previous.matches(C), SumMatch::Unknown);
}

#[test]
fn sha256_hex_of_abc() {
    // FIPS 180-2, appendix B.1.
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let sums = HelperSums::parse(&file(&sha256_hex(b"abc"), B), "").unwrap();
    assert_eq!(
        sums.matches(&sha256_hex(b"abc")),
        SumMatch::Current(Arch::X86_64)
    );
}
