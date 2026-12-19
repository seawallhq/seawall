//! The form of `helper/SHA256SUMS` and `helper/SHA256SUMS.previous`, and the SHA-256 form that
//! the helper's `helper_checksum` prints.
//!
//! docs/designs/check_library.md, "The Rust helper", gives the files: `SHA256SUMS` has exactly
//! two lines in `sha256sum` form, `seawall-helper-x86_64` first and then
//! `seawall-helper-aarch64`. `SHA256SUMS.previous` has the same two lines, or no line before the
//! first release.

use std::collections::BTreeMap;
use std::fmt;

use sha2::{Digest, Sha256};

/// An architecture that the helper is built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Arch {
    /// `x86_64`
    X86_64,
    /// `aarch64`
    Aarch64,
}

impl Arch {
    /// Every architecture, in the order of the lines of a sums file.
    pub const ALL: [Self; 2] = [Self::X86_64, Self::Aarch64];

    /// The name of the architecture, as in the file name `seawall-helper-<name>`.
    pub fn name(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    /// The file name of the helper binary for this architecture.
    pub fn file_name(self) -> &'static str {
        match self {
            Self::X86_64 => "seawall-helper-x86_64",
            Self::Aarch64 => "seawall-helper-aarch64",
        }
    }
}

/// The checksums of the current helper and of the helper of the previous release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperSums {
    /// The lines of `helper/SHA256SUMS`: both architectures.
    pub current: BTreeMap<Arch, [u8; 32]>,
    /// The lines of `helper/SHA256SUMS.previous`: both architectures, or none.
    pub previous: BTreeMap<Arch, [u8; 32]>,
}

/// Which line a checksum matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SumMatch {
    /// A line of the current helper.
    Current(Arch),
    /// A line of the previous helper, and no line of the current one.
    Previous(Arch),
    /// No line.
    Unknown,
}

/// The file of a refused line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SumsFile {
    /// `helper/SHA256SUMS`
    Current,
    /// `helper/SHA256SUMS.previous`
    Previous,
}

impl SumsFile {
    fn name(self) -> &'static str {
        match self {
            Self::Current => "SHA256SUMS",
            Self::Previous => "SHA256SUMS.previous",
        }
    }
}

/// Why a line of a sums file was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SumsReason {
    /// The file does not end in a line feed.
    NoFinalNewline,
    /// The line is not `<64 lower-case hex>  seawall-helper-<x86_64 or aarch64>`.
    BadForm,
    /// The line names an architecture that comes later in the order.
    OutOfOrder,
    /// The line names an architecture that an earlier line of the file names.
    Repeated,
    /// The file ends before this line, which it needs.
    MissingLine,
    /// The file has a line after the two of both architectures.
    ExtraLine,
}

/// A refused sums file: the file, the line number from 1 and the reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SumsError {
    /// The file.
    pub file: SumsFile,
    /// The line number, from 1.
    pub line: usize,
    /// Why the line was refused.
    pub reason: SumsReason,
}

impl fmt::Display for SumsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self.reason {
            SumsReason::NoFinalNewline => "the file does not end in a line feed",
            SumsReason::BadForm => "the line is not <64 lower-case hex>  seawall-helper-<arch>",
            SumsReason::OutOfOrder => "the line is out of order: x86_64 comes before aarch64",
            SumsReason::Repeated => "the architecture is repeated",
            SumsReason::MissingLine => "the line is missing",
            SumsReason::ExtraLine => "the file has more than two lines",
        };
        write!(f, "{} line {}: {reason}", self.file.name(), self.line)
    }
}

impl std::error::Error for SumsError {}

impl HelperSums {
    /// Parses the text of `helper/SHA256SUMS` and of `helper/SHA256SUMS.previous`. `current`
    /// must have both lines. `previous` can be empty.
    pub fn parse(current: &str, previous: &str) -> Result<HelperSums, SumsError> {
        Ok(HelperSums {
            current: parse_file(current, SumsFile::Current)?,
            previous: parse_file(previous, SumsFile::Previous)?,
        })
    }

    /// The line that the checksum matches: 64 lower-case hexadecimal digits. A current line wins
    /// over a previous one, and a checksum of another form is `Unknown`.
    pub fn matches(&self, hex: &str) -> SumMatch {
        let Some(sum) = decode_hex(hex.as_bytes()) else {
            return SumMatch::Unknown;
        };
        let find = |lines: &BTreeMap<Arch, [u8; 32]>| {
            Arch::ALL
                .into_iter()
                .find(|arch| lines.get(arch) == Some(&sum))
        };
        if let Some(arch) = find(&self.current) {
            SumMatch::Current(arch)
        } else if let Some(arch) = find(&self.previous) {
            SumMatch::Previous(arch)
        } else {
            SumMatch::Unknown
        }
    }
}

/// The SHA-256 of the bytes, as 64 lower-case hexadecimal digits.
pub fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest.iter() {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Parses one sums file. An empty `previous` has no line.
fn parse_file(text: &str, file: SumsFile) -> Result<BTreeMap<Arch, [u8; 32]>, SumsError> {
    let error = |line, reason| SumsError { file, line, reason };
    let mut lines_out = BTreeMap::new();
    if text.is_empty() && file == SumsFile::Previous {
        return Ok(lines_out);
    }
    let Some(body) = text.strip_suffix('\n') else {
        let line = text.split('\n').count();
        return Err(error(
            line,
            if text.is_empty() {
                SumsReason::MissingLine
            } else {
                SumsReason::NoFinalNewline
            },
        ));
    };
    let lines: Vec<&str> = body.split('\n').collect();
    for (i, line) in lines.iter().enumerate() {
        let number = i + 1;
        let Some(&expected) = Arch::ALL.get(i) else {
            return Err(error(number, SumsReason::ExtraLine));
        };
        let (sum, arch) = parse_line(line).ok_or(error(number, SumsReason::BadForm))?;
        if arch != expected {
            let reason = if lines_out.contains_key(&arch) {
                SumsReason::Repeated
            } else {
                SumsReason::OutOfOrder
            };
            return Err(error(number, reason));
        }
        lines_out.insert(arch, sum);
    }
    if lines.len() < Arch::ALL.len() {
        return Err(error(lines.len() + 1, SumsReason::MissingLine));
    }
    Ok(lines_out)
}

/// One line: `<64 lower-case hex>  seawall-helper-<arch>`.
fn parse_line(line: &str) -> Option<([u8; 32], Arch)> {
    let b = line.as_bytes();
    if b.len() < 66 || &b[64..66] != b"  " {
        return None;
    }
    let sum = decode_hex(&b[..64])?;
    let name = &b[66..];
    let arch = Arch::ALL
        .into_iter()
        .find(|arch| arch.file_name().as_bytes() == name)?;
    Some((sum, arch))
}

/// 64 lower-case hexadecimal digits as 32 bytes.
fn decode_hex(hex: &[u8]) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut sum = [0u8; 32];
    for (byte, pair) in sum.iter_mut().zip(hex.as_chunks::<2>().0) {
        *byte = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(sum)
}
