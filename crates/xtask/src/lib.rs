//! The part of the build tool that other crates of the workspace share: the inputs of the static
//! helper, their digest, and whether `helper/SHA256SUMS` belongs to them.
//!
//! The build script of `crates/gateway` uses it to refuse old sums. `crates/protocol` cannot hold
//! it, because the helper links that crate.
//!
//! `check_plan`, `range_plan` and `range_digest` are here and not in the program, so that their tests share the reader
//! of Rust files with the tests of `inputs`.

#![forbid(unsafe_code)]

pub mod check_plan;
pub mod inputs;
pub mod programs;
pub mod range_digest;
pub mod range_plan;

use sha2::{Digest, Sha256};

/// The SHA-256 of some bytes in lower-case hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Some bytes in lower-case hex.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing to a String cannot fail.
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_in_lower_case_hex() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
