//! The data files that are built into the programs.
//!
//! The files live in `checks-library/providers/`. Each is UTF-8 text with one entry per line, a
//! line feed after each line, no blank line and no comment (docs/designs/domain_assessment.md,
//! "Host classes and the provider list").

use std::fmt;
use std::net::IpAddr;

use sha2::{Digest, Sha256};

use crate::lookup::valid_name;
use crate::net::Policy;

/// The logical name of the root hints: the file's path under `checks-library/`.
pub const ROOT_HINTS_NAME: &str = "providers/root-hints.txt";

/// The text of the built-in root hints.
pub const ROOT_HINTS: &str = include_str!("../../../checks-library/providers/root-hints.txt");

/// One address of one root server.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RootHint {
    pub name: String,
    pub address: IpAddr,
}

/// Why a data file was refused: the line, counted from 1, and what is wrong with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataError {
    pub line: usize,
    pub problem: &'static str,
}

impl fmt::Display for DataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.problem)
    }
}

impl std::error::Error for DataError {}

/// Parses root hints: lines `<name> <address>`, sorted by name, then IPv4 before IPv6, then by
/// address. Each address is in canonical form and one that the standard policy allows.
pub fn parse_root_hints(text: &str) -> Result<Vec<RootHint>, DataError> {
    let mut hints: Vec<RootHint> = Vec::new();
    for (index, line) in text.split_inclusive('\n').enumerate() {
        let refuse = |problem| DataError {
            line: index + 1,
            problem,
        };
        let line = line
            .strip_suffix('\n')
            .ok_or(refuse("no line feed at the end"))?;
        let (name, word) = line
            .split_once(' ')
            .ok_or(refuse("not a name, one space and an address"))?;
        if !valid_name(name) {
            return Err(refuse("not a lower-case DNS name"));
        }
        let address: IpAddr = word.parse().map_err(|_| refuse("not an address"))?;
        if address.to_string() != word {
            return Err(refuse("the address is not in its canonical form"));
        }
        if !Policy::standard().allows(address) {
            return Err(refuse("the address is reserved"));
        }
        let hint = RootHint {
            name: name.to_owned(),
            address,
        };
        if hints.last().is_some_and(|last| *last >= hint) {
            return Err(refuse("not sorted, or a duplicate"));
        }
        hints.push(hint);
    }
    if hints.is_empty() {
        return Err(DataError {
            line: 1,
            problem: "the file is empty",
        });
    }
    Ok(hints)
}

/// The built-in root hints. A test checks that they parse.
pub fn root_hints() -> Result<Vec<RootHint>, DataError> {
    parse_root_hints(ROOT_HINTS)
}

/// The SHA-256 of data files, in lower-case hex, so two programs can tell whether they use the same
/// data. `files` holds the logical name and the bytes of each file, in any order. The hash covers
/// the files in the order of their names, each as its name, a line feed, its length in bytes, a
/// line feed and its bytes.
pub fn data_sha256(files: &[(&str, &[u8])]) -> String {
    let mut files = files.to_vec();
    files.sort_unstable();
    let mut hash = Sha256::new();
    for (name, bytes) in files {
        hash.update(format!("{name}\n{}\n", bytes.len()));
        hash.update(bytes);
    }
    let digest = hash.finalize();
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn the_built_in_hints_hold_both_addresses_of_13_servers() {
        let hints = root_hints().expect("the built-in file");
        assert_eq!(hints.len(), 26);
        for ipv4 in [true, false] {
            let names: BTreeSet<&str> = hints
                .iter()
                .filter(|hint| hint.address.is_ipv4() == ipv4)
                .map(|hint| hint.name.as_str())
                .collect();
            let expected: BTreeSet<String> = ('a'..='m')
                .map(|letter| format!("{letter}.root-servers.net"))
                .collect();
            assert!(
                names
                    .iter()
                    .copied()
                    .eq(expected.iter().map(String::as_str))
            );
        }
    }

    #[test]
    fn each_other_form_is_refused() {
        let good = "a.example 8.8.8.8\na.example 2001:4860::1\nb.example 8.8.4.4\n";
        assert_eq!(parse_root_hints(good).expect("good").len(), 3);
        for (text, line, problem) in [
            ("", 1, "the file is empty"),
            ("a.example 8.8.8.8", 1, "no line feed at the end"),
            (
                "a.example 8.8.8.8\n\n",
                2,
                "not a name, one space and an address",
            ),
            ("a.example\n", 1, "not a name, one space and an address"),
            ("# a comment\n", 1, "not a lower-case DNS name"),
            ("A.example 8.8.8.8\n", 1, "not a lower-case DNS name"),
            ("a.example. 8.8.8.8\n", 1, "not a lower-case DNS name"),
            (" 8.8.8.8\n", 1, "not a lower-case DNS name"),
            ("a.example  8.8.8.8\n", 1, "not an address"),
            ("a.example 8.8.8.8 \n", 1, "not an address"),
            ("a.example 8.8.8.8\r\n", 1, "not an address"),
            (
                "a.example 2001:4860:0::1\n",
                1,
                "the address is not in its canonical form",
            ),
            ("a.example 127.0.0.1\n", 1, "the address is reserved"),
            (
                "a.example 8.8.8.8\na.example 8.8.8.8\n",
                2,
                "not sorted, or a duplicate",
            ),
            (
                "b.example 8.8.8.8\na.example 8.8.8.8\n",
                2,
                "not sorted, or a duplicate",
            ),
            (
                "a.example 2001:4860::1\na.example 8.8.8.8\n",
                2,
                "not sorted, or a duplicate",
            ),
        ] {
            let error = parse_root_hints(text).expect_err(text);
            assert_eq!(error, DataError { line, problem }, "{text:?}");
        }
    }

    #[test]
    fn the_hash_covers_names_lengths_and_bytes_in_the_order_of_the_names() {
        // printf 'a.txt\n3\none' and 'b/c.txt\n0\n', one after the other, through sha256sum.
        let expected = "21b5b8eeecfee4162e89aa26becec37ae116edcf533313052b5fb677e23df131";
        let (a, b) = (("a.txt", &b"one"[..]), ("b/c.txt", &b""[..]));
        assert_eq!(data_sha256(&[a, b]), expected);
        assert_eq!(data_sha256(&[b, a]), expected);
        assert_ne!(data_sha256(&[a]), expected);
    }
}
