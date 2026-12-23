//! The data files that are built into the programs.
//!
//! The files live in `checks-library/providers/`, and `seawall-data providers` writes them. Each is
//! UTF-8 text with one entry per line, a line feed after each line, no blank line and no comment.
//! The two registry tables are JSON, as IANA publishes them (docs/designs/domain_assessment.md,
//! "Host classes and the provider list").

use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;

use ipnet::IpNet;
use protocol::plan_block::parse_utc;
use serde::de::Error;
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};

use crate::lookup::valid_name;
use crate::net::Policy;

/// The logical name of the root hints: the file's path under `checks-library/`.
pub const ROOT_HINTS_NAME: &str = "providers/root-hints.txt";

/// The text of the built-in root hints.
pub const ROOT_HINTS: &str = include_str!("../../../checks-library/providers/root-hints.txt");

macro_rules! provider_files {
    ($($(#[$doc:meta])* $name:ident, $text:ident = $file:literal;)*) => {$(
        $(#[$doc])*
        pub const $text: &str =
            include_str!(concat!("../../../checks-library/providers/", $file));
        #[doc = concat!("The logical name of `", $file, "`.")]
        pub const $name: &str = concat!("providers/", $file);
    )*};
}

provider_files! {
    /// The text of the built-in provider ranges.
    RANGES_NAME, RANGES = "ranges.txt";
    /// The text of the built-in provider suffixes, which is kept by hand.
    CNAME_SUFFIXES_NAME, CNAME_SUFFIXES = "cname-suffixes.txt";
    /// The text of the built-in registry table for IPv4.
    RDAP_IPV4_NAME, RDAP_IPV4 = "rdap-ipv4.json";
    /// The text of the built-in registry table for IPv6.
    RDAP_IPV6_NAME, RDAP_IPV6 = "rdap-ipv6.json";
    /// The text of the day on which the built-in list was downloaded.
    DATE_NAME, DATE = "date";
}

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

/// Reads one entry per line. `parse` gives the entry of a line or what is wrong with it, and
/// `before` says whether an entry comes before the next one.
fn entries<T>(
    text: &str,
    parse: impl Fn(&str) -> Result<T, &'static str>,
    before: impl Fn(&T, &T) -> bool,
) -> Result<Vec<T>, DataError> {
    let mut entries: Vec<T> = Vec::new();
    for (index, line) in text.split_inclusive('\n').enumerate() {
        let refuse = |problem| DataError {
            line: index + 1,
            problem,
        };
        let line = line
            .strip_suffix('\n')
            .ok_or(refuse("no line feed at the end"))?;
        let entry = parse(line).map_err(refuse)?;
        if entries.last().is_some_and(|last| !before(last, &entry)) {
            return Err(refuse("not sorted, or a duplicate"));
        }
        entries.push(entry);
    }
    if entries.is_empty() {
        return Err(DataError {
            line: 1,
            problem: "the file is empty",
        });
    }
    Ok(entries)
}

/// Parses root hints: lines `<name> <address>`, sorted by name, then IPv4 before IPv6, then by
/// address. Each address is in canonical form and one that the standard policy allows.
pub fn parse_root_hints(text: &str) -> Result<Vec<RootHint>, DataError> {
    let parse = |line: &str| {
        let (name, word) = line
            .split_once(' ')
            .ok_or("not a name, one space and an address")?;
        if !valid_name(name) {
            return Err("not a lower-case DNS name");
        }
        let address: IpAddr = word.parse().map_err(|_| "not an address")?;
        if address.to_string() != word {
            return Err("the address is not in its canonical form");
        }
        if !Policy::standard().allows(address) {
            return Err("the address is reserved");
        }
        Ok(RootHint {
            name: name.to_owned(),
            address,
        })
    };
    entries(text, parse, |last, hint| last < hint)
}

/// The built-in root hints. A test checks that they parse.
pub fn root_hints() -> Result<Vec<RootHint>, DataError> {
    parse_root_hints(ROOT_HINTS)
}

/// A range of a provider.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProviderRange {
    pub range: IpNet,
    pub provider: String,
}

/// A DNS suffix whose names are at a provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderSuffix {
    pub suffix: String,
    pub provider: String,
}

/// The provider list. [`crate::classify`] asks it for the provider of an address or a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Providers {
    pub(crate) ranges: Vec<ProviderRange>,
    pub(crate) suffixes: Vec<ProviderSuffix>,
}

/// A range of a registry, and the base address of the registry's RDAP service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryRange {
    pub range: IpNet,
    /// It starts with `https://` and ends with `/`.
    pub base: String,
}

/// The name of a provider: 1 to 32 characters from `a-z`, `0-9` and `-`.
fn provider_name(word: &str) -> Result<String, &'static str> {
    let known = |byte: u8| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-');
    if (1..=32).contains(&word.len()) && word.bytes().all(known) {
        Ok(word.to_owned())
    } else {
        Err("not a provider name")
    }
}

/// A range in its canonical text form, without host bits.
fn network(word: &str) -> Result<IpNet, &'static str> {
    let range: IpNet = word.parse().map_err(|_| NOT_A_RANGE)?;
    if range.trunc().to_string() != word {
        return Err(NOT_NETWORK_FORM);
    }
    Ok(range)
}

/// Parses `ranges.txt`: lines `<range> <provider>`, sorted by family, address, prefix length and
/// provider. Each range is in network form and overlaps no block that the standard policy refuses.
pub fn parse_ranges(text: &str) -> Result<Vec<ProviderRange>, DataError> {
    let parse = |line: &str| {
        let (word, provider) = line
            .split_once(' ')
            .ok_or("not a range, one space and a provider")?;
        let range = network(word)?;
        if Policy::standard().overlaps_reserved(&range) {
            return Err("the range overlaps a reserved block");
        }
        Ok(ProviderRange {
            range,
            provider: provider_name(provider)?,
        })
    };
    entries(text, parse, |last, range| last < range)
}

/// Parses `cname-suffixes.txt`: lines `<suffix> <provider>`, sorted by suffix, each suffix once.
pub fn parse_suffixes(text: &str) -> Result<Vec<ProviderSuffix>, DataError> {
    let parse = |line: &str| {
        let (suffix, provider) = line
            .split_once(' ')
            .ok_or("not a suffix, one space and a provider")?;
        if !valid_name(suffix) {
            return Err("not a lower-case DNS name");
        }
        Ok(ProviderSuffix {
            suffix: suffix.to_owned(),
            provider: provider_name(provider)?,
        })
    };
    entries(text, parse, |last, next| last.suffix < next.suffix)
}

/// Parses the two files of a provider list.
pub fn parse_providers(ranges: &str, suffixes: &str) -> Result<Providers, DataError> {
    Ok(Providers {
        ranges: parse_ranges(ranges)?,
        suffixes: parse_suffixes(suffixes)?,
    })
}

/// The built-in provider list. A test checks that it parses.
pub fn providers() -> Result<Providers, DataError> {
    parse_providers(RANGES, CNAME_SUFFIXES)
}

/// Parses `date`: one line `YYYY-MM-DD` with a real date.
pub fn parse_date(text: &str) -> Result<&str, DataError> {
    let refuse = |problem| DataError { line: 1, problem };
    let day = text
        .strip_suffix('\n')
        .ok_or(refuse("no line feed at the end"))?;
    match parse_utc(&format!("{day}T00:00:00Z")) {
        Ok(_) => Ok(day),
        Err(_) => Err(refuse("not a date")),
    }
}

/// The address family of a registry table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Ipv4,
    Ipv6,
}

const NOT_JSON: &str = "not JSON, or not in the form of a registry table";
const NOT_A_RANGE: &str = "not a range";
const NOT_NETWORK_FORM: &str = "the range is not in its network form";
const NO_BASE: &str = "a service without an https:// address that ends with /";
const OTHER_VERSION: &str = "the version is not 1.0";

#[derive(Deserialize)]
struct Table {
    #[serde(rename = "version")]
    _version: Version,
    services: Vec<Service>,
}

struct Version;

impl<'de> Deserialize<'de> for Version {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "1.0" => Ok(Version),
            _ => Err(D::Error::custom(OTHER_VERSION)),
        }
    }
}

struct Network(IpNet);

impl<'de> Deserialize<'de> for Network {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let word = String::deserialize(deserializer)?;
        network(&word).map(Network).map_err(D::Error::custom)
    }
}

/// The ranges of a registry, and the address of its service.
type Service = (Vec<Network>, Base);

/// The first `https://` address of a list.
struct Base(String);

impl<'de> Deserialize<'de> for Base {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::<String>::deserialize(deserializer)?
            .into_iter()
            .find(|address| address.starts_with("https://") && address.ends_with('/'))
            .map(Base)
            .ok_or(D::Error::custom(NO_BASE))
    }
}

/// Parses a registry table: the JSON file of IANA that names the RDAP service for each address
/// block. Each range is in network form, of this family and listed once. A range can hold a
/// reserved block, because IANA lists whole blocks. The first `https://` address of a service
/// counts.
pub fn parse_rdap(text: &str, family: Family) -> Result<Vec<RegistryRange>, DataError> {
    let table: Table = serde_json::from_str(text).map_err(|error| {
        // The message of the library can quote the file, so only a known problem goes on.
        let message = error.to_string();
        let known = [NOT_A_RANGE, NOT_NETWORK_FORM, NO_BASE, OTHER_VERSION];
        DataError {
            line: error.line().max(1),
            problem: known
                .into_iter()
                .find(|problem| message.starts_with(problem))
                .unwrap_or(NOT_JSON),
        }
    })?;
    // The last line that holds the range, which is the second one of a duplicate.
    let refuse = |range: IpNet, problem| {
        let word = format!("\"{range}\"");
        let index = text.lines().collect::<Vec<_>>();
        let index = index.iter().rposition(|line| line.contains(&word));
        DataError {
            line: index.unwrap_or(0) + 1,
            problem,
        }
    };
    let mut seen = HashSet::new();
    let mut ranges = Vec::new();
    for (networks, Base(base)) in table.services {
        for Network(range) in networks {
            let own = match range {
                IpNet::V4(_) => Family::Ipv4,
                IpNet::V6(_) => Family::Ipv6,
            };
            if own != family {
                return Err(refuse(range, "a range of the other family"));
            }
            if !seen.insert(range) {
                return Err(refuse(range, "the range is listed twice"));
            }
            ranges.push(RegistryRange {
                range,
                base: base.clone(),
            });
        }
    }
    if ranges.is_empty() {
        return Err(DataError {
            line: 1,
            problem: "the table has no range",
        });
    }
    Ok(ranges)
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

    /// The error of each text, which a parser must refuse.
    fn refused<T: fmt::Debug>(
        parse: impl Fn(&str) -> Result<T, DataError>,
        cases: &[(&str, usize, &'static str)],
    ) {
        for &(text, line, problem) in cases {
            let error = parse(text).expect_err(text);
            assert_eq!(error, DataError { line, problem }, "{text:?}");
        }
    }

    #[test]
    fn the_built_in_list_holds_the_eight_providers() {
        let list = providers().expect("the built-in list");
        let names: BTreeSet<&str> = list
            .ranges
            .iter()
            .map(|entry| entry.provider.as_str())
            .collect();
        let expected = [
            "aws",
            "azure",
            "cloudflare",
            "digitalocean",
            "fastly",
            "github",
            "google-cloud",
            "oracle-cloud",
        ];
        assert_eq!(names, expected.into());
        for ipv4 in [true, false] {
            assert!(
                list.ranges
                    .iter()
                    .any(|entry| entry.range.addr().is_ipv4() == ipv4)
            );
        }
        assert_eq!(list.suffixes.len(), 31);
        parse_date(DATE).expect("the built-in date");
        for (text, family) in [(RDAP_IPV4, Family::Ipv4), (RDAP_IPV6, Family::Ipv6)] {
            let table = parse_rdap(text, family).expect("a built-in table");
            let bases: BTreeSet<&str> = table.iter().map(|entry| entry.base.as_str()).collect();
            assert_eq!(bases.len(), 5, "one for each registry");
        }
    }

    #[test]
    fn each_other_form_of_the_ranges_is_refused() {
        let good = "3.0.0.0/8 a-1\n3.0.0.0/8 b\n3.0.0.0/9 a\n4.0.0.0/8 a\n2600::/16 a\n";
        assert_eq!(parse_ranges(good).expect("good").len(), 5);
        let long = format!("3.0.0.0/8 {}\n", "a".repeat(33));
        assert!(parse_ranges(&long.replacen('a', "", 1)).is_ok());
        let sorted = "not sorted, or a duplicate";
        let reserved = "the range overlaps a reserved block";
        refused(
            parse_ranges,
            &[
                ("", 1, "the file is empty"),
                ("3.0.0.0/8 a", 1, "no line feed at the end"),
                (
                    "3.0.0.0/8 a\n\n",
                    2,
                    "not a range, one space and a provider",
                ),
                ("3.0.0.0/8\n", 1, "not a range, one space and a provider"),
                ("# a comment\n", 1, NOT_A_RANGE),
                ("3.0.0.0 a\n", 1, NOT_A_RANGE),
                ("3.0.0.1/8 a\n", 1, NOT_NETWORK_FORM),
                ("2600:0::/16 a\n", 1, NOT_NETWORK_FORM),
                ("127.0.0.0/8 a\n", 1, reserved),
                ("0.0.0.0/0 a\n", 1, reserved),
                ("fe80::/16 a\n", 1, reserved),
                ("3.0.0.0/8  a\n", 1, "not a provider name"),
                ("3.0.0.0/8 a\r\n", 1, "not a provider name"),
                ("3.0.0.0/8 A\n", 1, "not a provider name"),
                ("3.0.0.0/8 \n", 1, "not a provider name"),
                (&long, 1, "not a provider name"),
                ("3.0.0.0/8 a\n3.0.0.0/8 a\n", 2, sorted),
                ("3.0.0.0/8 b\n3.0.0.0/8 a\n", 2, sorted),
                ("3.0.0.0/9 a\n3.0.0.0/8 a\n", 2, sorted),
                ("2600::/16 a\n3.0.0.0/8 a\n", 2, sorted),
            ],
        );
    }

    #[test]
    fn each_other_form_of_the_suffixes_is_refused() {
        assert_eq!(
            parse_suffixes("a.example b\nb.example a\n").unwrap().len(),
            2
        );
        let sorted = "not sorted, or a duplicate";
        refused(
            parse_suffixes,
            &[
                ("", 1, "the file is empty"),
                ("a.example a", 1, "no line feed at the end"),
                ("a.example\n", 1, "not a suffix, one space and a provider"),
                ("A.example a\n", 1, "not a lower-case DNS name"),
                (".a.example a\n", 1, "not a lower-case DNS name"),
                ("a.example a b\n", 1, "not a provider name"),
                ("b.example a\na.example a\n", 2, sorted),
                // One suffix has one provider.
                ("a.example a\na.example b\n", 2, sorted),
            ],
        );
        let error = parse_providers("3.0.0.0/8 a\n", "a.example\n").expect_err("a bad suffix");
        assert_eq!(error.line, 1);
    }

    #[test]
    fn the_date_is_one_line_with_a_real_day() {
        assert_eq!(parse_date("2028-02-29\n"), Ok("2028-02-29"));
        refused(
            |text| parse_date(text).map(str::to_owned),
            &[
                ("2026-12-23", 1, "no line feed at the end"),
                ("", 1, "no line feed at the end"),
                ("\n", 1, "not a date"),
                ("2026-02-29\n", 1, "not a date"),
                ("2026-12-23 \n", 1, "not a date"),
                ("2026-12-23\n\n", 1, "not a date"),
                ("26-12-23\n", 1, "not a date"),
            ],
        );
    }

    #[test]
    fn a_registry_table_can_hold_a_reserved_block_and_no_other_form() {
        let table =
            |services: &str| format!("{{\"version\": \"1.0\", \"services\": [\n{services}\n]}}");
        let good = table(
            r#"[["192.0.0.0/8", "3.0.0.0/8"], ["http://a.example/", "https://a.example/", "https://b.example/"]]"#,
        );
        let ranges = parse_rdap(&good, Family::Ipv4).expect("good");
        let words: Vec<String> = ranges.iter().map(|entry| entry.range.to_string()).collect();
        assert_eq!(words, ["192.0.0.0/8", "3.0.0.0/8"]);
        assert!(
            ranges
                .iter()
                .all(|entry| entry.base == "https://a.example/")
        );
        let ipv6 = table(r#"[["2001:c00::/23"], ["https://a.example/"]]"#);
        assert_eq!(parse_rdap(&ipv6, Family::Ipv6).expect("good").len(), 1);

        let other = "a range of the other family";
        for (text, family, line, problem) in [
            (String::new(), Family::Ipv4, 1, NOT_JSON),
            ("{}".to_owned(), Family::Ipv4, 1, NOT_JSON),
            (good[..good.len() - 1].to_owned(), Family::Ipv4, 3, NOT_JSON),
            (good.replace("1.0", "1.1"), Family::Ipv4, 1, OTHER_VERSION),
            (table(""), Family::Ipv4, 1, "the table has no range"),
            (good.clone(), Family::Ipv6, 2, other),
            (ipv6, Family::Ipv4, 2, other),
            (
                good.replace("3.0.0.0", "3.0.0.1"),
                Family::Ipv4,
                2,
                NOT_NETWORK_FORM,
            ),
            (
                good.replace("3.0.0.0/8", "word"),
                Family::Ipv4,
                2,
                NOT_A_RANGE,
            ),
            (good.replace("https:", "ftp:"), Family::Ipv4, 2, NO_BASE),
            (
                good.replace(".example/", ".example"),
                Family::Ipv4,
                2,
                NO_BASE,
            ),
            (
                table("[[\"3.0.0.0/8\"], [\"https://a.example/\"], []]"),
                Family::Ipv4,
                2,
                NOT_JSON,
            ),
            (
                table("[[\"3.0.0.0/8\",\n\"3.0.0.0/8\"], [\"https://a.example/\"]]"),
                Family::Ipv4,
                3,
                "the range is listed twice",
            ),
        ] {
            let error = parse_rdap(&text, family).expect_err(&text);
            assert_eq!(error, DataError { line, problem }, "{text}");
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
