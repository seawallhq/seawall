//! The public files behind the provider list: their addresses, and one reader for each form.
//!
//! A reader refuses every file that is not in the form that its publisher uses today. Its message
//! gives the place in the file and never quotes the file.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

use domain::data::{self, Family, RootHint};
use domain::net::Policy;
use domain::net::ipnet::IpNet;
use serde::de::{DeserializeOwned, Error, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

/// The page that names the current file of Azure, which has no fixed address.
pub const AZURE_PAGE: &str = "https://www.microsoft.com/en-us/download/details.aspx?id=56519";
const AZURE_FOLDER: &str = "https://download.microsoft.com/download/";

/// The saved copies that are no list of ranges of a provider.
pub const NAMED_ROOT: Source = Source {
    copy: "named.root",
    url: "https://www.internic.net/domain/named.root",
};
pub const RDAP_IPV4: Source = Source {
    copy: "rdap-ipv4.json",
    url: "https://data.iana.org/rdap/ipv4.json",
};
pub const RDAP_IPV6: Source = Source {
    copy: "rdap-ipv6.json",
    url: "https://data.iana.org/rdap/ipv6.json",
};

/// One published file.
#[derive(Debug, Clone, Copy)]
pub struct Source {
    /// The name of its saved copy, which also names it in a message.
    pub copy: &'static str,
    /// Its address. For Azure, the address of the page that names it.
    pub url: &'static str,
}

/// Reads the ranges of one published file.
pub type Reader = fn(&str) -> Result<Vec<IpNet>, String>;

/// The files of the eight providers, by provider.
pub const PROVIDERS: [(&str, Source, Reader); 9] = [
    (
        "aws",
        Source {
            copy: "aws.json",
            url: "https://ip-ranges.amazonaws.com/ip-ranges.json",
        },
        aws,
    ),
    (
        "azure",
        Source {
            copy: "azure.json",
            url: AZURE_PAGE,
        },
        azure,
    ),
    (
        "cloudflare",
        Source {
            copy: "cloudflare-ipv4.txt",
            url: "https://www.cloudflare.com/ips-v4",
        },
        |text| lines(text, Some(Family::Ipv4)),
    ),
    (
        "cloudflare",
        Source {
            copy: "cloudflare-ipv6.txt",
            url: "https://www.cloudflare.com/ips-v6",
        },
        |text| lines(text, Some(Family::Ipv6)),
    ),
    (
        "digitalocean",
        Source {
            copy: "digitalocean.csv",
            url: "https://www.digitalocean.com/geo/google.csv",
        },
        digitalocean,
    ),
    (
        "fastly",
        Source {
            copy: "fastly.json",
            url: "https://api.fastly.com/public-ip-list",
        },
        fastly,
    ),
    (
        "github",
        Source {
            copy: "github.json",
            url: "https://api.github.com/meta",
        },
        github,
    ),
    (
        "google-cloud",
        Source {
            copy: "google-cloud.json",
            url: "https://www.gstatic.com/ipranges/cloud.json",
        },
        google_cloud,
    ),
    (
        "oracle-cloud",
        Source {
            copy: "oracle-cloud.json",
            url: "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json",
        },
        oracle_cloud,
    ),
];

const NOT_A_RANGE: &str = "not a range";
const HOST_BITS: &str = "the range is not in its network form";
const RESERVED: &str = "the range overlaps a reserved block";
const OTHER_FAMILY: &str = "a range of the other family";
const NOT_ONE_RANGE: &str = "an entry without exactly one range";
const OTHER_CLOUD: &str = "the cloud is not Public";
const NO_RANGE: &str = "a list of ranges is missing or empty";

/// A range of a provider: in network form, of the family when one is given, and outside the
/// reserved blocks.
fn provider_range(word: &str, family: Option<Family>) -> Result<IpNet, &'static str> {
    let range: IpNet = word.parse().map_err(|_| NOT_A_RANGE)?;
    let own = match range {
        IpNet::V4(_) => Family::Ipv4,
        IpNet::V6(_) => Family::Ipv6,
    };
    if family.is_some_and(|family| family != own) {
        return Err(OTHER_FAMILY);
    }
    if range.trunc() != range {
        return Err(HOST_BITS);
    }
    if Policy::standard().overlaps_reserved(&range) {
        return Err(RESERVED);
    }
    Ok(range)
}

fn at_line(index: usize, problem: impl fmt::Display) -> String {
    format!("line {}: {problem}", index + 1)
}

fn not_empty(ranges: Vec<IpNet>) -> Result<Vec<IpNet>, String> {
    if ranges.is_empty() {
        return Err(NO_RANGE.to_owned());
    }
    Ok(ranges)
}

// --- Text files ------------------------------------------------------------------------------

/// One range a line, with or without a line feed after the last one.
fn lines(text: &str, family: Option<Family>) -> Result<Vec<IpNet>, String> {
    text.strip_suffix('\n')
        .unwrap_or(text)
        .split('\n')
        .enumerate()
        .map(|(index, line)| provider_range(line, family).map_err(|why| at_line(index, why)))
        .collect()
}

/// The range is the text before the first comma of each line.
fn digitalocean(text: &str) -> Result<Vec<IpNet>, String> {
    let ranges = text
        .split_inclusive('\n')
        .enumerate()
        .map(|(index, line)| {
            let line = line
                .strip_suffix('\n')
                .ok_or(at_line(index, "no line feed at the end"))?;
            let (word, _) = line.split_once(',').ok_or(at_line(index, "no comma"))?;
            provider_range(word, None).map_err(|why| at_line(index, why))
        })
        .collect::<Result<_, _>>()?;
    not_empty(ranges)
}

/// The root hints from `named.root`: 13 names in the NS records of the root, each with one A and
/// one AAAA record.
pub fn named_root(text: &str) -> Result<Vec<RootHint>, String> {
    let mut servers: BTreeMap<String, [Option<IpAddr>; 2]> = BTreeMap::new();
    let mut addresses = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let refuse = |why| at_line(index, why);
        if line.starts_with(';') || line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [owner, ttl, kind, value] = fields[..] else {
            return Err(refuse("not a record of four fields"));
        };
        if ttl.parse::<u32>().is_err() {
            return Err(refuse("not a time to live"));
        }
        let name = |word: &str| word.strip_suffix('.').map(str::to_ascii_lowercase);
        match kind {
            "NS" if owner == "." => {
                let server = name(value).ok_or(refuse("not a full name"))?;
                if servers.insert(server, [None; 2]).is_some() {
                    return Err(refuse("a second record of one server"));
                }
            }
            "A" | "AAAA" => {
                let address: IpAddr = value.parse().map_err(|_| refuse("not an address"))?;
                if address.is_ipv4() != (kind == "A") {
                    return Err(refuse("an address of the other family"));
                }
                let owner = name(owner).ok_or(refuse("not a full name"))?;
                addresses.push((index, owner, address));
            }
            _ => return Err(refuse("a record that does not belong here")),
        }
    }
    for (index, owner, address) in addresses {
        let slots = servers
            .get_mut(&owner)
            .ok_or(at_line(index, "an address of no root server"))?;
        let slot = &mut slots[usize::from(address.is_ipv6())];
        if slot.replace(address).is_some() {
            return Err(at_line(index, "a second address of one family"));
        }
    }
    if servers.len() != 13 {
        return Err(format!("{} root servers, not 13", servers.len()));
    }
    let mut hints = Vec::new();
    for (name, slots) in servers {
        for address in slots {
            let address = address.ok_or("a root server without its two addresses")?;
            hints.push(RootHint {
                name: name.clone(),
                address,
            });
        }
    }
    Ok(hints)
}

// --- JSON files ------------------------------------------------------------------------------

/// The value of a JSON text. The message of the library can quote the file, so only a problem of
/// this module goes on.
fn json<T: DeserializeOwned>(text: &str) -> Result<T, String> {
    serde_json::from_str(text).map_err(|error| {
        let message = error.to_string();
        let own = [
            NOT_A_RANGE,
            HOST_BITS,
            RESERVED,
            OTHER_FAMILY,
            NOT_ONE_RANGE,
            OTHER_CLOUD,
            NO_RANGE,
        ];
        let problem = own
            .into_iter()
            .find(|problem| message.starts_with(problem))
            .unwrap_or(if error.is_data() {
                "not in the expected form"
            } else {
                "not JSON"
            });
        let (line, column) = (error.line(), error.column());
        format!("line {line} column {column}: {problem}")
    })
}

/// A range of any family.
struct Any(IpNet);
/// A range of one family.
struct V4(IpNet);
struct V6(IpNet);

macro_rules! range_types {
    ($($name:ident: $family:expr),*) => {$(
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let word = String::deserialize(deserializer)?;
                provider_range(&word, $family).map($name).map_err(D::Error::custom)
            }
        }
    )*};
}
range_types!(Any: None, V4: Some(Family::Ipv4), V6: Some(Family::Ipv6));

/// A list with at least one entry.
struct Filled<T>(Vec<T>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Filled<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let list = Vec::deserialize(deserializer)?;
        if list.is_empty() {
            return Err(D::Error::custom(NO_RANGE));
        }
        Ok(Filled(list))
    }
}

fn aws(text: &str) -> Result<Vec<IpNet>, String> {
    #[derive(Deserialize)]
    struct File {
        prefixes: Filled<Ipv4>,
        ipv6_prefixes: Filled<Ipv6>,
    }
    #[derive(Deserialize)]
    struct Ipv4 {
        ip_prefix: V4,
    }
    #[derive(Deserialize)]
    struct Ipv6 {
        ipv6_prefix: V6,
    }
    let file: File = json(text)?;
    let ipv4 = file.prefixes.0.into_iter().map(|entry| entry.ip_prefix.0);
    let ipv6 = file.ipv6_prefixes.0.into_iter();
    Ok(ipv4.chain(ipv6.map(|entry| entry.ipv6_prefix.0)).collect())
}

/// The ranges of every tag. Some are in no range of the tag `AzureCloud`.
fn azure(text: &str) -> Result<Vec<IpNet>, String> {
    #[derive(Deserialize)]
    struct File {
        #[serde(rename = "cloud")]
        _cloud: Public,
        values: Vec<Tag>,
    }
    #[derive(Deserialize)]
    struct Tag {
        properties: Properties,
    }
    #[derive(Deserialize)]
    struct Properties {
        #[serde(rename = "addressPrefixes")]
        ranges: Vec<Any>,
    }
    struct Public;
    impl<'de> Deserialize<'de> for Public {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            match String::deserialize(deserializer)?.as_str() {
                "Public" => Ok(Public),
                _ => Err(D::Error::custom(OTHER_CLOUD)),
            }
        }
    }
    let file: File = json(text)?;
    let tags = file.values.into_iter();
    not_empty(
        tags.flat_map(|tag| tag.properties.ranges)
            .map(|range| range.0)
            .collect(),
    )
}

fn fastly(text: &str) -> Result<Vec<IpNet>, String> {
    #[derive(Deserialize)]
    struct File {
        addresses: Filled<V4>,
        ipv6_addresses: Filled<V6>,
    }
    let file: File = json(text)?;
    let ipv4 = file.addresses.0.into_iter().map(|range| range.0);
    let ipv6 = file.ipv6_addresses.0.into_iter().map(|range| range.0);
    Ok(ipv4.chain(ipv6).collect())
}

/// Every top-level list counts, so a new list of ranges is not lost.
fn github(text: &str) -> Result<Vec<IpNet>, String> {
    const KEYS: [&str; 2] = ["ssh_keys", "commit_signing_keys"];
    const NEEDED: [&str; 4] = ["web", "api", "git", "pages"];

    struct File(Vec<IpNet>);
    impl<'de> Deserialize<'de> for File {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct Lists;
            impl<'de> Visitor<'de> for Lists {
                type Value = File;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("an object")
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<File, A::Error> {
                    let mut ranges = Vec::new();
                    let mut missing = NEEDED.to_vec();
                    while let Some(key) = map.next_key::<String>()? {
                        if KEYS.contains(&key.as_str()) {
                            map.next_value::<IgnoredAny>()?;
                        } else if let Member::List(list) = map.next_value()? {
                            if !list.is_empty() {
                                missing.retain(|needed| *needed != key);
                            }
                            ranges.extend(list);
                        }
                    }
                    if !missing.is_empty() {
                        return Err(A::Error::custom(NO_RANGE));
                    }
                    Ok(File(ranges))
                }
            }
            deserializer.deserialize_map(Lists)
        }
    }

    /// A top-level value: a list of ranges, or something that is no list.
    enum Member {
        List(Vec<IpNet>),
        Other,
    }
    impl<'de> Deserialize<'de> for Member {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct Value;
            impl<'de> Visitor<'de> for Value {
                type Value = Member;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a list of ranges, an object, a text or a boolean")
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Member, A::Error> {
                    let mut list = Vec::new();
                    while let Some(Any(range)) = seq.next_element()? {
                        list.push(range);
                    }
                    Ok(Member::List(list))
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Member, A::Error> {
                    while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                    Ok(Member::Other)
                }
                fn visit_bool<E>(self, _: bool) -> Result<Member, E> {
                    Ok(Member::Other)
                }
                fn visit_str<E>(self, _: &str) -> Result<Member, E> {
                    Ok(Member::Other)
                }
            }
            deserializer.deserialize_any(Value)
        }
    }

    json::<File>(text).map(|file| file.0)
}

fn google_cloud(text: &str) -> Result<Vec<IpNet>, String> {
    #[derive(Deserialize)]
    struct File {
        prefixes: Filled<Entry>,
    }
    struct Entry(IpNet);
    impl<'de> Deserialize<'de> for Entry {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Fields {
                ipv4_prefix: Option<V4>,
                ipv6_prefix: Option<V6>,
            }
            let fields = Fields::deserialize(deserializer)?;
            match (fields.ipv4_prefix, fields.ipv6_prefix) {
                (Some(V4(range)), None) | (None, Some(V6(range))) => Ok(Entry(range)),
                _ => Err(D::Error::custom(NOT_ONE_RANGE)),
            }
        }
    }
    let file: File = json(text)?;
    Ok(file.prefixes.0.into_iter().map(|entry| entry.0).collect())
}

fn oracle_cloud(text: &str) -> Result<Vec<IpNet>, String> {
    #[derive(Deserialize)]
    struct File {
        regions: Filled<Region>,
    }
    #[derive(Deserialize)]
    struct Region {
        cidrs: Filled<Entry<V4>>,
        /// Empty for a region without IPv6.
        ipv6_cidrs: Vec<Entry<V6>>,
    }
    #[derive(Deserialize)]
    struct Entry<T> {
        cidr: T,
    }
    let file: File = json(text)?;
    let mut ranges = Vec::new();
    for region in file.regions.0 {
        ranges.extend(region.cidrs.0.into_iter().map(|entry| entry.cidr.0));
        ranges.extend(region.ipv6_cidrs.into_iter().map(|entry| entry.cidr.0));
    }
    Ok(ranges)
}

/// Checks a registry table, whose bytes the list keeps as they are.
pub fn registry(text: &str, family: Family) -> Result<(), String> {
    // The parser of the list gives a line, so the column comes from here.
    json::<IgnoredAny>(text)?;
    data::parse_rdap(text, family).map_err(|error| error.to_string())?;
    Ok(())
}

// --- The page of Azure -----------------------------------------------------------------------

/// The address of the current file of Azure, from the page that names it. The host is fixed, so
/// the page cannot send the tool to another one.
pub fn azure_file(page: &str) -> Result<String, String> {
    let mut found: Option<&str> = None;
    for (start, _) in page.match_indices(AZURE_FOLDER) {
        let Some(address) = service_tags(&page[start..]) else {
            continue;
        };
        if found.is_some_and(|other| other != address) {
            return Err("the download page names two different files".to_owned());
        }
        found = Some(address);
    }
    found
        .map(str::to_owned)
        .ok_or("the download page names no file".to_owned())
}

/// The address at the start of the text, when it is
/// `<folder><path>/ServiceTags_Public_<8 digits>.json`.
fn service_tags(text: &str) -> Option<&str> {
    let is_path = |byte: &u8| matches!(byte, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'/');
    let rest = text.strip_prefix(AZURE_FOLDER)?;
    let path = rest.bytes().take_while(is_path).count();
    // The path takes in the first word of the file name, because an underscore ends it.
    let folder = rest[..path].strip_suffix("/ServiceTags")?;
    let name = rest[path..].strip_prefix("_Public_")?;
    let (day, end) = name.split_at_checked(8)?;
    let after = end.strip_prefix(".json")?;
    let ends = !after
        .bytes()
        .next()
        .is_some_and(|byte| is_path(&byte) || b"._%?#".contains(&byte));
    let valid = !folder.is_empty() && day.bytes().all(|byte| byte.is_ascii_digit()) && ends;
    valid.then(|| &text[..text.len() - after.len()])
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str =
        "https://download.microsoft.com/download/7/1/d/71d8-5b63/ServiceTags_Public_20261221.json";

    #[test]
    fn the_page_of_azure_names_one_file() {
        let link = format!("<a href=\"{FILE}\">");
        assert_eq!(azure_file(&link).unwrap(), FILE);
        // The real page has the address twice, once inside a script.
        let twice = format!("{link}{{\"url\":\"{FILE}\"}}");
        assert_eq!(azure_file(&twice).unwrap(), FILE);

        let other = FILE.replace("20261221", "20261228");
        let two = azure_file(&format!("{link}<a href=\"{other}\">")).unwrap_err();
        assert!(two.contains("two different files"), "{two}");

        for page in [
            String::new(),
            "<html>high demand</html>".to_owned(),
            link.replace("download.microsoft.com", "download.example"),
            link.replace("download.microsoft.com", "download.microsoft.com.example"),
            link.replace("https:", "http:"),
            link.replace("71d8-5b63", "71d8/../5b63"),
            link.replace("7/1/d/71d8-5b63/", ""),
            link.replace("20261221", "2026122"),
            link.replace("20261221", "2026122x"),
            link.replace("Public", "China"),
            link.replace(".json", ".json.exe"),
            link.replace(".json", ".js"),
        ] {
            let why = azure_file(&page).unwrap_err();
            assert_eq!(why, "the download page names no file", "{page}");
        }
    }

    #[test]
    fn a_new_list_of_github_counts_when_it_holds_ranges() {
        let file = |more: &str| {
            format!(
                r#"{{"verifiable_password_authentication": false,
"ssh_key_fingerprints": {{"SHA256_RSA": "word"}},
"ssh_keys": ["word"], "commit_signing_keys": ["word"],
"web": ["192.30.252.0/22"], "api": ["192.30.252.0/22"],
"git": ["2a0a:a440::/29"], "pages": ["185.199.108.153/32"]{more}}}"#
            )
        };
        assert_eq!(github(&file("")).unwrap().len(), 4);
        let new = github(&file(r#", "new": ["4.148.0.0/16"]"#)).unwrap();
        assert!(new.contains(&"4.148.0.0/16".parse().unwrap()));
        assert_eq!(new.len(), 5);

        for more in [r#", "new": ["word"]"#, r#", "new": [["4.148.0.0/16"]]"#] {
            let why = github(&file(more)).unwrap_err();
            assert!(why.starts_with("line 5 column "), "{why}");
            assert!(!why.contains("word"), "{why}");
        }
        for name in ["web", "api", "git", "pages"] {
            let without = file("").replace(&format!("\"{name}\""), "\"other\"");
            assert!(github(&without).unwrap_err().ends_with(NO_RANGE), "{name}");
        }
    }
}
