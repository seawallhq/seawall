//! The logic of `seawall-data`, the maintainer tool of the data files of domain assessment.
//!
//! [`providers`] reads every published file, checks it, and only then writes the provider list.
//! [`nuclei_templates`] fills in and checks the hashes of the nuclei template set.
//! crates/data-tool/README.md gives the files, the addresses and the exit codes.

#![forbid(unsafe_code)]

mod nuclei_templates;
pub mod sources;
mod store;

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use domain::data::{self, Family, ProviderRange};
use domain::dns::{Resolver, ResolverConfig};
use domain::net::Policy;
use domain::net::ipnet::IpNet;
use https::{Checked, Client, Limits};
use tokio::runtime::Runtime;

pub use nuclei_templates::{nuclei_templates, replace};
use sources::{AZURE_PAGE, NAMED_ROOT, PROVIDERS, RDAP_IPV4, RDAP_IPV6, Source};

/// The most bytes of one published file.
const MAX_BYTES: u64 = 32 * 1024 * 1024;
/// The longest download of one file.
const MAX_TIME: Duration = Duration::from_secs(5 * 60);

/// Gives the bytes behind an address, or the reason why not.
pub type Download<'a> = &'a dyn Fn(&str) -> Result<Vec<u8>, String>;

/// Where the published files come from.
pub enum Origin<'a> {
    /// A download of each file.
    Online(Download<'a>),
    /// A folder with a saved copy of each file, and the file `date` with the day of the copies.
    Copies(&'a Path),
}

/// What a run wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// The day of the download, `YYYY-MM-DD`.
    pub date: String,
    /// Each provider with its number of ranges, sorted by provider.
    pub providers: Vec<(&'static str, usize)>,
}

/// Builds the provider list and writes it to `out`, which holds `cname-suffixes.txt` already.
/// `today` is the UTC day of the run. After an error before the first file is replaced, `out` has
/// its old list. The error is one line that names the file.
pub fn providers(origin: &Origin<'_>, out: &Path, today: &str) -> Result<Written, String> {
    let suffixes = read(&out.join("cname-suffixes.txt"), "cname-suffixes.txt")?;
    data::parse_suffixes(&suffixes).map_err(|error| format!("cname-suffixes.txt: {error}"))?;
    let date = match origin {
        Origin::Online(_) => format!("{today}\n"),
        Origin::Copies(dir) => read(&dir.join("date"), "date")?,
    };
    let day = data::parse_date(&date).map_err(|error| format!("date: {error}"))?;
    // Two days in this form compare as their texts do.
    if day > today {
        return Err("date: the day is later than today".to_owned());
    }

    let mut lists: Vec<(&'static str, Vec<IpNet>)> = Vec::new();
    for (provider, source, reader) in PROVIDERS {
        let text = origin.text(source)?;
        let ranges = reader(&text).map_err(|why| format!("{}: {why}", source.copy))?;
        match lists.last_mut() {
            Some((last, list)) if *last == provider => list.extend(ranges),
            _ => lists.push((provider, ranges)),
        }
    }
    let mut ranges = Vec::new();
    let mut counts = Vec::new();
    for (provider, list) in lists {
        let merged = IpNet::aggregate(&list);
        counts.push((provider, merged.len()));
        ranges.extend(merged.into_iter().map(|range| ProviderRange {
            range,
            provider: provider.to_owned(),
        }));
    }
    ranges.sort_unstable();
    let ranges: String = ranges
        .iter()
        .map(|entry| format!("{} {}\n", entry.range, entry.provider))
        .collect();
    data::parse_ranges(&ranges).map_err(|error| format!("ranges.txt: {error}"))?;

    let hints = sources::named_root(&origin.text(NAMED_ROOT)?)
        .map_err(|why| format!("{}: {why}", NAMED_ROOT.copy))?;
    let hints: String = hints
        .iter()
        .map(|hint| format!("{} {}\n", hint.name, hint.address))
        .collect();
    data::parse_root_hints(&hints).map_err(|error| format!("root-hints.txt: {error}"))?;

    let registry = |source: Source, family| {
        let text = origin.text(source)?;
        sources::registry(&text, family).map_err(|why| format!("{}: {why}", source.copy))?;
        Ok::<String, String>(text)
    };
    let rdap_ipv4 = registry(RDAP_IPV4, Family::Ipv4)?;
    let rdap_ipv6 = registry(RDAP_IPV6, Family::Ipv6)?;

    let files = [
        ("ranges.txt", ranges.as_bytes()),
        ("rdap-ipv4.json", rdap_ipv4.as_bytes()),
        ("rdap-ipv6.json", rdap_ipv6.as_bytes()),
        ("root-hints.txt", hints.as_bytes()),
    ];
    store::write(out, &files, &date)?;
    Ok(Written {
        date: day.to_owned(),
        providers: counts,
    })
}

impl Origin<'_> {
    /// The text of a published file.
    fn text(&self, source: Source) -> Result<String, String> {
        let named = |why: String| format!("{}: {why}", source.copy);
        match self {
            Origin::Copies(dir) => read(&dir.join(source.copy), source.copy),
            Origin::Online(download) => {
                let get = |url: &str| {
                    let bytes = download(url).map_err(named)?;
                    String::from_utf8(bytes).map_err(|_| named("not UTF-8".to_owned()))
                };
                let text = get(source.url)?;
                if source.url == AZURE_PAGE {
                    return get(&sources::azure_file(&text).map_err(named)?);
                }
                Ok(text)
            }
        }
    }
}

/// The text of a file, which a message calls `name`.
fn read(path: &Path, name: &str) -> Result<String, String> {
    let bytes = || {
        let mut bytes = Vec::new();
        File::open(path)?
            .take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)?;
        Ok(bytes)
    };
    let bytes = bytes().map_err(|error: std::io::Error| format!("{name}: {error}"))?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(format!("{name}: more than {MAX_BYTES} bytes"));
    }
    String::from_utf8(bytes).map_err(|_| format!("{name}: not UTF-8"))
}

/// The public sources on the internet.
pub struct Internet {
    runtime: Runtime,
    resolver: Resolver,
    client: Client,
}

impl Internet {
    /// Sends nothing yet. It trusts the authorities of the system's certificate store.
    pub fn new() -> Result<Self, String> {
        let roots = https::system_roots().map_err(|error| error.to_string())?;
        let hints = data::root_hints().map_err(|error| format!("the root hints: {error}"))?;
        let hints = hints.into_iter().map(|hint| hint.address);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| error.to_string())?;
        let limits = Limits {
            bytes: MAX_BYTES,
            time: MAX_TIME,
        };
        Ok(Self {
            runtime,
            resolver: Resolver::new(ResolverConfig::new(hints, Policy::standard())),
            client: Client::new(&roots, limits),
        })
    }

    /// The bytes behind an `https` address, through Seawall's resolver.
    pub fn get(&self, url: &str) -> Result<Vec<u8>, String> {
        let host = url
            .strip_prefix("https://")
            .and_then(|rest| rest.split('/').next())
            .ok_or("not an https address")?;
        let checked = Checked::resolve(&self.resolver, Policy::standard(), host);
        self.runtime
            .block_on(checked)
            .and_then(|checked| self.client.get(url, &checked))
            .map_err(|error| format!("{host}: {error}"))
    }
}
