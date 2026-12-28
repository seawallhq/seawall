//! The `[advisories]` table of `/etc/seawall/config.toml`.

use std::fmt;
use std::path::PathBuf;

use serde::Deserialize;

use crate::form::{bounded, check_url};
use crate::releases::{self, Feed, Release};

const DEFAULT_MAX_AGE_DAYS: u32 = 7;
const DEFAULT_FEED_DIR: &str = "/var/lib/seawall-feed";
const DEBIAN_URL: &str = "https://security-tracker.debian.org/tracker/data/json";
const UBUNTU_URL: &str = "https://security-metadata.canonical.com/osv/osv-all.tar.xz";
/// The releases with a default source. Debian 11 has none: Debian's own tracker no longer lists
/// it.
const DEFAULT_RELEASES: [&str; 6] = [
    "debian-12",
    "debian-13",
    "ubuntu-20.04",
    "ubuntu-22.04",
    "ubuntu-24.04",
    "ubuntu-26.04",
];

const MAX_AGE_DAYS: u32 = 60;
const MAX_FEED_DIR_BYTES: usize = 200;
/// One source for each release.
const MAX_SOURCES: usize = releases::RELEASES.len();

/// The form in which a distribution publishes its feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    DebianTracker,
    UbuntuOsv,
    /// The data of a release by RPM package. No converter reads it yet.
    RpmAdvisories,
}

/// Where the data of one release comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub release: &'static Release,
    pub format: Format,
    pub url: String,
}

/// The checked table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisoriesConfig {
    /// The most days that the data can be old.
    pub max_age_days: u32,
    /// The folder of the generations.
    pub feed_dir: PathBuf,
    /// One source per release.
    pub sources: Vec<Source>,
}

/// Why the table is refused, as one line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

/// The table as the file has it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Table {
    max_age_days: Option<i64>,
    feed_dir: Option<String>,
    sources: Option<Vec<TableSource>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TableSource {
    release: String,
    format: Format,
    url: String,
}

/// The configuration of a file without the table.
impl Default for AdvisoriesConfig {
    fn default() -> Self {
        let sources = releases::RELEASES
            .iter()
            .filter(|release| DEFAULT_RELEASES.contains(&release.id))
            .filter_map(|release| {
                let format = format_of(release);
                let url = match format {
                    Format::DebianTracker => DEBIAN_URL,
                    Format::UbuntuOsv => UBUNTU_URL,
                    Format::RpmAdvisories => return None,
                };
                Some(Source {
                    release,
                    format,
                    url: url.to_string(),
                })
            })
            .collect();
        Self {
            max_age_days: DEFAULT_MAX_AGE_DAYS,
            feed_dir: PathBuf::from(DEFAULT_FEED_DIR),
            sources,
        }
    }
}

impl AdvisoriesConfig {
    /// Checks the table. A key that is not there gets its default.
    pub fn from_table(table: toml::Table) -> Result<Self, ConfigError> {
        let table: Table = table
            .try_into()
            .map_err(|e: toml::de::Error| refuse(e.to_string().trim_end().replace('\n', " ")))?;
        let mut config = Self::default();
        if let Some(days) = table.max_age_days {
            config.max_age_days = u32::try_from(days)
                .ok()
                .filter(|days| (1..=MAX_AGE_DAYS).contains(days))
                .ok_or_else(|| {
                    refuse(format_args!(
                        "max_age_days is not 1 to {MAX_AGE_DAYS}: {days}"
                    ))
                })?;
        }
        if let Some(dir) = table.feed_dir {
            check_feed_dir(&dir)?;
            config.feed_dir = PathBuf::from(dir);
        }
        if let Some(sources) = table.sources {
            config.sources = check_sources(sources)?;
        }
        Ok(config)
    }
}

fn refuse(message: impl fmt::Display) -> ConfigError {
    ConfigError(bounded(format_args!("[advisories]: {message}")))
}

fn check_feed_dir(dir: &str) -> Result<(), ConfigError> {
    let why = if !dir.starts_with('/') {
        "is not an absolute path"
    } else if dir.len() > MAX_FEED_DIR_BYTES {
        "is too long"
    } else if dir.split('/').any(|part| part == "..") {
        "has a part .."
    } else if dir.contains('\0') {
        "has a NUL"
    } else {
        return Ok(());
    };
    Err(refuse(format_args!("feed_dir {why}: {dir}")))
}

fn check_sources(sources: Vec<TableSource>) -> Result<Vec<Source>, ConfigError> {
    if !(1..=MAX_SOURCES).contains(&sources.len()) {
        return Err(refuse(format_args!(
            "sources has {} entries, not 1 to {MAX_SOURCES}",
            sources.len()
        )));
    }
    let mut checked: Vec<Source> = Vec::with_capacity(sources.len());
    for source in sources {
        let id = &source.release;
        let release = releases::by_id(id)
            .ok_or_else(|| refuse(format_args!("unknown release in sources: {id}")))?;
        if checked.iter().any(|other| other.release.id == release.id) {
            return Err(refuse(format_args!("two sources for {id}")));
        }
        if source.format != format_of(release) {
            return Err(refuse(format_args!(
                "the format of {id} is the one of another distribution"
            )));
        }
        check_url(&source.url).map_err(|why| refuse(format_args!("the url of {id} {why}")))?;
        checked.push(Source {
            release,
            format: source.format,
            url: source.url,
        });
    }
    Ok(checked)
}

fn format_of(release: &Release) -> Format {
    match release.feed {
        Feed::DebianTracker { .. } => Format::DebianTracker,
        Feed::UbuntuOsv { .. } => Format::UbuntuOsv,
        Feed::Rpm => Format::RpmAdvisories,
    }
}
