//! The configuration file of the gateway: `/etc/seawall/config.toml`, or the file that the
//! gateway's `--config` argument names.
//!
//! The gateway reads the file at its start and at each `check`, `retest`, `fix_plan`,
//! `advisories_import` and `advisories_status`. The file is at most 64 KiB of UTF-8 TOML. For
//! `fix_plan`, any key that is not read here makes the file invalid, and so does a value out of its
//! range. The others read only `check_deadline_seconds` and the table `[advisories]`, whose loader
//! is `AdvisoriesConfig` of `crates/advisories`: a missing file or a file without them gives their
//! defaults. The gateway refuses a request whose file is invalid with `config_invalid`. See
//! docs/designs/seawall.md, "Processes on the tool's machine", and docs/designs/check_library.md,
//! "Configuration file".

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::ops::RangeInclusive;
use std::path::Path;

use advisories::config::AdvisoriesConfig;
use serde::Deserialize;
use serde::de::IgnoredAny;

/// The largest configuration file.
const MAX_CONFIG_BYTES: u64 = 64 * 1024;
/// The plan expiry range, in seconds: up to 7 days.
const PLAN_EXPIRY: RangeInclusive<i64> = 1..=604_800;
/// The check deadline range, in seconds.
const CHECK_DEADLINE: RangeInclusive<i64> = 60..=3600;
/// The check deadline when the file does not set `check_deadline_seconds`.
const CHECK_DEADLINE_DEFAULT: u64 = 900;

/// The values of the configuration file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// Seconds that a target waits for the confirm before it reverses a step by itself.
    pub guard_delay: u64,
    /// Seconds before a plan expires.
    pub plan_expiry: u64,
    /// Seconds that the check of one target in a run of `check` or `retest` may take, connection included.
    pub check_deadline: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSettings {
    guard_delay_seconds: i64,
    plan_expiry_seconds: i64,
    check_deadline_seconds: Option<i64>,
    // Checked here and used by the runs and the imports.
    advisories: Option<toml::Table>,
    // The packaged file holds these two. The gateway takes them from its arguments and a
    // constant, so it allows them and ignores them.
    #[serde(rename = "record_dir")]
    _record_dir: Option<IgnoredAny>,
    #[serde(rename = "record_file_bytes")]
    _record_file_bytes: Option<IgnoredAny>,
}

/// Checks the text of a configuration file. The error is a text for the record.
pub fn parse_settings(text: &str) -> Result<Settings, String> {
    let raw: RawSettings = toml::from_str(text).map_err(|e| e.message().to_string())?;
    // The guard delay range of the executor and the helper comes from crates/protocol.
    let Some(guard_delay) = u64::try_from(raw.guard_delay_seconds)
        .ok()
        .filter(|d| protocol::GUARD_DELAY_SECONDS.contains(d))
    else {
        return Err(format!(
            "guard_delay_seconds is {}, not 30 to 3600",
            raw.guard_delay_seconds
        ));
    };
    if !PLAN_EXPIRY.contains(&raw.plan_expiry_seconds) {
        return Err(format!(
            "plan_expiry_seconds is {}, not 1 to 604800",
            raw.plan_expiry_seconds
        ));
    }
    let check_deadline = check_deadline(raw.check_deadline_seconds)?;
    advisories_config(raw.advisories)?;
    // The expiry is positive after its range check.
    Ok(Settings {
        guard_delay,
        plan_expiry: raw.plan_expiry_seconds.unsigned_abs(),
        check_deadline,
    })
}

/// The check deadline of a `check_deadline_seconds` value, or 900 seconds without one.
fn check_deadline(seconds: Option<i64>) -> Result<u64, String> {
    match seconds {
        None => Ok(CHECK_DEADLINE_DEFAULT),
        Some(seconds) if CHECK_DEADLINE.contains(&seconds) => Ok(seconds.unsigned_abs()),
        Some(seconds) => Err(format!(
            "check_deadline_seconds is {seconds}, not 60 to 3600"
        )),
    }
}

/// The checked `[advisories]` table, or its defaults without one.
fn advisories_config(table: Option<toml::Table>) -> Result<AdvisoriesConfig, String> {
    match table {
        None => Ok(AdvisoriesConfig::default()),
        Some(table) => AdvisoriesConfig::from_table(table).map_err(|e| e.to_string()),
    }
}

/// The values that the runs and the imports read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckSettings {
    /// Seconds that the check of one target in a run may take, connection included.
    pub check_deadline: u64,
    /// The security data: its folder, its sources and its greatest age.
    pub advisories: AdvisoriesConfig,
}

/// The keys of [`CheckSettings`]. Other keys are left to `fix_plan`.
#[derive(Deserialize)]
struct RawCheckSettings {
    check_deadline_seconds: Option<i64>,
    advisories: Option<toml::Table>,
}

/// Checks the text of a configuration file for everything but `fix_plan`: only the keys of
/// [`CheckSettings`]. The error is a text for the record.
pub fn parse_check_settings(text: &str) -> Result<CheckSettings, String> {
    let raw: RawCheckSettings = toml::from_str(text).map_err(|e| e.message().to_string())?;
    Ok(CheckSettings {
        check_deadline: check_deadline(raw.check_deadline_seconds)?,
        advisories: advisories_config(raw.advisories)?,
    })
}

/// Reads the check settings of the configuration file at `path`. A missing file gives the
/// defaults, so a gateway with no configuration file still checks. The error is a text for the
/// record.
pub fn load_check_settings(path: &Path) -> Result<CheckSettings, String> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return parse_check_settings(""),
        Err(e) => return Err(format!("opening {}: {e}", path.display())),
    };
    parse_check_settings(&read_text(path, file)?)
}

/// Reads and checks the configuration file at `path`. The error is a text for the record.
pub fn load_settings(path: &Path) -> Result<Settings, String> {
    let file = File::open(path).map_err(|e| format!("opening {}: {e}", path.display()))?;
    parse_settings(&read_text(path, file)?)
}

/// The text of the open configuration file at `path`: at most 64 KiB of UTF-8.
fn read_text(path: &Path, file: File) -> Result<String, String> {
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("reading {}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(format!(
            "the configuration file is over {MAX_CONFIG_BYTES} bytes"
        ));
    }
    String::from_utf8(bytes).map_err(|_| "the configuration file is not UTF-8".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_packaged_configuration_parses() {
        let text = include_str!("../../../packaging/config.toml");
        assert_eq!(
            parse_settings(text).unwrap(),
            Settings {
                guard_delay: 300,
                plan_expiry: 86_400,
                check_deadline: 900,
            }
        );
        // The packaged table is there, and it is the defaults.
        assert!(text.contains("\n[advisories]\n"));
        let advisories = parse_check_settings(text).unwrap().advisories;
        assert_eq!(advisories, AdvisoriesConfig::default());
    }

    #[test]
    fn an_invalid_configuration_is_refused() {
        let both = "guard_delay_seconds = 30\nplan_expiry_seconds = 1\n";
        assert!(parse_settings(both).is_ok());
        let cases = [
            "plan_expiry_seconds = 60\n",
            "guard_delay_seconds = 60\n",
            "guard_delay_seconds = 60\nplan_expiry_seconds = 60\nother = 1\n",
            "guard_delay_seconds = 29\nplan_expiry_seconds = 60\n",
            "guard_delay_seconds = 3601\nplan_expiry_seconds = 60\n",
            "guard_delay_seconds = 60\nplan_expiry_seconds = 0\n",
            "guard_delay_seconds = 60\nplan_expiry_seconds = 604801\n",
            "guard_delay_seconds = 60.0\nplan_expiry_seconds = 60\n",
            "guard_delay_seconds = \"60\"\nplan_expiry_seconds = 60\n",
            "guard_delay_seconds = 60\nplan_expiry_seconds = 60\ncheck_deadline_seconds = 59\n",
            "guard_delay_seconds = 60\nplan_expiry_seconds = 60\ncheck_deadline_seconds = 3601\n",
            "guard_delay_seconds = 60\nplan_expiry_seconds = 60\ncheck_deadline_seconds = 0\n",
            "guard_delay_seconds = 60\nplan_expiry_seconds = 60\ncheck_deadline_seconds = -1\n",
            "guard_delay_seconds = 60\nplan_expiry_seconds = 60\ncheck_deadline_seconds = 900.0\n",
            "guard_delay_seconds = 60\nplan_expiry_seconds = 60\ncheck_deadline_seconds = \"900\"\n",
        ];
        for text in cases {
            assert!(parse_settings(text).is_err(), "{text}");
        }
        assert!(load_settings(Path::new("/nonexistent/seawall/config.toml")).is_err());
    }

    #[test]
    fn the_check_deadline_takes_its_bounds_and_its_default() {
        let base = "guard_delay_seconds = 60\nplan_expiry_seconds = 60\n";
        let deadline = |extra: &str| {
            parse_settings(&format!("{base}{extra}"))
                .unwrap()
                .check_deadline
        };
        assert_eq!(deadline("check_deadline_seconds = 60\n"), 60);
        assert_eq!(deadline("check_deadline_seconds = 3600\n"), 3600);
        assert_eq!(deadline(""), 900);
    }

    #[test]
    fn check_reads_only_its_own_keys() {
        let deadline = |text: &str| parse_check_settings(text).map(|s| s.check_deadline);
        assert_eq!(deadline(""), Ok(900));
        assert_eq!(deadline("check_deadline_seconds = 60\n"), Ok(60));
        // The keys of fix_plan are neither required nor checked.
        assert_eq!(
            deadline("guard_delay_seconds = 1\nother = 1\ncheck_deadline_seconds = 3600\n"),
            Ok(3600)
        );
        for text in [
            "check_deadline_seconds = 59\n",
            "check_deadline_seconds = 3601\n",
            "check_deadline_seconds = \"900\"\n",
            "not toml",
        ] {
            assert!(parse_check_settings(text).is_err(), "{text}");
        }
        assert_eq!(
            load_check_settings(Path::new("/nonexistent/seawall/config.toml")),
            Ok(CheckSettings {
                check_deadline: 900,
                advisories: AdvisoriesConfig::default(),
            })
        );
    }

    #[test]
    fn both_loaders_check_the_advisories_table() {
        let base = "guard_delay_seconds = 60\nplan_expiry_seconds = 60\n";
        let table = "[advisories]\nmax_age_days = 3\nfeed_dir = \"/srv/feed\"\n";
        assert!(parse_settings(&format!("{base}{table}")).is_ok());
        let settings = parse_check_settings(table).unwrap();
        assert_eq!(settings.check_deadline, 900);
        assert_eq!(settings.advisories.max_age_days, 3);
        assert_eq!(settings.advisories.feed_dir, Path::new("/srv/feed"));
        assert_eq!(
            settings.advisories.sources,
            AdvisoriesConfig::default().sources
        );
        for text in [
            "advisories = 1\n",
            "[advisories]\nother = 1\n",
            "[advisories]\nmax_age_days = 0\n",
            "[advisories]\nmax_age_days = 61\n",
            "[advisories]\nfeed_dir = \"feed\"\n",
            "[advisories]\nsources = []\n",
        ] {
            let error = parse_check_settings(text).unwrap_err();
            assert_eq!(parse_settings(&format!("{base}{text}")), Err(error));
        }
    }
}
