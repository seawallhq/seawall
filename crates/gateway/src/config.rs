//! The configuration file of the gateway: `/etc/seawall/config.toml`, or the file that the
//! gateway's `--config` argument names.
//!
//! The gateway reads the file at each `check`, `retest` and `fix_plan`. The file is at most 64 KiB
//! of UTF-8 TOML. For `fix_plan`, any key that is not read here makes the file invalid, and so does
//! a value out of its range. `check` and `retest` read only `check_deadline_seconds`: a missing
//! file or a file without the key gives 900 seconds. The gateway refuses a request whose file is invalid with
//! `config_invalid`. See docs/designs/seawall.md, "Processes
//! on the tool's machine", and docs/designs/check_library.md, "Configuration file".

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::ops::RangeInclusive;
use std::path::Path;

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

/// The one key that `check` and `retest` read. Other keys are left to `fix_plan`.
#[derive(Deserialize)]
struct RawDeadline {
    check_deadline_seconds: Option<i64>,
}

/// Checks the text of a configuration file for `check` and `retest`: only
/// `check_deadline_seconds`. The error is a text for the record.
pub fn parse_check_deadline(text: &str) -> Result<u64, String> {
    let raw: RawDeadline = toml::from_str(text).map_err(|e| e.message().to_string())?;
    check_deadline(raw.check_deadline_seconds)
}

/// Reads the check deadline of the configuration file at `path`, in seconds. A missing file
/// gives 900 seconds, so a gateway with no configuration file still checks. The error is a text
/// for the record.
pub fn load_check_deadline(path: &Path) -> Result<u64, String> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(CHECK_DEADLINE_DEFAULT),
        Err(e) => return Err(format!("opening {}: {e}", path.display())),
    };
    parse_check_deadline(&read_text(path, file)?)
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
    fn check_reads_only_the_check_deadline() {
        assert_eq!(parse_check_deadline(""), Ok(900));
        assert_eq!(
            parse_check_deadline("check_deadline_seconds = 60\n"),
            Ok(60)
        );
        // The keys of fix_plan are neither required nor checked.
        assert_eq!(
            parse_check_deadline(
                "guard_delay_seconds = 1\nother = 1\ncheck_deadline_seconds = 3600\n"
            ),
            Ok(3600)
        );
        for text in [
            "check_deadline_seconds = 59\n",
            "check_deadline_seconds = 3601\n",
            "check_deadline_seconds = \"900\"\n",
            "not toml",
        ] {
            assert!(parse_check_deadline(text).is_err(), "{text}");
        }
        assert_eq!(
            load_check_deadline(Path::new("/nonexistent/seawall/config.toml")),
            Ok(900)
        );
    }
}
