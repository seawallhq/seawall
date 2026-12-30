//! `kernel_version`: the package version of the running kernel, from the fields `release` and `version`
//! of the `uname` system call.
//!
//! Debian writes the package version into `version`, and Ubuntu the part of it that `release` lacks.
//! Another text, such as that of a kernel that somebody built, is [`UNKNOWN`]. The text itself never
//! goes into the value.

use crate::debver::valid_debian_version;

/// The value for a kernel whose package version the two fields do not say.
pub const UNKNOWN: &str = "unknown";

/// The fact's value.
///
/// *   Debian: `#1 SMP PREEMPT_DYNAMIC Debian 6.12.122-1 (2026-12-15)` gives `6.12.122-1`. The kernel cuts a
///     long text, so the version counts only when the date begins after it.
/// *   Ubuntu: the release `6.8.0-163-generic` with `#163~22.04.1-Ubuntu SMP` gives
///     `6.8.0-163.163~22.04.1`.
pub fn kernel_version(release: &str, version: &str) -> String {
    debian(version)
        .or_else(|| ubuntu(release, version))
        .filter(|version| valid_debian_version(version))
        .unwrap_or_else(|| UNKNOWN.to_string())
}

fn debian(version: &str) -> Option<String> {
    let (_, rest) = version.split_once(" Debian ")?;
    let (version, _) = rest.split_once(" (")?;
    Some(version.to_string())
}

fn ubuntu(release: &str, version: &str) -> Option<String> {
    let build = version.split(' ').next()?;
    let build = build.strip_prefix('#')?.strip_suffix("-Ubuntu")?;
    // `6.8.0-163-generic`: the version, the number of the ABI and the flavour.
    let mut parts = release.splitn(3, '-');
    let (upstream, abi, _) = (parts.next()?, parts.next()?, parts.next()?);
    let is_number = !abi.is_empty() && abi.bytes().all(|c| c.is_ascii_digit());
    let has_number = build.starts_with(|c: char| c.is_ascii_digit()) && !build.contains('-');
    (is_number && has_number).then(|| format!("{upstream}-{abi}.{build}"))
}
