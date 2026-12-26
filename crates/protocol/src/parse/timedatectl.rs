//! `time_sync`: the output of `timedatectl show`, one `<property>=<value>` line per property.

use super::systemd_show::properties;
use super::{ParseError, lines};

const FORM: ParseError = ParseError("timedatectl show printed an unexpected form");

/// The value of `time_sync`: `ntp=<yes or no> synced=<yes or no> local_rtc=<yes or no>`.
pub fn time_sync(timedatectl_show: &str) -> Result<String, ParseError> {
    let block: Vec<&str> = lines(timedatectl_show).collect();
    let values = properties(&block, ["NTP", "NTPSynchronized", "LocalRTC"], FORM)?;
    if !values.iter().all(|value| ["yes", "no"].contains(value)) {
        return Err(FORM);
    }
    let [ntp, synced, local_rtc] = values;
    Ok(format!("ntp={ntp} synced={synced} local_rtc={local_rtc}"))
}
