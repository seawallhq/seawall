//! The read of `time_sync`: the output of `timedatectl show`.

use protocol::parse::timedatectl;
use protocol::tables::Program;

use super::{Cannot, Host, run_ok};

pub(super) fn time_sync(host: &dyn Host) -> Result<String, Cannot> {
    let out = run_ok(
        host,
        Program::Timedatectl,
        &["show"],
        "timedatectl show failed",
    )?;
    Ok(timedatectl::time_sync(&out)?)
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use crate::inspect::testing::*;

    const SHOW: &str = "timedatectl show";

    #[test]
    fn time_sync_reads_timedatectl() {
        let text = fixture("timedatectl", "debian-13.timedatectl-show");
        let fake = Fake::new().program(SHOW, 0, &text);
        assert_eq!(
            fake.read(Fact::TimeSync, None).as_deref(),
            Ok("ntp=yes synced=yes local_rtc=no")
        );
        for (fake, reason) in [
            (Fake::new(), "timedatectl show failed"),
            // There is no bus.
            (
                Fake::new().program(SHOW, 1, &text),
                "timedatectl show failed",
            ),
            (Fake::new().signal(SHOW), "timedatectl show failed"),
            (
                Fake::new().program(SHOW, 0, "NTP=yes\n"),
                "timedatectl show printed an unexpected form",
            ),
        ] {
            assert_eq!(fake.read(Fact::TimeSync, None).unwrap_err(), reason);
        }
    }
}
