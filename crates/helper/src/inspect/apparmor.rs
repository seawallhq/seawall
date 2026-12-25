//! The read of `apparmor`: whether the kernel has it on, and the report of `aa-status`.

use protocol::parse::apparmor;
use protocol::tables::Program;

use super::{Cannot, Host, existing, exit_code};

const ENABLED: &str = "/sys/module/apparmor/parameters/enabled";

pub(super) fn apparmor(host: &dyn Host) -> Result<String, Cannot> {
    if existing(host, ENABLED)?.is_none_or(|text| text.trim() != "Y") {
        return Ok("disabled".to_string());
    }
    // The text and not `--json`: release 3.0.8 prints JSON that is not valid when no profile is in
    // enforce mode.
    match exit_code(host, Program::AaStatus, &[]) {
        (Some(0), text) => Ok(apparmor::counts(&text)?),
        // No profile is loaded.
        (Some(2), _) => Ok("enabled 0 0 0".to_string()),
        _ => Err(Cannot::new("aa-status failed")),
    }
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use super::*;
    use crate::inspect::testing::*;

    #[test]
    fn apparmor_reads_the_kernel_first() {
        let read = |fake: Fake| fake.read(Fact::Apparmor, None);
        let text = fixture("apparmor", "debian-13.aa-status");
        let on = || Fake::new().file(ENABLED, "Y\n");
        for (fake, want) in [
            (Fake::new(), "disabled"),
            (Fake::new().file(ENABLED, "N\n"), "disabled"),
            (on().program("aa-status", 0, &text), "enabled 7 23 0"),
            (on().program("aa-status", 2, ""), "enabled 0 0 0"),
        ] {
            assert_eq!(read(fake), Ok(want.to_string()));
        }
        for fake in [
            Fake::new().denied(ENABLED),
            Fake::new().folder(ENABLED, &[]),
        ] {
            assert_eq!(read(fake), Err(format!("{ENABLED} cannot be read")));
        }
        for fake in [
            on(),
            on().signal("aa-status"),
            on().program("aa-status", 1, &text),
            on().program("aa-status", 4, &text),
        ] {
            assert_eq!(read(fake).unwrap_err(), "aa-status failed");
        }
    }
}
