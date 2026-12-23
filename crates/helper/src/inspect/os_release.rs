//! The read of `os_release`.

use protocol::parse::os_release;

use super::{Cannot, Host, required};

/// The file that `os_release` reads.
pub(super) const OS_RELEASE: &str = "/etc/os-release";

pub(super) fn os_release(host: &dyn Host) -> Result<String, Cannot> {
    Ok(os_release::parse(&required(host, OS_RELEASE)?)?.value())
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use super::*;
    use crate::inspect::testing::*;

    #[test]
    fn os_release_reads_the_fixtures() {
        for machine in MACHINES {
            let fake = Fake::new().file(
                OS_RELEASE,
                &fixture("os_release", &format!("{machine}.os-release")),
            );
            let want = if machine.starts_with("debian") {
                "debian 13"
            } else {
                "ubuntu 24.04"
            };
            assert_eq!(fake.read(Fact::OsRelease, None).unwrap(), want, "{machine}");
        }
    }

    #[test]
    fn os_release_reasons() {
        assert_eq!(
            Fake::new().read(Fact::OsRelease, None).unwrap_err(),
            "/etc/os-release is missing or unreadable"
        );
        // The parser's reason holds the prefix once.
        let fake = Fake::new().file(OS_RELEASE, "VERSION_ID=13\n");
        assert_eq!(
            fake.read(Fact::OsRelease, None).unwrap_err(),
            "/etc/os-release: no ID line"
        );
    }
}
