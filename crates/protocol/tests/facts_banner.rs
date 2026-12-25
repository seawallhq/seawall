//! The argument of `banner`, and its parser.

mod common;

use protocol::facts::Fact;
use protocol::parse::banner::os_info;

use common::{fixture, takes_one_argument};

#[test]
fn arguments() {
    takes_one_argument(Fact::Banner, "issue_net", "issue.net");
}

#[test]
fn what_tells_the_system() {
    for text in [
        r"\S",
        r"\s",
        r"\r",
        r"\m",
        r"\v",
        r"a \\\r",
        r"\S{VERSION_ID}",
        r"\n\r",
        "Debian 13",
        "Debian GNU/Linux 12",
        "a\nUbuntu\t24.04.5 LTS",
        "Ubuntu, Ubuntu 22",
    ] {
        assert_eq!(os_info(text), "os-info", "{text:?}");
    }
    for text in [
        "",
        "Authorized use only.",
        r"\n \l",
        r"\\r",
        r"\\\\S",
        "\\",
        "Debian",
        "Debian GNU/Linux",
        "Debian GNU/Linux comes with 1",
        "Ubuntu\n24.04",
        "Debian13",
        "Debian é",
        "Debian GNU/Linux GNU/Linux 13",
        "The 13 rules",
    ] {
        assert_eq!(os_info(text), "no-os-info", "{text:?}");
    }
}

/// The stock files: the `motd` of Debian has the name of the system and no version.
#[test]
fn fixtures_banner() {
    for (name, want) in [
        ("debian-13.issue", "os-info"),
        ("debian-13.issue.net", "os-info"),
        ("debian-13.motd", "no-os-info"),
        ("ubuntu-24.04.issue", "os-info"),
        ("ubuntu-24.04.issue.net", "os-info"),
    ] {
        assert_eq!(os_info(&fixture("banner", name)), want, "{name}");
    }
}
