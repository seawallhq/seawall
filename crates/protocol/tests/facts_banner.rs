//! The argument of `banner`, and its parser.

use crate::common;

use protocol::facts::Fact;
use protocol::parse::banner::os_info;
use protocol::tables::BANNERS;

use common::{fixture, takes_one_argument};

#[test]
fn arguments() {
    takes_one_argument(Fact::Banner, "issue_net", "issue.net");
}

#[test]
fn what_tells_the_system() {
    let ids = BANNERS.map(|(id, _)| id);
    // Only `agetty` replaces the escapes, and it reads `/etc/issue`.
    for text in [
        r"\S",
        r"\s",
        r"\r",
        r"\m",
        r"\v",
        r"a \\\r",
        r"\S{VERSION_ID}",
        r"\n\r",
    ] {
        for id in ids {
            let want = if id == "issue" {
                "os-info"
            } else {
                "no-os-info"
            };
            assert_eq!(os_info(id, text), want, "{id} {text:?}");
        }
    }
    for text in [
        "Debian 13",
        "Debian GNU/Linux 12",
        "a\nUbuntu\t24.04.5 LTS",
        "Ubuntu, Ubuntu 22",
        "UBUNTU 24.04 LTS - AUTHORIZED USE ONLY",
        "debian gnu/linux 13",
    ] {
        for id in ids {
            assert_eq!(os_info(id, text), "os-info", "{id} {text:?}");
        }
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
        for id in ids {
            assert_eq!(os_info(id, text), "no-os-info", "{id} {text:?}");
        }
    }
}

/// The stock files: the `motd` of Debian has the name of the system and no version.
#[test]
fn fixtures_banner() {
    for (id, name, want) in [
        ("issue", "debian-13.issue", "os-info"),
        ("issue_net", "debian-13.issue.net", "os-info"),
        ("motd", "debian-13.motd", "no-os-info"),
        ("issue", "ubuntu-24.04.issue", "os-info"),
        ("issue_net", "ubuntu-24.04.issue.net", "os-info"),
    ] {
        assert_eq!(os_info(id, &fixture("banner", name)), want, "{name}");
    }
}
