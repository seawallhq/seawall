//! The releases that the advisory data covers, and the names that each one has in its feed.
//!
//! The list holds no date of support: `crates/checks` holds those.

/// The feed that states the fixes of a release, and the names of the release in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feed {
    /// The Debian Security Tracker, whose JSON names a release by `key`.
    DebianTracker { key: &'static str },
    /// Ubuntu's archive in OSV form.
    UbuntuOsv {
        /// The ecosystem of the fixes in the free archive.
        free: &'static str,
        /// The ecosystems of the fixes that need an Ubuntu Pro subscription.
        pro: &'static [&'static str],
    },
}

/// A release of a distribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Release {
    /// The id in the form and in the configuration, such as `debian-13`.
    pub id: &'static str,
    /// The value of the fact `os_release` on a target, such as `debian 13`.
    pub os_release: &'static str,
    /// The name of the release in the package archive.
    pub suite: &'static str,
    pub feed: Feed,
}

/// Every release, in the order of the table "Releases" of the design.
pub const RELEASES: [Release; 7] = [
    Release {
        id: "debian-11",
        os_release: "debian 11",
        suite: "bullseye",
        feed: Feed::DebianTracker { key: "bullseye" },
    },
    Release {
        id: "debian-12",
        os_release: "debian 12",
        suite: "bookworm",
        feed: Feed::DebianTracker { key: "bookworm" },
    },
    Release {
        id: "debian-13",
        os_release: "debian 13",
        suite: "trixie",
        feed: Feed::DebianTracker { key: "trixie" },
    },
    Release {
        id: "ubuntu-20.04",
        os_release: "ubuntu 20.04",
        suite: "focal",
        feed: Feed::UbuntuOsv {
            free: "Ubuntu:20.04:LTS",
            pro: &["Ubuntu:Pro:20.04:LTS", "Ubuntu:Pro:FIPS-updates:20.04:LTS"],
        },
    },
    Release {
        id: "ubuntu-22.04",
        os_release: "ubuntu 22.04",
        suite: "jammy",
        feed: Feed::UbuntuOsv {
            free: "Ubuntu:22.04:LTS",
            pro: &[
                "Ubuntu:Pro:22.04:LTS",
                "Ubuntu:Pro:FIPS-updates:22.04:LTS",
                "Ubuntu:Pro:Realtime:22.04:LTS",
            ],
        },
    },
    Release {
        id: "ubuntu-24.04",
        os_release: "ubuntu 24.04",
        suite: "noble",
        feed: Feed::UbuntuOsv {
            free: "Ubuntu:24.04:LTS",
            pro: &[
                "Ubuntu:Pro:24.04:LTS",
                "Ubuntu:Pro:FIPS-updates:24.04:LTS",
                "Ubuntu:Pro:Realtime:24.04:LTS",
            ],
        },
    },
    Release {
        id: "ubuntu-26.04",
        os_release: "ubuntu 26.04",
        suite: "resolute",
        feed: Feed::UbuntuOsv {
            free: "Ubuntu:26.04:LTS",
            pro: &["Ubuntu:Pro:26.04:LTS"],
        },
    },
];

/// The release with an id such as `debian-13`.
pub fn by_id(id: &str) -> Option<&'static Release> {
    RELEASES.iter().find(|r| r.id == id)
}

/// The release of a target whose fact `os_release` has a value such as `debian 13`.
pub fn by_os_release(value: &str) -> Option<&'static Release> {
    RELEASES.iter().find(|r| r.os_release == value)
}
