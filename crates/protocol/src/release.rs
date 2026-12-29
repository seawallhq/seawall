//! The family of a distribution, and the release that the rules use.
//!
//! `os_release` prints the whole `VERSION_ID`, and the record keeps it. A system of the Red Hat
//! family has its minor release in it, such as `rocky 9.9`, while the checks name `rocky 9`.
//! [`release_of`] is the one place that goes from the first to the second.

/// A group of distributions that share their package manager, file names and unit names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// Debian and Ubuntu.
    Debian,
    /// RHEL, Rocky Linux and AlmaLinux.
    RedHat,
}

impl Family {
    /// Every family.
    pub const ALL: [Self; 2] = [Self::Debian, Self::RedHat];

    /// The family of a release, of a value of `os_release` or of its id alone. `None` for any other
    /// distribution. A family does not say that Seawall knows the release.
    pub fn of(release: &str) -> Option<Family> {
        match release.split(' ').next()? {
            "debian" | "ubuntu" => Some(Family::Debian),
            "rhel" | "rocky" | "almalinux" => Some(Family::RedHat),
            _ => None,
        }
    }
}

/// The release of a value of `os_release`: `rocky 9` for `rocky 9.9`. In the Red Hat family, a
/// version of the form `^[1-9][0-9]*(\.[0-9]+)?$` gives its first number. Every other value stays as
/// it is, so a version of another form matches no release.
pub fn release_of(value: &str) -> &str {
    if Family::of(value) != Some(Family::RedHat) {
        return value;
    }
    let Some((release, minor)) = value.split_once('.') else {
        return value;
    };
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|c| c.is_ascii_digit());
    let major = release.split_once(' ').map_or("", |(_, major)| major);
    if digits(major) && !major.starts_with('0') && digits(minor) {
        release
    } else {
        value
    }
}
