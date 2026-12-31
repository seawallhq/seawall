//! The argument of `os_release`, and the parsers of the facts on
//! recorded outputs and on inline cases.

use crate::common;

use protocol::facts::Fact;
use protocol::parse::{ParseError, os_release};
use protocol::release::release_of;

use common::{MACHINES, each_file_has_a_secret, fixture, holds_no_secret, takes_no_argument};

#[test]
fn arguments() {
    takes_no_argument(Fact::OsRelease);
}

#[test]
fn fixtures_os_release() {
    for machine in MACHINES {
        let r =
            os_release::parse(&fixture("os_release", &format!("{machine}.os-release"))).unwrap();
        let want = if machine.starts_with("debian") {
            "debian 13"
        } else {
            "ubuntu 24.04"
        };
        assert_eq!(r.value(), want, "{machine}");
        assert!(Fact::OsRelease.can_print(&r.value()));
    }
}

#[test]
fn os_release_reads() {
    for (text, want) in [
        ("ID=debian\nVERSION_ID=13\n", "debian 13"),
        (
            "ID_LIKE=debian\nID=ubuntu\nVERSION_ID=\"24.04\"\n",
            "ubuntu 24.04",
        ),
        ("ID='debian'\nVERSION_ID='13'", "debian 13"),
        (
            "# c\n\n  \t\nVERSION=\"13 (trixie)\"\nID=debian\nVERSION_ID=13\n",
            "debian 13",
        ),
        // A key after a blank is not a key.
        ("ID=debian\n ID=ubuntu\nVERSION_ID=13\n", "debian 13"),
        ("  # ID=ubuntu\nID=debian\nVERSION_ID=13\n", "debian 13"),
    ] {
        let r = os_release::parse(text).unwrap();
        assert_eq!(r.value(), want, "{text:?}");
        assert!(Fact::OsRelease.can_print(&r.value()));
    }
}

/// The fact keeps the whole version, and the rules get the major release in the Red Hat family only.
#[test]
fn the_release_of_the_rules() {
    let file = |id: &str, version: &str| {
        format!("NAME=\"Made up\"\nID=\"{id}\"\nID_LIKE=\"fedora\"\nVERSION_ID=\"{version}\"\n")
    };
    let release = |id: &str, version: &str| {
        let value = os_release::parse(&file(id, version)).unwrap().value();
        assert_eq!(value, format!("{id} {version}"));
        release_of(&value).to_string()
    };
    for id in ["rhel", "rocky", "almalinux"] {
        for (version, want) in [("9.9", "9"), ("9", "9"), ("10.3", "10"), ("10", "10")] {
            assert_eq!(release(id, version), format!("{id} {want}"), "{version}");
        }
        for version in ["9.x", "9.", "9.9.1", "09", "09.1", "9-beta.1", ".9"] {
            assert_eq!(release(id, version), format!("{id} {version}"));
        }
        assert!(os_release::parse(&file(id, "Nine")).is_err());
    }
    for (id, version) in [("ubuntu", "24.04"), ("debian", "13.2"), ("ol", "9.9")] {
        assert_eq!(release(id, version), format!("{id} {version}"));
    }
}

#[test]
fn os_release_refuses() {
    let more = "/etc/os-release: ID or VERSION_ID appears more than once";
    let form = "/etc/os-release: ID or VERSION_ID is not of the form ^[a-z0-9._-]+$";
    for (text, why) in [
        ("", "/etc/os-release: no ID line"),
        (
            "PRETTY_NAME=\"Debian GNU/Linux forky/sid\"\nID=debian\n",
            "/etc/os-release: no VERSION_ID line",
        ),
        ("VERSION_ID=13\n", "/etc/os-release: no ID line"),
        ("ID=debian\nID=ubuntu\nVERSION_ID=13\n", more),
        ("ID=debian\nVERSION_ID=13\nVERSION_ID=14\n", more),
        ("ID=Debian\nVERSION_ID=13\n", form),
        ("ID=\"debian linux\"\nVERSION_ID=13\n", form),
        ("ID=debian\nVERSION_ID=\n", form),
        ("ID=\"debian'\nVERSION_ID=13\n", form),
        ("ID=debian\r\nVERSION_ID=13\r\n", form),
        // A repeated key comes before a bad form, as in the shell.
        ("ID=Debian\nID=ubuntu\nVERSION_ID=13\n", more),
    ] {
        assert_eq!(os_release::parse(text), Err(ParseError(why)), "{text:?}");
    }
}

#[test]
fn no_secret_in_any_output() {
    each_file_has_a_secret("os_release");
    holds_no_secret(|text| {
        vec![
            format!("{:?}", os_release::parse(text)),
            os_release::parse(text).map_or_else(|e| e.to_string(), |_| String::new()),
        ]
    });
}
