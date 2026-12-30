//! The arguments of `package_version` and `package_versions`, and the parsers of the facts on
//! recorded outputs and on inline cases.

mod common;

use protocol::facts::Fact;
use protocol::parse::ParseError;
use protocol::parse::dpkg_status::{PackageVersion, package_version, package_versions};

use common::{
    TOKEN, cuts, fixture, fixture_names, holds_no_secret, takes_no_argument, takes_one_argument,
    value_or_error,
};

#[test]
fn arguments() {
    takes_one_argument(Fact::PackageVersion, "openssh-server", "Libc6");
    takes_no_argument(Fact::PackageVersions);
    takes_no_argument(Fact::PackageOrigins);
}

#[test]
fn fixtures_package_version() {
    let want = [
        ("debian-planted", "1.0.15-1+deb13u2"),
        ("debian-clean", "1.1.3-0+deb13u1"),
        ("ubuntu-planted", "1.0.15-1build3"),
        ("ubuntu-clean", "1.0.15-1ubuntu0.2"),
    ];
    for (machine, version) in want {
        let v = package_version(&fixture(
            "dpkg_status",
            &format!("{machine}.dpkg.libde265-0"),
        ))
        .unwrap();
        assert_eq!(
            v,
            PackageVersion::Installed(version.to_string()),
            "{machine}"
        );
        let ssh = package_version(&fixture(
            "dpkg_status",
            &format!("{machine}.dpkg.openssh-server"),
        ))
        .unwrap();
        assert!(matches!(ssh, PackageVersion::Installed(_)), "{machine}");
        // dpkg-query printed nothing on stdout and exited 1, which the helper reads as
        // not-installed before any parsing. The empty output gives the same value.
        let absent = package_version(&fixture(
            "dpkg_status",
            &format!("{machine}.dpkg.seawall-fixture-absent"),
        ))
        .unwrap();
        assert_eq!(absent, PackageVersion::NotInstalled, "{machine}");
        for v in [&v, &ssh, &absent] {
            assert!(
                Fact::PackageVersion.can_print(v.value()),
                "{machine}: {v:?}"
            );
        }
    }
}

#[test]
fn dpkg_package_version() {
    let state = Err(ParseError(
        "the package is in a state other than installed, not installed or config files",
    ));
    let form = Err(ParseError(
        "the installed versions differ or have an unexpected form",
    ));
    let v = |s: &str| Ok(PackageVersion::Installed(s.to_string()));
    for st in [
        "installed",
        "triggers-pending",
        "triggers-awaited",
        "half-configured",
        "unpacked",
    ] {
        assert_eq!(
            package_version(&format!("{st} 1.0-1\n")),
            v("1.0-1"),
            "{st}"
        );
    }
    assert_eq!(
        package_version("not-installed \nconfig-files 1.0-1\n"),
        Ok(PackageVersion::NotInstalled)
    );
    assert_eq!(package_version(""), Ok(PackageVersion::NotInstalled));
    assert_eq!(
        package_version("\n\ninstalled 1:2.0~rc1+b2-1\n\n"),
        v("1:2.0~rc1+b2-1")
    );
    assert_eq!(
        package_version("installed 1.0-1\nconfig-files 0.9\nunpacked 1.0-1\n"),
        v("1.0-1")
    );
    assert_eq!(package_version("installed 1.0-1\nunpacked 1.0-2\n"), form);
    assert_eq!(package_version("installed\n"), form);
    assert_eq!(package_version("installed 1.0 x\n"), form);
    assert_eq!(package_version("installed 1.0_1\n"), form);
    assert_eq!(package_version("half-installed 1.0-1\n"), state);
    assert_eq!(
        package_version("installed 1.0-1\nhalf-installed 1.0-1\n"),
        state
    );
    assert_eq!(PackageVersion::NotInstalled.value(), "not-installed");
}

/// The value from a status file and no journal.
fn packages(status: &str) -> Result<String, ParseError> {
    package_versions(status, &[])
}

/// An entry of the status file: `aa` 1 on amd64, installed, with these fields changed or added. An
/// empty value leaves the field out.
fn package_entry(changes: &[(&str, &str)]) -> String {
    let mut fields = vec![
        ("Package", "aa"),
        ("Status", "install ok installed"),
        ("Architecture", "amd64"),
        ("Version", "1"),
    ];
    for (name, value) in changes {
        match fields.iter_mut().find(|(n, _)| n == name) {
            Some(field) => field.1 = value,
            None => fields.push((name, value)),
        }
    }
    let lines: String = fields
        .iter()
        .filter(|(_, value)| !value.is_empty())
        .map(|(name, value)| format!("{name}: {value}\n"))
        .collect();
    lines + "\n"
}

/// The recorded files of dpkg's journal of a release, in their order.
fn recorded_journal(release: &str) -> Vec<String> {
    fixture_names("dpkg_status", &format!("{release}.updates."))
        .iter()
        .map(|name| fixture("dpkg_status", name))
        .collect()
}

/// The expected lines are the fields that `dpkg-query` printed on the machine of the fixture.
#[test]
fn package_versions_of_the_releases() {
    for (release, want) in [
        (
            "debian-12",
            [
                "bsdutils arm64 1:2.38.1-5+deb12u4 util-linux 2.38.1-5+deb12u4 installed",
                "dpkg arm64 1.21.23 dpkg 1.21.23 installed",
                "gcc-12-base arm64 12.2.0-14+deb12u1 gcc-12 12.2.0-14+deb12u1 installed",
                "linux-image-6.1.0-59-arm64 arm64 6.1.195-1 linux-signed-arm64 6.1.195+1 installed",
                "seawall-fixture all 1.0 seawall-fixture-source 0.9 installed",
            ],
        ),
        (
            "debian-13",
            [
                "bsdutils arm64 1:2.41.5-0+deb13u1 util-linux 2.41.5-0+deb13u1 installed",
                "dpkg arm64 1.22.22 dpkg 1.22.22 installed",
                "gcc-14-base arm64 14.2.0-19 gcc-14 14.2.0-19 installed",
                "linux-image-6.12.122+deb13-arm64 arm64 6.12.122-1 linux-signed-arm64 6.12.122+1 installed",
                "seawall-fixture all 1.0 seawall-fixture-source 0.9 installed",
            ],
        ),
        (
            "ubuntu-22.04",
            [
                "bsdutils arm64 1:2.37.2-4ubuntu3.6 util-linux 2.37.2-4ubuntu3.6 installed",
                "dpkg arm64 1.21.1ubuntu2.6 dpkg 1.21.1ubuntu2.6 installed",
                "gcc-12-base arm64 12.3.0-1ubuntu1~22.04.5 gcc-12 12.3.0-1ubuntu1~22.04.5 installed",
                "linux-image-5.15.0-217-generic arm64 5.15.0-217.227 linux-signed 5.15.0-217.227 installed",
                "seawall-fixture all 1.0 seawall-fixture-source 0.9 installed",
            ],
        ),
        (
            "ubuntu-24.04",
            [
                "bsdutils arm64 1:2.39.3-9ubuntu6.7 util-linux 2.39.3-9ubuntu6.7 installed",
                "dpkg arm64 1.22.6ubuntu6.6 dpkg 1.22.6ubuntu6.6 installed",
                "gcc-14-base arm64 14.2.0-4ubuntu2~24.04.2 gcc-14 14.2.0-4ubuntu2~24.04.2 installed",
                "linux-image-6.8.0-163-generic arm64 6.8.0-163.163 linux-signed 6.8.0-163.163 installed",
                "seawall-fixture all 1.0 seawall-fixture-source 0.9 installed",
            ],
        ),
    ] {
        let value = packages(&fixture("dpkg_status", &format!("{release}.status"))).unwrap();
        assert_eq!(value.split('\n').collect::<Vec<_>>(), want, "{release}");
        assert!(Fact::PackageVersions.can_print(&value), "{release}");
    }
}

#[test]
fn package_versions_reads_an_entry() {
    for (changes, want) in [
        (&[][..], "aa amd64 1 aa 1 installed"),
        // The third word of the status is the state.
        (
            &[("Status", "hold ok installed")],
            "aa amd64 1 aa 1 installed",
        ),
        (
            &[("Status", "deinstall ok installed")],
            "aa amd64 1 aa 1 installed",
        ),
        (
            &[("Status", "install ok unpacked")],
            "aa amd64 1 aa 1 unpacked",
        ),
        (
            &[("Status", "install reinstreq half-installed")],
            "aa amd64 1 aa 1 half-installed",
        ),
        (
            &[("Status", "install ok half-configured")],
            "aa amd64 1 aa 1 half-configured",
        ),
        // dpkg refuses the two trigger states without the field of their triggers.
        (
            &[("Status", "install ok triggers-awaited")],
            "aa amd64 1 aa 1 triggers-awaited",
        ),
        (
            &[("Status", "install ok triggers-pending")],
            "aa amd64 1 aa 1 triggers-pending",
        ),
        // dpkg refuses these too. The parser does not check the first two words of the status, the
        // value of `Multi-Arch`, or the epoch and revision of a version.
        (
            &[("Status", "bogus ok installed")],
            "aa amd64 1 aa 1 installed",
        ),
        (
            &[("Status", "install bogus installed")],
            "aa amd64 1 aa 1 installed",
        ),
        (&[("Multi-Arch", "bogus")], "aa amd64 1 aa 1 installed"),
        (&[("Version", "x:1")], "aa amd64 x:1 aa x:1 installed"),
        (&[("Version", "1-")], "aa amd64 1- aa 1- installed"),
        // Names and states have no case.
        (
            &[("Package", "Aa_X"), ("Status", "Install OK Installed")],
            "aa_x amd64 1 aa_x 1 installed",
        ),
        // Only a half-installed package can have no version.
        (
            &[("Status", "install ok half-installed"), ("Version", "")],
            "aa amd64 - aa - half-installed",
        ),
        (&[("Architecture", "")], "aa - 1 aa 1 installed"),
        // The source, and its version.
        (&[("Source", " ")], "aa amd64 1 aa 1 installed"),
        (&[("Source", "ss")], "aa amd64 1 ss 1 installed"),
        (&[("Source", "ss   (4)")], "aa amd64 1 ss 4 installed"),
        (
            &[("Source", "ss\t(4)")],
            "aa amd64 1 ss\\011(4) 4 installed",
        ),
        (&[("Source", "(4)")], "aa amd64 1 (4) 4 installed"),
        (&[("Source", "ss(4)")], "aa amd64 1 ss(4) 4 installed"),
        (&[("Source", "ss (4")], "aa amd64 1 ss 4 installed"),
        (&[("Source", "ss (4) x")], "aa amd64 1 ss 4 installed"),
        (&[("Source", "ss 4")], "aa amd64 1 ss 1 installed"),
        (&[("Source", "ss 4 (5)")], "aa amd64 1 ss 5 installed"),
        (&[("Source", "ss ( 4 )")], "aa amd64 1 ss 4 installed"),
        // Another byte than a printable one has an escape.
        (
            &[("Version", "1\u{e9}\\")],
            "aa amd64 1\\303\\251\\134 aa 1\\303\\251\\134 installed",
        ),
    ] {
        let value = packages(&package_entry(changes)).unwrap();
        assert_eq!(value, want, "{changes:?}");
        assert!(Fact::PackageVersions.can_print(&value), "{value}");
    }
    let forms = "\n \nPACKAGE : aa\nstatus:install ok installed\nVersion:\t1 \nConffiles:\n /etc/a 0\n\
                 Architecture:\n amd64\nVersion-Extra: x\n\n\n";
    assert_eq!(packages(forms).unwrap(), "aa amd64 1 aa 1 installed");
}

/// The lines are sorted by the bytes of the name and then of the architecture. A package with no
/// program on disk has none.
#[test]
fn package_versions_lists_the_installed_packages() {
    let entry =
        |name: &str, more: &[(&str, &str)]| package_entry(&[&[("Package", name)], more].concat());
    let same = ("Multi-Arch", "same");
    let status = [
        entry("b", &[same, ("Architecture", "arm64")]),
        entry("b", &[same, ("Architecture", "amd64"), ("Version", "2")]),
        entry("a.b", &[]),
        entry("a-b", &[]),
        entry("gone", &[("Status", "deinstall ok config-files")]),
        entry(
            "never",
            &[("Status", "unknown ok not-installed"), ("Version", "")],
        ),
        entry("a", &[]),
        // An entry with no program on disk may stand next to an installed one.
        entry(
            "a",
            &[
                ("Status", "unknown ok not-installed"),
                ("Architecture", "arm64"),
            ],
        ),
    ]
    .concat();
    let value = packages(&status).unwrap();
    assert_eq!(
        value.split('\n').collect::<Vec<_>>(),
        [
            "a amd64 1 a 1 installed",
            "a-b amd64 1 a-b 1 installed",
            "a.b amd64 1 a.b 1 installed",
            "b amd64 2 b 2 installed",
            "b arm64 1 b 1 installed",
        ]
    );
    assert!(Fact::PackageVersions.can_print(&value));
}

#[test]
fn package_versions_refuses_what_dpkg_refuses() {
    let line = "a line of the package status has an unexpected form";
    let name = "an entry of the package status has no package name or one that dpkg refuses";
    let status = "an entry of the package status has no status or an unknown one";
    let version = "an entry of the package status has no version or one that dpkg refuses";
    let field = "an entry of the package status repeats a field";
    let package = "the package status repeats a package";
    let none = "the package status names no installed package";
    let entry = package_entry;
    let good = entry(&[]);
    let with = |line: &str| format!("{line}\n{good}");
    let other = ("Architecture", "arm64");
    let same = ("Multi-Arch", "same");
    let config = ("Status", "deinstall ok config-files");
    for (text, want) in [
        (String::new(), none),
        ("\n\n".to_string(), none),
        (entry(&[config]), none),
        (with("no colon"), line),
        (with(": no name"), line),
        (with("two words: x"), line),
        (with("#padding"), line),
        (good.trim_end().to_string(), line),
        (entry(&[("Package", "")]), name),
        (entry(&[("Package", "a\"b")]), name),
        (entry(&[("Package", "-a")]), name),
        (entry(&[("Package", "a b")]), name),
        (entry(&[("Package", "\u{fffd}")]), name),
        (entry(&[("Status", " ")]), status),
        (entry(&[("Status", "install ok")]), status),
        (entry(&[("Status", "install ok installed x")]), status),
        (entry(&[("Status", "install ok bogus")]), status),
        (entry(&[("Version", "")]), version),
        (entry(&[("Version", " ")]), version),
        (entry(&[("Version", "1 2")]), version),
        (
            entry(&[("Version", ""), ("Status", "install ok unpacked")]),
            version,
        ),
        (entry(&[("Source", "()")]), version),
        (entry(&[("Source", "ss ()")]), version),
        (entry(&[("Source", "ss (4 5)")]), version),
        (with("Version: 1"), field),
        (with("STATUS: install ok installed"), field),
        // One name with two entries: each needs `Multi-Arch: same` and its own architecture.
        (good.repeat(2), package),
        (good.clone() + &entry(&[other]), package),
        (good.clone() + &entry(&[other, same]), package),
        (entry(&[other, same]) + &good, package),
        (good.clone() + &entry(&[other, config]), package),
    ] {
        assert_eq!(packages(&text), Err(ParseError(want)), "{text:?}");
    }
}

/// `dpkg-query` leaves out an entry with no status, and only warns about a line of blanks inside a
/// field. The parser refuses both.
#[test]
fn package_versions_refuses_two_forms_that_dpkg_accepts() {
    let good = package_entry(&[("Package", "bb")]);
    for (entry, want) in [
        (
            package_entry(&[("Status", "")]),
            "an entry of the package status has no status or an unknown one",
        ),
        (
            package_entry(&[("Description", "x\n a\n \n b")]),
            "a line of the package status has an unexpected form",
        ),
        (
            package_entry(&[("Description", "x\n \t")]),
            "a line of the package status has an unexpected form",
        ),
    ] {
        let text = entry + &good;
        assert_eq!(packages(&text), Err(ParseError(want)), "{text:?}");
    }
}

/// dpkg takes the later of two entries of one name and architecture in these cases. The parser
/// refuses them, so it never prints a state that another entry of the file contradicts.
#[test]
fn package_versions_refuses_a_repeated_architecture_that_dpkg_accepts() {
    let good = package_entry(&[]);
    let gone = package_entry(&[("Status", "unknown ok not-installed")]);
    let same = ("Multi-Arch", "same");
    for text in [
        good.clone() + &gone,
        gone.clone() + &good,
        package_entry(&[same]) + &package_entry(&[same, ("Version", "2")]),
    ] {
        assert_eq!(
            packages(&text),
            Err(ParseError("the package status repeats a package")),
            "{text:?}"
        );
    }
}

#[test]
fn package_versions_applies_the_journal() {
    for release in ["debian-13", "ubuntu-24.04"] {
        let status = fixture("dpkg_status", &format!("{release}.status"));
        let journal = recorded_journal(release);
        assert_eq!(journal.len(), 3, "{release}");
        for (files, state) in ["installed", "half-configured", "unpacked", "half-installed"]
            .into_iter()
            .enumerate()
        {
            let value = package_versions(&status, &journal[..files]).unwrap();
            let want = format!("seawall-fixture all 1.0 seawall-fixture-source 0.9 {state}");
            assert_eq!(value.lines().last(), Some(want.as_str()), "{release}");
            assert_eq!(value.lines().count(), 5, "{release}");
        }
    }
    let same = ("Multi-Arch", "same");
    let arm = ("Architecture", "arm64");
    let gone = [("Status", "unknown ok not-installed"), ("Version", "")];
    let one = package_entry(&[]);
    let pair = package_entry(&[same]) + &package_entry(&[same, arm]);
    let bb = package_entry(&[("Package", "bb")]);
    for (status, journal, want) in [
        // The last file counts.
        (
            one.clone(),
            vec![
                package_entry(&[("Version", "2")]),
                package_entry(&[("Version", "3")]),
            ],
            &["aa amd64 3 aa 3 installed"][..],
        ),
        // A package that was not there.
        (
            one.clone(),
            vec![bb.clone()],
            &["aa amd64 1 aa 1 installed", "bb amd64 1 bb 1 installed"],
        ),
        // A removal, with and without its settings left.
        (
            one.clone() + &bb,
            vec![package_entry(&gone)],
            &["bb amd64 1 bb 1 installed"],
        ),
        (
            one.clone() + &bb,
            vec![package_entry(&[("Status", "deinstall ok config-files")])],
            &["bb amd64 1 bb 1 installed"],
        ),
        // Another architecture takes the place of the package.
        (
            one.clone(),
            vec![package_entry(&[arm])],
            &["aa arm64 1 aa 1 installed"],
        ),
        // dpkg refuses this one, because two architectures are installed.
        (
            pair.clone(),
            vec![package_entry(&[])],
            &["aa amd64 1 aa 1 installed"],
        ),
        // One of a pair changes alone.
        (
            pair.clone(),
            vec![package_entry(&[same, arm, ("Version", "2")])],
            &["aa amd64 1 aa 1 installed", "aa arm64 2 aa 2 installed"],
        ),
        (
            pair,
            vec![package_entry(&[&[same, arm], &gone[..]].concat())],
            &["aa amd64 1 aa 1 installed"],
        ),
    ] {
        let value = package_versions(&status, &journal).unwrap();
        assert_eq!(value.split('\n').collect::<Vec<_>>(), want, "{journal:?}");
    }
    assert_eq!(
        package_versions(&one, &["#padding\n".to_string()]),
        Err(ParseError(
            "a line of the package status has an unexpected form"
        ))
    );
}

#[test]
fn no_secret_in_any_output() {
    let outputs = |text: &str| {
        vec![
            format!("{:?}", package_version(text)),
            format!("{:?}", package_versions(text, &[])),
            format!("{:?}", package_versions(text, &[text.to_string()])),
        ]
    };
    holds_no_secret(outputs);
    for name in fixture_names("apt_sources", "") {
        for out in outputs(&fixture("apt_sources", &name)) {
            assert!(!out.contains(TOKEN), "apt_sources/{name}: {out}");
        }
    }
}

#[test]
fn package_versions_never_panics_on_a_cut_file() {
    for name in fixture_names("dpkg_status", "") {
        if !name.contains(".status") && !name.contains(".updates.") {
            continue;
        }
        let whole = fixture("dpkg_status", &name);
        for cut in cuts(&whole) {
            value_or_error(Fact::PackageVersions, packages(&cut));
            value_or_error(Fact::PackageVersions, package_versions(&whole, &[cut]));
        }
    }
}
