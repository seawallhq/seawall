//! The parser of `package_origins`: which archives and which lists belong to a release, and which
//! installed packages these lists have.

mod common;

use protocol::facts::Fact;
use protocol::parse::ParseError;
use protocol::parse::apt_lists::{Origins, is_of_release, lists, release_prefix};
use protocol::parse::os_release::codename;

use common::fixture;

/// A list is read in pieces of this size, so that lines and fields go over the edge of a piece.
const PIECE: usize = 7;

fn origins(installed: &str, lists: &[&str]) -> String {
    let mut origins = Origins::new(installed);
    for list in lists {
        for piece in list.as_bytes().chunks(PIECE) {
            origins.read(piece);
        }
        origins.end_of_list();
    }
    let value = origins.value();
    assert!(Fact::PackageOrigins.can_print(&value), "{value}");
    value
}

#[test]
fn the_archives_of_a_release() {
    let text = |origin: &str, suite: &str, codename: &str| {
        format!(
            "Origin: {origin}\nLabel: x\nSuite: {suite}\nCodename: {codename}\nMD5Sum:\n a 1 b\n"
        )
    };
    for (release, origin, suite, name, want) in [
        ("trixie", "Debian", "stable", "trixie", true),
        ("trixie", "Debian", "stable-updates", "trixie-updates", true),
        (
            "trixie",
            "Debian",
            "stable-security",
            "trixie-security",
            true,
        ),
        (
            "trixie",
            "Debian Backports",
            "stable-backports",
            "trixie-backports",
            false,
        ),
        ("trixie", "Debian", "testing", "forky", false),
        // A suite that says it is the release does not make another codename the release.
        ("trixie", "Debian", "trixie", "forky", false),
        ("noble", "Ubuntu", "noble", "noble", true),
        ("noble", "Ubuntu", "noble-updates", "noble", true),
        ("noble", "Ubuntu", "noble-security", "noble", true),
        ("noble", "Ubuntu", "noble-proposed", "noble", false),
        ("focal", "Ubuntu", "focal-backports", "focal", false),
        ("noble", "Ubuntu", "jammy-updates", "jammy", false),
        ("jammy", "LP-PPA-deadsnakes", "jammy", "jammy", false),
        ("focal", "UbuntuESM", "focal-infra-security", "focal", true),
        ("focal", "UbuntuESM", "focal-infra-updates", "focal", true),
        (
            "noble",
            "UbuntuESMApps",
            "noble-apps-security",
            "noble",
            true,
        ),
        (
            "noble",
            "UbuntuESMApps",
            "noble-apps-updates",
            "noble",
            true,
        ),
        ("noble", "UbuntuESMApps", "noble-updates", "noble", false),
        ("jammy", "UbuntuFIPSUpdates", "jammy-updates", "jammy", true),
        ("jammy", "UbuntuFIPSUpdates", "jammy", "jammy", false),
        ("jammy", "UbuntuRealtimeKernel", "jammy", "jammy", true),
    ] {
        let got = is_of_release(&text(origin, suite, name), release);
        assert_eq!(got, want, "{release}: {origin} {suite} {name}");
    }
    let twice = format!("Origin: Other\n{}", text("Debian", "stable", "trixie"));
    assert!(!is_of_release(&twice, "trixie"));
    let updates = fixture("apt_lists", "debian-13.trixie-updates.InRelease");
    assert!(is_of_release(&updates, "trixie") && !is_of_release(&updates, "bookworm"));
    let backports = fixture("apt_lists", "ubuntu-22.04.jammy-backports.InRelease");
    assert!(!is_of_release(&backports, "jammy"));
}

#[test]
fn the_lists_of_a_release() {
    const NONE: ParseError = ParseError("there is no package list of the release");
    const COMPRESSED: ParseError =
        ParseError("a package list of the release is there only compressed");
    let archives = [
        ("h_debian_dists_trixie_", true),
        ("h_debian_dists_trixie-updates_", true),
        ("h_debian_dists_trixie-backports_", false),
        // A flat archive whose prefix is the start of another one, and the other way round.
        ("h_", false),
        ("h_debian_dists_trixie_flat_", false),
    ];
    let main = "h_debian_dists_trixie_main_binary-amd64_Packages";
    let gz = &format!("{main}.gz");
    let index = &format!("{main}.diff_Index");
    let index_gz = &format!("{main}.diff_Index.gz");
    let updates = "h_debian_dists_trixie-updates_main_binary-amd64_Packages";
    let foreign = [
        "h_debian_dists_trixie-backports_main_binary-amd64_Packages",
        "h_debian_dists_trixie-backports_main_binary-amd64_Packages.lz4",
        "h_debian_dists_trixie_flat_Packages",
        "h_Packages",
        "other_Packages",
        "h_debian_dists_trixie_main_i18n_Translation-en",
        "h_debian_dists_trixie_InRelease",
        "lock",
    ];
    for (own, want) in [
        (&[main, updates][..], Ok(&[main, updates][..])),
        // APT keeps the index of the patches beside a whole list.
        (&[main, index, index_gz], Ok(&[main])),
        (&[gz, main], Ok(&[main])),
        (&[gz], Err(COMPRESSED)),
        (&[updates, gz], Err(COMPRESSED)),
        (&[], Err(NONE)),
        (&[index], Err(NONE)),
    ] {
        let names = foreign.iter().chain(own).map(|name| name.to_string());
        let names: Vec<String> = names.collect();
        let want = want.map(<[&str]>::to_vec);
        assert_eq!(lists(&names, &archives), want, "{own:?}");
    }
    let names = [main.to_string()];
    let prefix = "h_debian_dists_trixie_";
    let two = |a: bool, b: bool| lists(&names, &[(prefix, a), (prefix, b)]);
    assert_eq!(two(true, true), Ok(vec![main]));
    assert_eq!(two(true, false), Err(NONE));

    assert_eq!(release_prefix("h_x_InRelease"), Some("h_x_"));
    assert_eq!(release_prefix("h_x_Release"), Some("h_x_"));
    for name in ["h_x_Release.gpg", "InRelease", "h_x_Packages"] {
        assert_eq!(release_prefix(name), None, "{name}");
    }
}

#[test]
fn the_packages_that_a_list_has() {
    let list = fixture("apt_lists", "debian-13.trixie-updates.Packages");
    let installed = "a all 1 a 1 installed\n\
                     tzdata all 2026f-0+deb13u1 tzdata 2026f-0+deb13u1 installed\n\
                     tzdata amd64 2026f-0+deb13u1 tzdata 2026f-0+deb13u1 installed\n\
                     tzdata-legacy all 2026e-0+deb13u1 tzdata 2026e-0+deb13u1 unpacked";
    assert_eq!(
        origins(installed, &[&list]),
        "a all 1 other\n\
         tzdata all 2026f-0+deb13u1 distribution\n\
         tzdata amd64 2026f-0+deb13u1 other\n\
         tzdata-legacy all 2026e-0+deb13u1 other"
    );

    let installed = "a all 1.2 a 1.2 installed";
    let entry = "Package: a\nArchitecture: all\nVersion: 1.2\n";
    let long = "x".repeat(5000);
    for (lists, found) in [
        (vec![entry.to_string()], true),
        (vec![format!("Description: {long}\n a\n{entry}")], true),
        (
            vec!["\n\nversion:1.2\nPACKAGE:  a\nArchitecture:\tall\n\n".to_string()],
            true,
        ),
        // A list that is cut inside the version of another build.
        (
            vec!["Package: a\nArchitecture: all\nVersion: 1.2".into()],
            false,
        ),
        // The fields of two entries, or of two lists, are not one package.
        (
            vec!["Package: a\nArchitecture: all\n\nVersion: 1.2\n".into()],
            false,
        ),
        (
            vec![
                "Package: a\nArchitecture: all\n".into(),
                "Version: 1.2\n".into(),
            ],
            false,
        ),
        (vec![format!("{entry}Version: 1.2\n")], false),
        (
            vec![format!(
                "Package: a\nArchitecture: all\nVersion: 1.2{long}\n"
            )],
            false,
        ),
        // The next entry counts again.
        (vec![format!("{entry}Version: 9\n\n{entry}")], true),
        (
            vec!["Package-Type: a\nArchitecture: all\nVersion: 1.2\n".to_string()],
            false,
        ),
        (Vec::new(), false),
    ] {
        let lists: Vec<&str> = lists.iter().map(String::as_str).collect();
        let origin = if found { "distribution" } else { "other" };
        let got = origins(installed, &lists);
        assert_eq!(got, format!("a all 1.2 {origin}"), "{lists:?}");
    }
}

#[test]
fn the_codename_of_a_release() {
    for (text, want) in [
        ("ID=debian\nVERSION_CODENAME=trixie\n", Some("trixie")),
        (
            "VERSION_CODENAME=\"jammy\"\nUBUNTU_CODENAME=jammy\n",
            Some("jammy"),
        ),
        ("ID=debian\n", None),
        ("VERSION_CODENAME=\n", None),
        ("VERSION_CODENAME=a\nVERSION_CODENAME=a\n", None),
    ] {
        assert_eq!(codename(text), want, "{text:?}");
    }
}
