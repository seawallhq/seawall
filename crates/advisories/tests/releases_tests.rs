//! Tests of the release list, against the table "Releases" of the design too.

use std::fs;
use std::path::Path;

use advisories::config::AdvisoriesConfig;
use advisories::releases::{Feed, RELEASES, by_id, by_os_release};

#[test]
fn the_list_has_every_release() {
    assert_eq!(
        RELEASES.map(|r| r.id),
        [
            "debian-11",
            "debian-12",
            "debian-13",
            "ubuntu-20.04",
            "ubuntu-22.04",
            "ubuntu-24.04",
            "ubuntu-26.04",
            "rhel-9",
            "rhel-10",
            "rocky-9",
            "rocky-10",
            "almalinux-9",
            "almalinux-10",
        ]
    );
}

#[test]
fn each_release_is_found_by_its_two_names() {
    for release in &RELEASES {
        assert_eq!(by_id(release.id), Some(release));
        assert_eq!(by_os_release(release.os_release), Some(release));
    }
    for unknown in [
        "",
        "debian",
        "debian-10",
        "debian 10",
        "ubuntu-26.10",
        "Debian 13",
        "rocky 8",
        "rocky 9.9.1",
    ] {
        assert_eq!(by_id(unknown), None, "{unknown}");
        assert_eq!(by_os_release(unknown), None, "{unknown}");
    }
    assert_eq!(by_id("debian 13"), None);
    assert_eq!(by_os_release("debian-13"), None);
    // The fact of a server has the minor release too.
    assert_eq!(by_os_release("rocky 9.9"), by_id("rocky-9"));
}

/// The back-quoted names of a cell.
fn names(cell: &str) -> Vec<&str> {
    cell.split('`').skip(1).step_by(2).collect()
}

#[test]
fn the_design_has_the_same_rows() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/designs/check_library_advisories.md");
    let design = fs::read_to_string(path).unwrap();
    let section = design.split("\n### Releases\n").nth(1).unwrap();
    let section = section.split("\n### ").next().unwrap();
    let rows: Vec<Vec<&str>> = section
        .lines()
        .filter(|line| line.starts_with("| `"))
        .map(|line| line.trim_matches('|').split(" | ").map(str::trim).collect())
        .filter(|row: &Vec<&str>| row.last() == Some(&"built"))
        .collect();
    assert_eq!(rows.len(), RELEASES.len());

    let defaults = AdvisoriesConfig::default().sources;
    for (row, release) in rows.iter().zip(&RELEASES) {
        assert_eq!(names(row[0]), [release.id]);
        assert_eq!(names(row[1]), [release.os_release]);
        assert_eq!(names(row[2]), [release.suite]);
        let (key, free, pro) = match release.feed {
            Feed::DebianTracker { key } => (vec![key], vec![], vec![]),
            Feed::UbuntuOsv { free, pro } => (vec![], vec![free], pro.to_vec()),
            Feed::Rpm => (vec![], vec![], vec![]),
        };
        assert_eq!(names(row[3]), key);
        assert_eq!(names(row[4]), free);
        assert_eq!(names(row[5]), pro);
        let has_default = defaults.iter().any(|source| source.release == release);
        assert_eq!(row[6] == "Yes", has_default, "{}", release.id);
    }
}
