//! The readers of the request, of the lists and of the answers of the Debian archive.

use crate::support;

use std::collections::BTreeSet;
use std::io::{self, Read};

use copy_fetch::lists::{
    Release, first_seen, packages, packed_packages, valid_pool_path, versions,
};
use copy_fetch::request::{self, Action, Arch, Item, MAX_PACKAGES, MAX_REQUEST, Request};
use copy_fetch::web::file_limits;
use generated_input::proptest::prelude::*;
use generated_input::{check, edited, read};
use support::{request, xz};

const LIST: &str = include_str!("fixtures/bookworm-security.InRelease");

fn items(text: &str) -> Result<Vec<Item>, String> {
    match Request::parse(text.as_bytes())?.action {
        Action::Fetch(fetch) => Ok(fetch.items),
        Action::Remove => Ok(Vec::new()),
    }
}

#[test]
fn a_request_in_another_form_is_refused() {
    let good = request(
        "debian 13",
        &["bash amd64 5.2-1 20260229", "bash i386 5.2-1 -"],
    );
    assert_eq!(items(&good).unwrap().len(), 2);
    let repeated = request("debian 13", &["bash amd64 5.2-1 -", "bash amd64 5.2-2 -"]);
    let many: Vec<String> = (0..=MAX_PACKAGES)
        .map(|n| format!("p{n} amd64 1 -"))
        .collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    for bad in [
        String::new(),
        good.replace("fetch 1", "fetch 2"),
        good.replace("\nend\n", "\n"),
        good.replace("\nend\n", "\nend"),
        format!("{good}end\n"),
        good.replace("c-1", "c-"),
        good.replace("c-1", "c-../x"),
        good.replace("c-1", "lock"),
        good.replace("c-1", &format!("c-{}", "a".repeat(39))),
        good.replace("debian 13", "debian 11"),
        good.replace("arch amd64", "arch i386"),
        good.replace("20261216T120000Z", "20261216T240000Z"),
        good.replace("20261216T120000Z", "20261316T120000Z"),
        good.replace("time ", "key x\ntime "),
        good.replace("package bash i386", "content bash i386"),
        "seawall-copy-fetch 1\nremove c-1\ncopy c-2\nend\n".to_owned(),
        "seawall-copy-fetch 1\nremove ..\nend\n".to_owned(),
        repeated,
        request("debian 13", &many),
    ] {
        let short: String = bad.chars().take(200).collect();
        assert!(items(&bad).is_err(), "{short}");
    }
}

/// A caller that sent its request and keeps the connection open.
struct Open;

impl Read for Open {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("the program waits for more"))
    }
}

#[test]
fn a_request_ends_at_its_last_line_and_at_the_limit() {
    let whole = request("debian 13", &["bash amd64 1 -"]);
    let of = |text: &str| request::read(text.as_bytes().chain(Open)).unwrap();
    assert_eq!(of(&whole), whole.as_bytes());
    let long = "x".repeat(2 * MAX_REQUEST);
    assert_eq!(of(&long).len(), MAX_REQUEST + 1);
}

#[test]
fn a_package_in_another_form_is_a_gap_with_its_line_number() {
    for line in [
        "../bash amd64 1 -",
        "ba/sh amd64 1 -",
        "Bash amd64 1 -",
        "b%2fsh amd64 1 -",
        "bash amd64 1/../2 -",
        "bash amd64 v1 -",
        "bash amd64 1?x -",
        "bash riscv64 1 -",
        "bash amd64 1 20260230",
        "bash amd64 1 2026-01-02",
        "bash amd64 1",
        "bash amd64 1 - more",
        "bash  amd64 1 -",
        "",
    ] {
        let found = items(&request("debian 13", &["dash amd64 1 -", line])).unwrap();
        assert_eq!(found[1..], [Item::Malformed(7)], "{line}");
    }
}

#[test]
fn a_path_stays_below_the_pool() {
    assert!(valid_pool_path(
        "pool/main/g/gcc/libstdc++6_1%3a2.0~rc1_amd64.deb"
    ));
    for bad in [
        "/pool/main/a.deb",
        "dists/a.deb",
        "pool/../../request",
        "pool/./a.deb",
        "pool//a.deb",
        "pool/main/",
        "pool/main/a b.deb",
        "pool/main/a.deb?x",
        "pool/main/a\\b",
        "pool/main/é.deb",
    ] {
        assert!(!valid_pool_path(bad), "{bad}");
    }
}

#[test]
fn only_a_usable_time_of_the_right_archive_counts() {
    let answer = |infos: &str| {
        format!(
            r#"{{"result":[{{"architecture":"arm64","hash":"a"}},{{"architecture":"amd64","hash":"b"}}],
            "fileinfo":{{"a":[{{"archive_name":"debian","first_seen":"20200101T000000Z"}}],"b":[{infos}]}}}}"#
        )
    };
    let info = |archive: &str, seen: &str| {
        format!(r#"{{"archive_name":"{archive}","first_seen":"{seen}"}}"#)
    };
    let seen = |infos: &[String]| {
        let seen = first_seen(answer(&infos.join(",")).as_bytes(), Arch::Amd64).unwrap();
        seen.map(|moment| moment.to_string())
    };
    let (early, late) = ("20260906T183022Z", "20260907T023910Z");
    assert_eq!(seen(&[info("debian", late)]).as_deref(), Some(late));
    let both = [info("debian", late), info("debian", early)];
    assert_eq!(seen(&both).as_deref(), Some(early));
    let both = [info("debian", early), info("debian-security", late)];
    assert_eq!(seen(&both).as_deref(), Some(late));
    for (archive, time) in [
        ("debian-ports", early),
        ("../debian", early),
        ("debian", "20260906T183022Z/../.."),
        ("debian", "2026-09-06T18:30:22Z"),
        ("debian", "20260906"),
        ("debian", ""),
    ] {
        assert_eq!(seen(&[info(archive, time)]), None, "{archive} {time}");
    }
    for bad in ["", "[]", "{}", r#"{"result":[{}]}"#, r#"{"result":{}}"#] {
        assert!(versions(bad.as_bytes()).is_err(), "{bad}");
        assert!(first_seen(bad.as_bytes(), Arch::Amd64).is_err(), "{bad}");
    }
}

/// A list with a package of each name.
fn list(names: &[&str]) -> String {
    let one = |name: &&str| {
        format!(
            "Package: {name}\nVersion: 1.0-1\nArchitecture: amd64\nDescription: one\n Package: x\nFilename: pool/{name}.deb\nSize: 5\nSHA256: {}\n\n",
            "0a".repeat(32)
        )
    };
    names.iter().map(one).collect()
}

#[test]
fn a_large_file_has_the_time_that_it_needs() {
    // A debug package of the Debian kernel, on a slow line.
    let size = 1_041_404_444;
    let seconds = file_limits(size).time.as_secs();
    assert!(seconds > size / 700_000, "{seconds}");
    // The service ends a run after an hour.
    assert!(seconds < 3600, "{seconds}");
}

#[test]
fn unpacking_stops_at_the_signed_size() {
    let names = BTreeSet::from(["bash"]);
    let text = list(&["dash", "bash"]);
    let packed = xz(text.as_bytes());
    let of = |size: usize| packed_packages(&packed[..], size as u64, &names);
    assert_eq!(of(text.len()).unwrap().len(), 1);
    assert!(of(text.len() - 1).is_err());
    assert!(of(text.len() + 1).is_err());
    // 2 MB of empty lines in a few bytes.
    let bomb = xz(&vec![b'\n'; 2_000_000]);
    assert!(packed_packages(&bomb[..], 1000, &names).is_err());
    assert!(packed_packages(&packed[..packed.len() / 2], text.len() as u64, &names).is_err());
}

#[test]
fn no_wanted_package_of_a_list_is_lost_without_an_error() {
    let names = BTreeSet::from(["bash", "zsh"]);
    let texts = vec![
        list(&["bash", "dash", "zsh", "curl"]),
        list(&["zsh", "zsh"]),
    ];
    check(500, edited(texts), |text| {
        let read = read("lists", &text, || packages(text.as_bytes(), &names));
        if let Ok(entries) = read {
            let wanted = |line: &&str| {
                let name = line.strip_prefix("Package:").map(str::trim);
                name.is_some_and(|name| names.contains(name))
            };
            // A carriage return at the end belongs to the value, and is trimmed like a blank.
            let lines = text.split('\n').filter(wanted).count();
            prop_assert_eq!(entries.len(), lines);
            for entry in entries {
                prop_assert!(valid_pool_path(&entry.path));
            }
        }
        Ok(())
    });
}

#[test]
fn no_file_of_a_signed_list_is_lost_without_an_error() {
    let start = LIST.find("Origin:").unwrap();
    let end = LIST.find("\n-----BEGIN PGP SIGNATURE").unwrap();
    let text = &LIST[start..end];
    let whole = Release::parse(text).unwrap();
    assert_eq!(whole.codename.as_deref(), Some("bookworm-security"));
    check(300, edited(vec![text.to_owned()]), |text| {
        if let Ok(release) = read("release", &text, || Release::parse(&text)) {
            let mut lines = text
                .split('\n')
                .skip_while(|line| !line.starts_with("SHA256:"));
            lines.next();
            // An empty line does not end the field for the reader.
            let files = lines
                .take_while(|line| line.is_empty() || line.starts_with(' '))
                .filter(|line| !line.is_empty());
            prop_assert_eq!(release.files.len(), files.count());
        }
        Ok(())
    });
}

#[test]
fn no_package_of_a_request_is_lost_without_an_error() {
    let packages = [
        "bash amd64 5.2-1 20260101",
        "libc6 i386 2.41-12 -",
        "x all 1:1 -",
    ];
    let texts = vec![
        request("debian 13", &packages),
        request("ubuntu 24.04", &packages),
    ];
    check(500, edited(texts), |text| {
        if let Ok(items) = read("request", &text, || items(&text)) {
            let lines = text.split('\n').filter(|line| line.starts_with("package "));
            prop_assert_eq!(items.len(), lines.count());
        }
        Ok(())
    });
}
