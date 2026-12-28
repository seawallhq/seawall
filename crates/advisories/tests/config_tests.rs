//! Tests of the `[advisories]` table: its defaults, and every key at its edges.

use std::path::Path;

use advisories::config::{AdvisoriesConfig, ConfigError, Format};
use advisories::releases::RELEASES;

fn load(text: &str) -> Result<AdvisoriesConfig, ConfigError> {
    AdvisoriesConfig::from_table(text.parse().unwrap())
}

#[track_caller]
fn refused(text: &str) {
    let error = load(text).expect_err(text).to_string();
    assert!(error.starts_with("[advisories]: "), "{error}");
    assert!(error.len() <= 200, "{error}");
    assert!(
        error.bytes().all(|c| c == b' ' || c.is_ascii_graphic()),
        "{error}"
    );
}

fn source(release: &str, format: &str, url: &str) -> String {
    format!("{{ release = {release:?}, format = {format:?}, url = {url:?} }}")
}

fn debian(url: &str) -> String {
    format!("sources = [{}]", source("debian-13", "debian-tracker", url))
}

#[test]
fn an_empty_table_gives_every_default() {
    let config = AdvisoriesConfig::default();
    assert_eq!(load(""), Ok(config.clone()));
    assert_eq!(config.max_age_days, 7);
    assert_eq!(config.feed_dir, Path::new("/var/lib/seawall-feed"));
    let debian = "https://security-tracker.debian.org/tracker/data/json";
    let ubuntu = "https://security-metadata.canonical.com/osv/osv-all.tar.xz";
    let sources: Vec<_> = config
        .sources
        .iter()
        .map(|s| (s.release.id, s.format, s.url.as_str()))
        .collect();
    assert_eq!(
        sources,
        [
            ("debian-12", Format::DebianTracker, debian),
            ("debian-13", Format::DebianTracker, debian),
            ("ubuntu-20.04", Format::UbuntuOsv, ubuntu),
            ("ubuntu-22.04", Format::UbuntuOsv, ubuntu),
            ("ubuntu-24.04", Format::UbuntuOsv, ubuntu),
            ("ubuntu-26.04", Format::UbuntuOsv, ubuntu),
        ]
    );
}

#[test]
fn a_key_changes_only_its_own_value() {
    let config = load("max_age_days = 3").unwrap();
    let expected = AdvisoriesConfig {
        max_age_days: 3,
        ..AdvisoriesConfig::default()
    };
    assert_eq!(config, expected);
}

#[test]
fn max_age_days_is_1_to_60() {
    for days in [1, 60] {
        assert_eq!(
            load(&format!("max_age_days = {days}"))
                .unwrap()
                .max_age_days,
            days
        );
    }
    for bad in ["0", "61", "-1", "4294967297", "7.0", "\"7\"", "true"] {
        refused(&format!("max_age_days = {bad}"));
    }
}

#[test]
fn feed_dir_is_an_absolute_path() {
    let longest = format!("/{}", "a".repeat(199));
    for good in ["/", "/srv/feed", "/srv/..feed", "/srv/feed..", &longest] {
        assert_eq!(
            load(&format!("feed_dir = {good:?}")).unwrap().feed_dir,
            Path::new(good)
        );
    }
    for bad in [
        "",
        "feed",
        "./feed",
        "~/feed",
        "/..",
        "/srv/../etc",
        "/srv/..",
        &format!("{longest}a"),
    ] {
        refused(&format!("feed_dir = {bad:?}"));
    }
    refused(r#"feed_dir = "/srv\u0000""#);
    refused("feed_dir = 1");
}

#[test]
fn an_unknown_or_missing_key_is_refused() {
    refused("other = 1");
    refused("\"a\\nb\" = 1");
    refused(&format!("{} = 1", "x".repeat(10_000)));
    refused(
        r#"sources = [{ release = "debian-13", format = "debian-tracker", url = "https://feed.example/", other = 1 }]"#,
    );
    refused(r#"sources = [{ format = "debian-tracker", url = "https://feed.example/" }]"#);
    refused(r#"sources = [{ release = "debian-13", url = "https://feed.example/" }]"#);
    refused(r#"sources = [{ release = "debian-13", format = "debian-tracker" }]"#);
}

#[test]
fn sources_replace_the_default_ones() {
    // Debian 11 has no default source, and an operator can add one.
    let config = load(&format!(
        "sources = [{}, {}]",
        source("debian-11", "debian-tracker", "https://feed.example/a"),
        source("ubuntu-24.04", "ubuntu-osv", "https://feed.example/b"),
    ))
    .unwrap();
    let ids: Vec<_> = config
        .sources
        .iter()
        .map(|s| (s.release.id, s.format))
        .collect();
    assert_eq!(
        ids,
        [
            ("debian-11", Format::DebianTracker),
            ("ubuntu-24.04", Format::UbuntuOsv)
        ]
    );
}

#[test]
fn each_release_can_have_a_source() {
    let sources = RELEASES.map(|release| {
        let format = match release.id.split_once('-').unwrap().0 {
            "debian" => "debian-tracker",
            "ubuntu" => "ubuntu-osv",
            _ => "rpm-advisories",
        };
        source(release.id, format, "https://feed.example/")
    });
    let config = load(&format!("sources = [{}]", sources.join(", "))).unwrap();
    let releases: Vec<_> = config.sources.iter().map(|s| *s.release).collect();
    assert_eq!(releases, RELEASES);
}

#[test]
fn a_bad_list_of_sources_is_refused() {
    let one = source("debian-13", "debian-tracker", "https://feed.example/");
    refused("sources = []");
    refused(&format!("sources = [{}]", [one.as_str(); 14].join(", ")));
    refused("sources = 1");
    refused("sources = [1]");
    // Two sources of one release, also with another URL.
    let other = source("debian-13", "debian-tracker", "https://other.example/");
    refused(&format!("sources = [{one}, {other}]"));
    for (release, format) in [
        ("debian-13", "ubuntu-osv"),
        ("ubuntu-24.04", "debian-tracker"),
        ("rhel-9", "ubuntu-osv"),
        ("debian-13", "rpm-advisories"),
        ("debian-13", "osv"),
        ("debian-10", "debian-tracker"),
        ("ubuntu-26.10", "ubuntu-osv"),
        ("debian 13", "debian-tracker"),
    ] {
        refused(&format!(
            "sources = [{}]",
            source(release, format, "https://feed.example/")
        ));
    }
}

#[test]
fn a_url_is_https_with_a_host() {
    let longest = format!("https://feed.example/{}", "a".repeat(512 - 21));
    for good in [
        "https://feed.example",
        "https://feed.example:8443/a?b#c",
        "https://feed.example:1",
        "https://feed.example:443/",
        "https://feed.example:65535?a",
        "https://feed.example/a:b",
        "https://[::1]/",
        "https://[::1]:8443/",
        "https://[2001:db8::a]",
        "https://feed.example/[a]",
        "https://feed.example/a@b?c@d",
        &longest,
    ] {
        assert_eq!(load(&debian(good)).unwrap().sources[0].url, good);
    }
    for bad in [
        "",
        "http://feed.example/",
        "HTTPS://feed.example/",
        "ftp://feed.example/",
        "feed.example/",
        "https://",
        "https:///a",
        "https://?a",
        "https://#a",
        "https://:443/",
        "https://feed.example:/",
        "https://feed.example:",
        "https://feed.example:0/",
        "https://feed.example:65536/",
        "https://feed.example:000443/",
        "https://feed.example:+443/",
        "https://feed.example:-1/",
        "https://feed.example:44a/",
        "https://feed.example:1:2/",
        "https://::1/",
        "https://[::1/",
        "https://[::1]443/",
        "https://[::1]:/",
        "https://[]/",
        "https://[]:443/",
        "https://[feed.example]/data",
        "https://[:::]/",
        "https://[192.0.2.1]/",
        "https://[fe80::1%25eth0]/",
        "https://[[::1]]/",
        "https://[::1]]/",
        "https://feed.example]/",
        "https://feed[.example/",
        "https://feed.example[::1]/",
        "https://user@/",
        "https://user@feed.example/",
        "https://user:token@feed.example/data",
        "https://@feed.example/",
        "https://feed.example/a b",
        "https://feed.example/\n",
        "https://feed.example/\t",
        &format!("{longest}a"),
    ] {
        refused(&debian(bad));
    }
    refused(
        "sources = [{ release = \"debian-13\", format = \"debian-tracker\", url = \"https://feed.example/\u{e9}\" }]",
    );
}
