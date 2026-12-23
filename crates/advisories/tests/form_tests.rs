//! Tests of Seawall's form: what it accepts, and each refusal with its reason.

use std::collections::BTreeMap;

use advisories::form::{
    Channel, DataError, Entry, FORM_VERSION, MAX_ENTRIES, MAX_IDS, MAX_META_BYTES,
    MAX_RELEASE_FILE_BYTES, Meta, ReleaseFile, ReleaseMeta,
};
use serde_json::{Value, json};

fn entry(source: &str, version: &str) -> Value {
    json!({"source": source, "version": version, "channel": "free", "ids": ["CVE-2026-0001"]})
}

fn release_file(release: &str, entries: &[Value]) -> Value {
    json!({"form_version": 1, "release": release, "entries": entries})
}

/// A file of Ubuntu 24.04 with one entry.
fn one_entry() -> Value {
    release_file("ubuntu-24.04", &[entry("alpha", "1.0-1")])
}

fn meta() -> Value {
    json!({
        "form_version": 1,
        "generation": "20260102T030405Z",
        "releases": {
            "debian-13": {
                "url": "https://feed.example/data",
                "fetch_time": "2026-01-02T03:04:05Z",
                "feed_time": "2026-01-02T01:00:00Z",
                "data_time": "2026-01-02T01:00:00Z",
                "download_sha256": "a".repeat(64),
                "file_sha256": "0".repeat(64),
                "entries": 1,
            },
        },
    })
}

fn parse_file(value: &Value) -> Result<ReleaseFile, DataError> {
    ReleaseFile::parse(value.to_string().as_bytes())
}

fn parse_meta(value: &Value) -> Result<Meta, DataError> {
    Meta::parse(value.to_string().as_bytes())
}

/// The value with the one at the JSON pointer replaced, or removed for `None`.
fn with(mut value: Value, pointer: &str, new: Option<Value>) -> Value {
    let (parent, key) = pointer.rsplit_once('/').unwrap();
    let parent = value.pointer_mut(parent).unwrap();
    match (parent, new) {
        (Value::Object(map), Some(new)) => {
            map.insert(key.to_string(), new);
        }
        (Value::Object(map), None) => {
            map.remove(key).unwrap();
        }
        (parent, Some(new)) => parent[key.parse::<usize>().unwrap()] = new,
        (_, None) => panic!("{pointer} is not a key"),
    }
    value
}

#[track_caller]
fn invalid<T: std::fmt::Debug>(result: Result<T, DataError>, what: &str) {
    assert!(
        matches!(result, Err(DataError::Invalid(_))),
        "{what}: {result:?}"
    );
}

// --- Accepted --------------------------------------------------------------------------------

#[test]
fn a_release_file_parses_and_keeps_its_value() {
    let file = ReleaseFile {
        form_version: FORM_VERSION,
        release: "ubuntu-24.04".to_string(),
        entries: [("1.0-1", Channel::Free), ("1.0-1+esm1", Channel::UbuntuPro)]
            .map(|(version, channel)| Entry {
                source: "alpha".to_string(),
                version: version.to_string(),
                channel,
                ids: vec!["USN-1-1".to_string(), "CVE-2026-0001".to_string()],
            })
            .to_vec(),
    };
    let bytes = serde_json::to_vec(&file).unwrap();
    assert_eq!(ReleaseFile::parse(&bytes), Ok(file));
}

#[test]
fn a_meta_file_parses_and_keeps_its_value() {
    let release = |feed_time: Option<&str>, data_time: &str| ReleaseMeta {
        url: "https://feed.example/data".to_string(),
        fetch_time: "2026-01-02T03:04:05Z".to_string(),
        feed_time: feed_time.map(str::to_string),
        data_time: data_time.to_string(),
        download_sha256: "0123456789abcdef".repeat(4),
        file_sha256: "f".repeat(64),
        entries: 7,
    };
    let meta = Meta {
        form_version: FORM_VERSION,
        generation: "20260102T030405Z".to_string(),
        releases: BTreeMap::from([
            // The earlier time is the data time, whichever of the two it is.
            (
                "debian-12".to_string(),
                release(None, "2026-01-02T03:04:05Z"),
            ),
            (
                "debian-13".to_string(),
                release(Some("2026-01-01T00:00:00Z"), "2026-01-01T00:00:00Z"),
            ),
            (
                "ubuntu-24.04".to_string(),
                release(Some("2026-01-03T00:00:00Z"), "2026-01-02T03:04:05Z"),
            ),
        ]),
    };
    let bytes = serde_json::to_vec(&meta).unwrap();
    assert_eq!(Meta::parse(&bytes), Ok(meta));
}

#[test]
fn each_channel_has_its_word() {
    for (channel, word) in [
        (Channel::Free, "free"),
        (Channel::UbuntuPro, "ubuntu-pro"),
        (Channel::DebianElts, "debian-elts"),
    ] {
        assert_eq!(serde_json::to_value(channel).unwrap(), json!(word));
        assert_eq!(
            serde_json::from_value::<Channel>(json!(word)).unwrap(),
            channel
        );
    }
    let elts = with(one_entry(), "/release", Some(json!("debian-11")));
    let elts = with(elts, "/entries/0/channel", Some(json!("debian-elts")));
    assert_eq!(
        parse_file(&elts).unwrap().entries[0].channel,
        Channel::DebianElts
    );
}

// --- Missing ---------------------------------------------------------------------------------

#[test]
fn no_data_is_missing() {
    let missing = |error: DataError| assert!(matches!(error, DataError::Missing(_)), "{error:?}");
    missing(ReleaseFile::parse(b"").unwrap_err());
    missing(Meta::parse(b"").unwrap_err());
    missing(parse_file(&release_file("debian-13", &[])).unwrap_err());
    missing(parse_meta(&with(meta(), "/releases", Some(json!({})))).unwrap_err());
}

#[test]
fn a_release_with_no_entry_does_not_refuse_the_meta_file() {
    let meta = with(meta(), "/releases/debian-13/entries", Some(json!(0)));
    assert_eq!(parse_meta(&meta).unwrap().releases["debian-13"].entries, 0);
}

// --- Too large -------------------------------------------------------------------------------

#[track_caller]
fn too_large<T: std::fmt::Debug>(result: Result<T, DataError>) {
    assert!(matches!(result, Err(DataError::TooLarge(_))), "{result:?}");
}

/// The JSON of the value with spaces after it, up to the length.
fn padded(value: &Value, length: usize) -> Vec<u8> {
    let mut bytes = value.to_string().into_bytes();
    bytes.resize(length, b' ');
    bytes
}

#[test]
fn a_byte_over_the_limit_is_too_large() {
    ReleaseFile::parse(&padded(&one_entry(), MAX_RELEASE_FILE_BYTES)).unwrap();
    too_large(ReleaseFile::parse(&padded(
        &one_entry(),
        MAX_RELEASE_FILE_BYTES + 1,
    )));
    Meta::parse(&padded(&meta(), MAX_META_BYTES)).unwrap();
    too_large(Meta::parse(&padded(&meta(), MAX_META_BYTES + 1)));
}

#[test]
fn an_entry_over_the_limit_is_too_large() {
    let mut entries: Vec<Value> = (0..MAX_ENTRIES)
        .map(|n| entry("alpha", &format!("1.{n}")))
        .collect();
    let file = parse_file(&release_file("debian-13", &entries)).unwrap();
    assert_eq!(file.entries.len(), MAX_ENTRIES);
    entries.push(entry("beta", "1.0"));
    too_large(parse_file(&release_file("debian-13", &entries)));

    let count = |n: usize| with(meta(), "/releases/debian-13/entries", Some(json!(n)));
    parse_meta(&count(MAX_ENTRIES)).unwrap();
    too_large(parse_meta(&count(MAX_ENTRIES + 1)));
}

#[test]
fn an_id_over_the_limit_is_too_large() {
    let ids = |n: usize| {
        let ids: Vec<String> = (0..n).map(|n| format!("CVE-2026-{n}")).collect();
        with(one_entry(), "/entries/0/ids", Some(json!(ids)))
    };
    parse_file(&ids(MAX_IDS)).unwrap();
    too_large(parse_file(&ids(MAX_IDS + 1)));
}

// --- Unknown form ----------------------------------------------------------------------------

#[test]
fn another_form_version_is_an_unknown_form() {
    for version in [0_u64, 2, 4_294_967_297] {
        let version = Some(json!(version));
        let file = with(one_entry(), "/form_version", version.clone());
        // A later form can have keys that this one does not have, and lack others.
        let new_file = with(
            with(file.clone(), "/entries", None),
            "/new",
            Some(json!([1])),
        );
        for file in [file, new_file] {
            let error = parse_file(&file).unwrap_err();
            assert!(matches!(error, DataError::UnknownForm(_)), "{error:?}");
        }
        let meta = with(meta(), "/form_version", version);
        let new_meta = with(
            with(meta.clone(), "/releases", None),
            "/new",
            Some(json!([1])),
        );
        for meta in [meta, new_meta] {
            let error = parse_meta(&meta).unwrap_err();
            assert!(matches!(error, DataError::UnknownForm(_)), "{error:?}");
        }
    }
}

// --- Invalid ---------------------------------------------------------------------------------

#[test]
fn a_cut_or_longer_file_is_invalid() {
    let file = one_entry().to_string();
    for end in 1..file.len() {
        invalid(ReleaseFile::parse(&file.as_bytes()[..end]), &file[..end]);
    }
    invalid(
        ReleaseFile::parse(format!("{file} x").as_bytes()),
        "trailing bytes",
    );
    let meta = meta().to_string();
    for end in 1..meta.len() {
        invalid(Meta::parse(&meta.as_bytes()[..end]), &meta[..end]);
    }
    invalid(
        Meta::parse(format!("{meta}{meta}").as_bytes()),
        "trailing bytes",
    );
}

#[test]
fn an_unknown_missing_or_repeated_key_is_invalid() {
    for parent in ["", "/entries/0"] {
        let file = with(one_entry(), &format!("{parent}/new"), Some(json!(1)));
        invalid(parse_file(&file), parent);
    }
    for parent in ["", "/releases/debian-13"] {
        let meta = with(meta(), &format!("{parent}/new"), Some(json!(1)));
        invalid(parse_meta(&meta), parent);
    }
    for key in [
        "/form_version",
        "/release",
        "/entries",
        "/entries/0/source",
        "/entries/0/version",
        "/entries/0/channel",
        "/entries/0/ids",
    ] {
        invalid(parse_file(&with(one_entry(), key, None)), key);
    }
    for key in ["/form_version", "/generation", "/releases"] {
        invalid(parse_meta(&with(meta(), key, None)), key);
    }
    for key in [
        "url",
        "fetch_time",
        "data_time",
        "download_sha256",
        "file_sha256",
        "entries",
    ] {
        invalid(
            parse_meta(&with(meta(), &format!("/releases/debian-13/{key}"), None)),
            key,
        );
    }
    let twice = one_entry()
        .to_string()
        .replacen('{', r#"{"form_version":1,"#, 1);
    invalid(ReleaseFile::parse(twice.as_bytes()), "a repeated key");
    let twice = one_entry()
        .to_string()
        .replace(r#""source":"alpha""#, r#""source":"alpha","source":"beta""#);
    invalid(
        ReleaseFile::parse(twice.as_bytes()),
        "a repeated key of an entry",
    );
    let twice = meta().to_string().replacen('{', r#"{"form_version":1,"#, 1);
    invalid(Meta::parse(twice.as_bytes()), "a repeated key of meta.json");
}

#[test]
fn an_unknown_release_is_invalid() {
    for release in ["", "debian-10", "Debian-13", "ubuntu-26.10", "debian 13"] {
        invalid(
            parse_file(&with(one_entry(), "/release", Some(json!(release)))),
            release,
        );
        let releases = json!({release: meta()["releases"]["debian-13"]});
        invalid(
            parse_meta(&with(meta(), "/releases", Some(releases))),
            release,
        );
    }
}

#[test]
fn a_source_or_version_outside_its_form_is_invalid() {
    let source = |s: &str| parse_file(&release_file("debian-13", &[entry(s, "1.0-1")]));
    for good in ["a", "0ad", "g++-12", "linux-6.1", &"a".repeat(100)] {
        source(good).unwrap();
    }
    for bad in [
        "",
        "-a",
        ".a",
        "+a",
        "Alpha",
        "a_b",
        "a b",
        "a\n",
        "\u{e9}",
        &"a".repeat(101),
    ] {
        invalid(source(bad), bad);
    }
    let version = |v: &str| parse_file(&release_file("debian-13", &[entry("alpha", v)]));
    for good in ["0", "1:1.0-1", "1.0~rc1+dfsg-1~deb13u1", "1-2-3"] {
        version(good).unwrap();
    }
    for bad in [
        "", "1.0-", "a1", ":1.0", "x:1.0", "1.0-1_2", "1.0 1", "1.0\n",
    ] {
        invalid(version(bad), bad);
    }
}

#[test]
fn an_id_outside_its_form_is_invalid() {
    let ids = |ids: Value| parse_file(&with(one_entry(), "/entries/0/ids", Some(ids)));
    let long = format!("ABCDEFGH-{}", "x".repeat(40));
    for good in ["AB-1", "CVE-2026-0001", "DSA-1-1", "DLA-1.a:b", &long] {
        ids(json!([good])).unwrap();
    }
    for bad in [
        "",
        "CVE",
        "CVE-",
        "A-1",
        "ABCDEFGHI-1",
        "cve-1",
        "C1E-1",
        "-1",
        "CVE-1 2",
        "CVE-1_2",
        "CVE-1\n",
        &format!("{long}x"),
    ] {
        invalid(ids(json!([bad])), bad);
        invalid(ids(json!(["CVE-2026-0001", bad])), bad);
    }
    invalid(ids(json!([])), "no id");
}

#[test]
fn a_channel_of_the_other_distribution_is_invalid() {
    for (release, channel) in [
        ("debian-11", "ubuntu-pro"),
        ("debian-13", "ubuntu-pro"),
        ("ubuntu-20.04", "debian-elts"),
        ("ubuntu-24.04", "debian-elts"),
        ("debian-13", "Free"),
        ("debian-13", "pro"),
    ] {
        let file = with(one_entry(), "/release", Some(json!(release)));
        let file = with(file, "/entries/0/channel", Some(json!(channel)));
        invalid(parse_file(&file), channel);
    }
}

#[test]
fn a_repeated_entry_is_invalid() {
    let first = entry("alpha", "1.0-1");
    let pro = with(first.clone(), "/channel", Some(json!("ubuntu-pro")));
    let others = [
        first.clone(),
        pro,
        entry("alpha", "1.0-2"),
        entry("beta", "1.0-1"),
    ];
    parse_file(&release_file("ubuntu-24.04", &others)).unwrap();
    let other_ids = with(first.clone(), "/ids", Some(json!(["CVE-2026-0002"])));
    invalid(
        parse_file(&release_file("ubuntu-24.04", &[first, other_ids])),
        "a repeated entry",
    );
}

#[test]
fn two_spellings_of_one_version_are_a_repeated_entry() {
    for [a, b] in [["1.0-1", "0:1.0-1"], ["1.0-1", "1.0-01"], ["1.0", "1.0-0"]] {
        let (first, second) = (entry("alpha", a), entry("alpha", b));
        // Another entry between the two does not hide them.
        let entries = [first.clone(), entry("alpha", "2.0"), second.clone()];
        invalid(parse_file(&release_file("ubuntu-24.04", &entries)), b);
        let pro = with(second, "/channel", Some(json!("ubuntu-pro")));
        parse_file(&release_file("ubuntu-24.04", &[first.clone(), pro])).unwrap();
        let other = [first, entry("beta", b)];
        parse_file(&release_file("ubuntu-24.04", &other)).unwrap();
    }
}

#[test]
fn a_bad_field_of_the_meta_file_is_invalid() {
    for bad in [
        "",
        "20260102T030405",
        "20260102 030405Z",
        "2026-01-02T03:04:05Z",
        "20260102T03040aZ",
        "../20260102T0304",
    ] {
        invalid(
            parse_meta(&with(meta(), "/generation", Some(json!(bad)))),
            bad,
        );
    }
    let field = |key: &str, value: Value| {
        parse_meta(&with(
            meta(),
            &format!("/releases/debian-13/{key}"),
            Some(value),
        ))
    };
    for bad in [
        "",
        "http://feed.example/",
        "https://",
        "https:///data",
        "https://user:token@feed.example/data",
        "https://feed.example/a b",
        "https://feed.example:0/data",
        "https://feed.example:65536/data",
    ] {
        invalid(field("url", json!(bad)), bad);
    }
    field("url", json!("https://feed.example:65535/data")).unwrap();
    for key in ["fetch_time", "feed_time", "data_time"] {
        for bad in [
            "",
            "2026-01-02",
            "2026-02-30T00:00:00Z",
            "2026-01-02T01:00:00+00:00",
        ] {
            invalid(field(key, json!(bad)), key);
        }
    }
    for key in ["download_sha256", "file_sha256"] {
        for bad in [
            "a".repeat(63),
            "a".repeat(65),
            "A".repeat(64),
            "g".repeat(64),
        ] {
            invalid(field(key, json!(bad)), key);
        }
    }
    for bad in [json!(-1), json!(1.0), json!("1"), Value::Null] {
        invalid(field("entries", bad), "entries");
    }
}

#[test]
fn a_data_time_that_is_not_the_earlier_time_is_invalid() {
    let key = "/releases/debian-13/data_time";
    // The fetch time, which is later than the feed time, and a time of neither.
    for time in ["2026-01-02T03:04:05Z", "2026-01-02T00:59:59Z"] {
        invalid(parse_meta(&with(meta(), key, Some(json!(time)))), time);
    }
}

#[test]
fn without_a_feed_time_the_data_time_is_the_fetch_time() {
    // `null`, and no key at all.
    for feed_time in [Some(Value::Null), None] {
        let meta = with(meta(), "/releases/debian-13/feed_time", feed_time);
        invalid(parse_meta(&meta), "the data time is not the fetch time");
        let key = "/releases/debian-13/data_time";
        let meta = with(meta, key, Some(json!("2026-01-02T03:04:05Z")));
        let release = &parse_meta(&meta).unwrap().releases["debian-13"];
        assert_eq!(release.feed_time, None);
    }
}

// --- Messages and reasons --------------------------------------------------------------------

#[test]
fn a_message_is_one_short_line() {
    let hostile = format!("a\nb\u{1b}[31m\u{202e}{}", "x".repeat(10_000));
    let errors = [
        parse_file(&with(one_entry(), &format!("/{hostile}"), Some(json!(1)))).unwrap_err(),
        parse_file(&with(one_entry(), "/release", Some(json!(hostile)))).unwrap_err(),
        parse_file(&with(
            one_entry(),
            "/entries/0/source",
            Some(json!(hostile)),
        ))
        .unwrap_err(),
        parse_file(&with(
            one_entry(),
            "/entries/0/version",
            Some(json!(hostile)),
        ))
        .unwrap_err(),
        parse_meta(&with(meta(), "/generation", Some(json!(hostile)))).unwrap_err(),
    ];
    for error in errors {
        let message = error.to_string();
        assert!(!message.is_empty() && message.len() <= 200, "{message}");
        assert!(
            message.bytes().all(|c| c == b' ' || c.is_ascii_graphic()),
            "{message}"
        );
        assert!(message.contains(r"a\nb\u{1b}[31m\u{202e}x"), "{message}");
    }
}

#[test]
fn each_error_has_a_reason_of_the_record() {
    let text = String::new;
    for (error, reason) in [
        (DataError::Missing(text()), "no_advisory_data"),
        (DataError::Stale(text()), "advisory_data_stale"),
        (DataError::TooLarge(text()), "advisory_parse_failed"),
        (DataError::UnknownForm(text()), "advisory_parse_failed"),
        (DataError::Invalid(text()), "advisory_parse_failed"),
    ] {
        assert_eq!(error.reason(), reason);
        assert!(evidence::REASONS.contains(&reason), "{reason}");
    }
}
