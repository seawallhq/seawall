//! Tests of the import of OSV records: one case or more for each rule of "Structured import (OSV)"
//! in docs/designs/models_local_operation.md. Every record is synthetic.

use std::fs;
use std::path::Path;

use advisories::releases::{Feed, RELEASES};
use checks::Library;
use checks::draft::{DISTRIBUTIONS, DraftError, Map, Triple, render};
use checks::osv::{Import, OsvError, SkipReason, Skipped, convert};
use serde_json::{Value, json};

fn repo_file(path: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn fixture(name: &str) -> String {
    repo_file(&format!("crates/checks/tests/fixtures/osv/{name}"))
}

/// Maps `libde265`, and `curl` for the cases with a second package.
fn map() -> Map {
    [("libde265", "libde265-0"), ("curl", "curl")]
        .map(|(source, binary)| (source.to_string(), vec![binary.to_string()]))
        .into()
}

fn triple(package: &str, distribution: &str, fixed_version: &str) -> Triple {
    Triple {
        package: package.to_string(),
        distribution: distribution.to_string(),
        fixed_version: fixed_version.to_string(),
    }
}

fn skipped(package: &str, ecosystem: &str, reason: SkipReason) -> Skipped {
    Skipped {
        package: package.to_string(),
        ecosystem: ecosystem.to_string(),
        reason,
    }
}

/// An entry with these ranges.
fn entry(package: &str, ecosystem: &str, ranges: Value) -> Value {
    json!({"package": {"name": package, "ecosystem": ecosystem}, "ranges": ranges})
}

/// One range of type `ECOSYSTEM`.
fn range(events: Value) -> Value {
    json!({"type": "ECOSYSTEM", "events": events})
}

/// An entry of `libde265` on Debian 13 with one range of these events.
fn debian(events: Value) -> Value {
    entry("libde265", "Debian:13", json!([range(events)]))
}

/// An entry of a package that is affected from the start and fixed in a version.
fn fixed(package: &str, ecosystem: &str, version: &str) -> Value {
    let events = json!([{"introduced": "0"}, {"fixed": version}]);
    entry(package, ecosystem, json!([range(events)]))
}

/// The entry with a list of affected versions.
fn listing(mut entry: Value, versions: Value) -> Value {
    entry["versions"] = versions;
    entry
}

fn convert_entries(entries: &[Value]) -> Result<Import, OsvError> {
    convert(
        &json!({"id": "EXAMPLE-1", "affected": entries}).to_string(),
        &map(),
    )
}

/// Both orders of the entries give an error of this reason.
fn refused(reason: &str, entries: &[Value]) {
    let mut reversed = entries.to_vec();
    reversed.reverse();
    for order in [entries, &reversed] {
        let result = convert_entries(order);
        let error = result.expect_err(&format!("{order:?}"));
        assert_eq!(error.reason(), reason, "{error}: {order:?}");
    }
}

/// The entries give the version 5 for `libde265` on Debian 13 and skip nothing.
fn gives_five(entries: &[Value]) {
    let import = convert_entries(entries).unwrap_or_else(|e| panic!("{e}: {entries:?}"));
    assert_eq!(import.triples, [triple("libde265", "debian 13", "5")]);
    assert_eq!(import.skipped, []);
}

fn no_fixed(entries: &[Value]) -> Vec<Skipped> {
    match convert_entries(entries) {
        Err(OsvError::NoFixed(skipped)) => skipped,
        other => panic!("{other:?}: {entries:?}"),
    }
}

/// The text is refused as `osv_invalid`. Gives the message.
fn invalid_text(text: &str) -> String {
    match convert(text, &map()) {
        Err(error @ OsvError::Invalid(_)) => error.to_string(),
        other => panic!("{other:?}: {}", text.chars().take(300).collect::<String>()),
    }
}

/// The record with one key set to a value is refused as `osv_invalid`.
fn invalid_with(pointer: &str, key: &str, value: Value) -> String {
    let mut record = json!({
        "id": "EXAMPLE-1",
        "schema_version": "1.9.2",
        "affected": [listing(fixed("libde265", "Debian:13", "5"), json!(["4"]))],
    });
    convert(&record.to_string(), &map()).expect("the record is valid before the change");
    let object = record
        .pointer_mut(pointer)
        .unwrap()
        .as_object_mut()
        .unwrap();
    object.insert(key.to_string(), value);
    invalid_text(&record.to_string())
}

#[test]
fn the_records_of_the_range_package_give_the_versions_of_the_range() {
    let machines: toml::Table = repo_file("range/machines.toml").parse().unwrap();
    for (image, id, distribution, version) in [
        ("debian", "EXAMPLE-DEBIAN-1", "debian 13", "1.1.3-0+deb13u1"),
        (
            "ubuntu",
            "EXAMPLE-UBUNTU-1",
            "ubuntu 24.04",
            "1.0.15-1ubuntu0.2",
        ),
    ] {
        let pinned = machines["image"][image]["fixed_version"].as_str();
        assert_eq!(pinned, Some(version));
        let import = convert(&fixture(&format!("{image}.json")), &map()).unwrap();
        assert_eq!(
            import,
            Import {
                id: id.to_string(),
                triples: vec![triple("libde265", distribution, version)],
                skipped: vec![],
            }
        );
        let text = render("libde265-dsa", &import.triples, &map()).unwrap();
        let library = Library::parse_area("packages", &text).unwrap();
        let check = library.check("libde265-dsa").unwrap();
        assert_eq!(check.needed_reads()[0].words, ["libde265-0"]);
    }
}

#[test]
fn an_entry_that_needs_a_subscription_is_skipped() {
    let import = convert(&fixture("ubuntu-pro.json"), &map()).unwrap();
    assert_eq!(
        import.triples,
        [triple("libde265", "ubuntu 24.04", "1.0.15-1ubuntu0.2")]
    );
    assert_eq!(
        import.skipped,
        [skipped(
            "libde265",
            "Ubuntu:Pro:18.04:LTS",
            SkipReason::OtherEcosystem
        )]
    );
}

#[test]
fn every_release_that_a_draft_can_name_is_read() {
    let mut read = Vec::new();
    for release in RELEASES {
        let ecosystems = match release.feed {
            Feed::DebianTracker { .. } => vec![release.os_release.replace("debian ", "Debian:")],
            // The import reads no ecosystem of these releases.
            Feed::Rpm => continue,
            Feed::UbuntuOsv { free, .. } => {
                vec![free.to_string(), free.trim_end_matches(":LTS").to_string()]
            }
        };
        for ecosystem in ecosystems {
            let result = convert_entries(&[fixed("libde265", &ecosystem, "5")]);
            if DISTRIBUTIONS.contains(&release.os_release) {
                let expected = [triple("libde265", release.os_release, "5")];
                assert_eq!(result.unwrap().triples, expected, "{ecosystem}");
                read.push(ecosystem);
            } else {
                assert_eq!(result.unwrap_err().reason(), "osv_no_fixed", "{ecosystem}");
            }
        }
    }
    assert_eq!(
        read,
        [
            "Debian:12",
            "Debian:13",
            "Ubuntu:22.04:LTS",
            "Ubuntu:22.04",
            "Ubuntu:24.04:LTS",
            "Ubuntu:24.04",
            "Ubuntu:26.04:LTS",
            "Ubuntu:26.04",
        ]
    );
}

#[test]
fn a_fix_on_ubuntu_26_04_for_one_of_two_packages_refuses_the_draft_of_both() {
    let record = json!({"id": "EXAMPLE-1", "affected": [
        fixed("libde265", "Ubuntu:24.04:LTS", "5"),
        fixed("libde265", "Ubuntu:26.04:LTS", "6"),
        fixed("curl", "Ubuntu:24.04:LTS", "7"),
        fixed("curl", "Ubuntu:Pro:26.04:LTS", "8"),
    ]})
    .to_string();
    let import = convert(&record, &map()).unwrap();
    assert_eq!(
        import.skipped,
        [skipped(
            "curl",
            "Ubuntu:Pro:26.04:LTS",
            SkipReason::OtherEcosystem
        )]
    );
    assert_eq!(
        render("draft", &import.triples, &map()),
        Err(DraftError::UnevenTriples(
            "curl has no fixed version for ubuntu 26.04, which another package has".to_string()
        ))
    );

    // Each package on its own gives its draft, with every release that it has a fix for.
    for (source, triples) in [
        (
            "libde265",
            vec![
                triple("libde265", "ubuntu 24.04", "5"),
                triple("libde265", "ubuntu 26.04", "6"),
            ],
        ),
        ("curl", vec![triple("curl", "ubuntu 24.04", "7")]),
    ] {
        let mut one = map();
        one.retain(|name, _| name == source);
        let import = convert(&record, &one).unwrap();
        assert_eq!(import.triples, triples);
        let text = render("draft", &import.triples, &one).unwrap();
        let library = Library::parse_area("packages", &text).unwrap();
        let check = library.check("draft").unwrap();
        assert_eq!(check.needed_reads()[0].words, one[source]);
    }
}

#[test]
fn every_other_ecosystem_is_listed() {
    let pro = RELEASES.iter().flat_map(|release| match release.feed {
        Feed::UbuntuOsv { pro, .. } => pro,
        Feed::DebianTracker { .. } | Feed::Rpm => &[],
    });
    let others = [
        "Debian:11",
        "Debian:14",
        "Debian:sid",
        "Debian",
        "Debian:",
        "Debian:13:LTS",
        "debian:13",
        "Ubuntu:20.04:LTS",
        "Ubuntu:26.10",
        "Ubuntu",
        "Ubuntu:24.04:LTS:LTS",
        "PyPI",
    ];
    for ecosystem in pro.copied().chain(others) {
        assert_eq!(
            no_fixed(&[fixed("libde265", ecosystem, "5")]),
            [skipped("libde265", ecosystem, SkipReason::OtherEcosystem)]
        );
    }
}

#[test]
fn an_entry_without_a_fix_is_listed_as_unfixed() {
    let unfixed = [skipped("libde265", "Debian:13", SkipReason::Unfixed)];
    let result = convert(&fixture("unfixed.json"), &map());
    assert_eq!(result, Err(OsvError::NoFixed(unfixed.to_vec())));

    let events = json!([{"introduced": "0"}, {"fixed": "5"}]);
    let versions_only = json!({
        "package": {"name": "libde265", "ecosystem": "Debian:13"},
        "versions": ["not a version"],
    });
    for entry in [
        versions_only,
        debian(json!([])),
        debian(json!([{"introduced": "0"}, {"last_affected": "4"}])),
        debian(json!([{"introduced": "0"}, {"fixed": "0"}])),
        entry(
            "libde265",
            "Debian:13",
            json!([{"type": "GIT", "events": events}]),
        ),
        entry(
            "libde265",
            "Debian:13",
            json!([{"type": "SEMVER", "events": events}]),
        ),
    ] {
        assert_eq!(no_fixed(std::slice::from_ref(&entry)), unfixed);
        assert_eq!(
            no_fixed(&[entry.clone(), entry]),
            [&unfixed[..], &unfixed].concat()
        );
    }
}

#[test]
fn a_package_without_a_map_entry_is_listed_and_never_stops_the_import() {
    let two_versions = debian(json!([{"fixed": "6"}, {"fixed": "not a version"}]));
    let mut two_versions = listing(two_versions, json!(["not a version"]));
    two_versions["package"]["name"] = json!("Not A Package");
    let import = convert_entries(&[
        two_versions,
        entry("other", "Debian:13", json!([])),
        fixed("libde265", "Debian:13", "5"),
        fixed("other", "Ubuntu:24.04:LTS", "5"),
    ])
    .unwrap();
    assert_eq!(import.triples, [triple("libde265", "debian 13", "5")]);
    assert_eq!(
        import.skipped,
        [
            skipped("Not A Package", "Debian:13", SkipReason::NoMap),
            skipped("other", "Debian:13", SkipReason::Unfixed),
            skipped("other", "Ubuntu:24.04:LTS", SkipReason::NoMap),
        ]
    );
    assert_eq!(
        import
            .skipped
            .iter()
            .map(|s| s.reason.as_str())
            .collect::<Vec<_>>(),
        ["no_map", "unfixed", "no_map"]
    );
    assert_eq!(SkipReason::OtherEcosystem.as_str(), "other_ecosystem");
}

#[test]
fn a_record_that_contradicts_its_fix_is_ambiguous() {
    let result = convert(&fixture("two-versions.json"), &map());
    assert_eq!(result.unwrap_err().reason(), "osv_ambiguous");

    let five = || fixed("libde265", "Debian:13", "5");
    let fix_events = || json!([{"introduced": "0"}, {"fixed": "5"}]);
    let semver = || json!({"type": "SEMVER", "events": [{"introduced": "0"}]});
    let cases: &[&[Value]] = &[
        // Two fixed versions, also when they sort equal or one of them is 0.
        &[debian(
            json!([{"introduced": "0"}, {"fixed": "5"}, {"fixed": "6"}]),
        )],
        &[debian(
            json!([{"introduced": "0"}, {"fixed": "5"}, {"fixed": "5-0"}]),
        )],
        &[debian(
            json!([{"introduced": "0"}, {"fixed": "0"}, {"fixed": "5"}]),
        )],
        &[five(), fixed("libde265", "Debian:13", "6")],
        &[five(), fixed("libde265", "Debian:13", "0")],
        // An entry or a range without a fix.
        &[five(), debian(json!([{"introduced": "0"}]))],
        &[five(), entry("libde265", "Debian:13", json!([]))],
        &[
            fixed("libde265", "Ubuntu:24.04", "5"),
            entry("libde265", "Ubuntu:24.04:LTS", json!([])),
        ],
        &[
            fixed("libde265", "Ubuntu:24.04", "5"),
            fixed("libde265", "Ubuntu:24.04:LTS", "6"),
        ],
        &[entry(
            "libde265",
            "Debian:13",
            json!([range(fix_events()), range(json!([{"introduced": "0"}]))]),
        )],
        // Affected again at or above the fix.
        &[debian(json!([
            {"introduced": "0"}, {"fixed": "5"}, {"introduced": "7"}, {"fixed": "5"}
        ]))],
        &[debian(
            json!([{"introduced": "0"}, {"introduced": "5"}, {"fixed": "5"}]),
        )],
        &[
            five(),
            debian(json!([{"introduced": "0"}, {"introduced": "6"}, {"fixed": "5"}])),
        ],
        // A last_affected version.
        &[debian(
            json!([{"introduced": "0"}, {"last_affected": "4"}, {"fixed": "5"}]),
        )],
        // A range whose versions are not compared.
        &[entry(
            "libde265",
            "Debian:13",
            json!([range(fix_events()), semver()]),
        )],
        &[five(), entry("libde265", "Debian:13", json!([semver()]))],
        // A listed version at or above the fix.
        &[listing(five(), json!(["4", "5"]))],
        &[listing(five(), json!(["5.1", "4"]))],
        &[five(), listing(five(), json!(["6"]))],
    ];
    for entries in cases {
        refused("osv_ambiguous", entries);
    }
}

#[test]
fn a_range_that_does_not_cover_every_version_below_the_fix_is_ambiguous() {
    let five = || fixed("libde265", "Debian:13", "5");
    let start = "a range with a fixed version does not start at 0";
    let limit = "a limit stands next to a fixed version";
    for (events, why) in [
        (json!([{"introduced": "3"}, {"fixed": "5"}]), start),
        (json!([{"introduced": "0~"}, {"fixed": "5"}]), start),
        (json!([{"fixed": "5"}]), start),
        (
            json!([{"introduced": "0"}, {"fixed": "5"}, {"limit": "4"}]),
            limit,
        ),
    ] {
        let error = convert_entries(&[debian(events.clone())]).unwrap_err();
        assert_eq!(
            error,
            OsvError::Ambiguous(format!("affected[0]: {why}")),
            "{events}"
        );
        refused("osv_ambiguous", &[five(), debian(events)]);
    }
    // Without a fix there is no comparison, so the entry is only listed.
    for events in [
        json!([{"introduced": "3"}]),
        json!([{"introduced": "0"}, {"limit": "4"}]),
    ] {
        assert_eq!(
            no_fixed(&[debian(events)]),
            [skipped("libde265", "Debian:13", SkipReason::Unfixed)]
        );
    }
}

#[test]
fn a_record_that_agrees_with_its_fix_gives_the_triple() {
    let five = || fixed("libde265", "Debian:13", "5");
    let fix_events = json!([{"introduced": "0"}, {"fixed": "5"}]);
    let git = json!({"type": "GIT", "events": [{"introduced": "0"}, {"last_affected": "abc"}]});
    gives_five(&[five()]);
    gives_five(&[five(), five()]);
    gives_five(&[debian(
        json!([{"fixed": "5"}, {"introduced": "0"}, {"introduced": "3"}]),
    )]);
    gives_five(&[listing(five(), json!(["1", "4.9", "5~rc1"]))]);
    gives_five(&[entry(
        "libde265",
        "Debian:13",
        json!([git, range(fix_events)]),
    )]);
}

#[test]
fn packages_and_releases_are_judged_apart() {
    let import = convert_entries(&[
        fixed("libde265", "Ubuntu:24.04:LTS", "6"),
        entry("curl", "Debian:13", json!([])),
        fixed("libde265", "Debian:13", "5"),
        entry("libde265", "Debian:12", json!([])),
        fixed("curl", "Debian:12", "7"),
    ])
    .unwrap();
    assert_eq!(
        import.triples,
        [
            triple("curl", "debian 12", "7"),
            triple("libde265", "debian 13", "5"),
            triple("libde265", "ubuntu 24.04", "6"),
        ]
    );
    assert_eq!(
        import.skipped,
        [
            skipped("curl", "Debian:13", SkipReason::Unfixed),
            skipped("libde265", "Debian:12", SkipReason::Unfixed),
        ]
    );
}

#[test]
fn an_invalid_version_comes_before_an_ambiguous_one() {
    refused(
        "osv_invalid",
        &[
            debian(json!([{"fixed": "5"}, {"fixed": "6"}])),
            entry(
                "curl",
                "Ubuntu:24.04",
                json!([range(
                    json!([{"introduced": "not a version"}, {"fixed": "5"}])
                )]),
            ),
        ],
    );
}

#[test]
fn a_record_without_a_triple_keeps_its_skipped_entries() {
    let result = convert(&fixture("other-ecosystem.json"), &map());
    let other = skipped("example-package", "PyPI", SkipReason::OtherEcosystem);
    assert_eq!(result, Err(OsvError::NoFixed(vec![other])));
    let error = result.unwrap_err();
    assert_eq!(error.reason(), "osv_no_fixed");
    assert_eq!(error.to_string(), "no entry gives a fixed version to check");

    for text in [
        r#"{"id": "EXAMPLE-1", "affected": []}"#,
        r#"{"id": "EXAMPLE-1"}"#,
        r#"{"id": "EXAMPLE-1", "affected": null}"#,
        r#"{"id": "EXAMPLE-1", "withdrawn": null}"#,
    ] {
        assert_eq!(
            convert(text, &map()),
            Err(OsvError::NoFixed(vec![])),
            "{text}"
        );
    }
}

#[test]
fn a_text_that_is_not_one_strict_json_object_is_invalid() {
    let message = invalid_text(&fixture("not-json.txt"));
    assert!(!message.contains("doctype"), "{message}");
    for text in [
        "",
        "[]",
        "null",
        r#"[{"id": "EXAMPLE-1"}]"#,
        r#"{"id": "EXAMPLE-1"} {}"#,
        r#"{"id": "EXAMPLE-1", "id": "EXAMPLE-1"}"#,
        r#"{"id": "EXAMPLE-1", "\u0069d": "EXAMPLE-2"}"#,
        r#"{"id": "EXAMPLE-1", "ignored": [{"MARKER": 1, "MARKER": 2}]}"#,
        r#"{"id": "EXAMPLE-1", "affected": [{"package":
            {"name": "a", "name": "b", "ecosystem": "Debian:13"}}]}"#,
    ] {
        let message = invalid_text(text);
        assert!(!message.contains("MARKER"), "{message}");
    }
    // Every kind of value can stand under a key that the import does not use.
    let text = r#"{"id": "EXAMPLE-1", "x": [null, true, -1, 1, 1.5, "s", {"y": {}}]}"#;
    assert_eq!(convert(text, &map()), Err(OsvError::NoFixed(vec![])));
}

#[test]
fn a_form_that_is_not_known_is_invalid() {
    let entry = "/affected/0";
    let package = "/affected/0/package";
    let range = "/affected/0/ranges/0";
    let event = "/affected/0/ranges/0/events/0";
    let text = || json!("MARKER");
    for (pointer, key, value) in [
        ("", "id", json!(1)),
        ("", "id", json!("")),
        ("", "schema_version", json!("2.0.0")),
        ("", "schema_version", json!("10.0.0")),
        ("", "schema_version", text()),
        ("", "schema_version", json!(1)),
        ("", "schema_version", Value::Null),
        ("", "withdrawn", json!("2026-01-01T00:00:00Z")),
        ("", "withdrawn", json!(false)),
        ("", "affected", json!({"0": "MARKER"})),
        ("", "affected", text()),
        ("", "affected", json!(["MARKER"])),
        ("", "affected", json!([["MARKER"]])),
        (
            "",
            "affected",
            json!([fixed("libde265", "Debian:13", "5"), {"ranges": []}]),
        ),
        (entry, "package", Value::Null),
        (entry, "package", json!(["MARKER"])),
        (entry, "ranges", json!({"MARKER": 1})),
        (entry, "ranges", Value::Null),
        (entry, "ranges", json!(["MARKER"])),
        (entry, "versions", text()),
        (entry, "versions", Value::Null),
        (entry, "versions", json!(["4", 4])),
        (entry, "versions", json!(["MARKER"])),
        (package, "name", json!(["MARKER"])),
        (package, "name", json!("")),
        (package, "ecosystem", json!(13)),
        (package, "ecosystem", json!("")),
        (range, "type", text()),
        (range, "type", Value::Null),
        (range, "events", text()),
        (range, "events", json!(["MARKER"])),
        (range, "events", json!([["introduced", "0"]])),
        (range, "events", json!([{}])),
        (range, "events", json!([{"MARKER": "0"}])),
        (range, "events", json!([{"fixed": 5}])),
        (range, "events", json!([{"fixed": "MARKER"}])),
        (range, "events", json!([{"fixed": ""}])),
        (range, "events", json!([{"fixed": "0-0"}])),
        (range, "events", json!([{"fixed": "1".repeat(65)}])),
        (
            range,
            "events",
            json!([{"introduced": "MARKER"}, {"fixed": "5"}]),
        ),
        (event, "fixed", json!("5")),
        (event, "limit", json!(5)),
    ] {
        let message = invalid_with(pointer, key, value.clone());
        assert!(!message.contains("MARKER"), "{key} {value}: {message}");
    }
    for (pointer, key) in [
        ("", "id"),
        (entry, "package"),
        (package, "name"),
        (package, "ecosystem"),
        (range, "type"),
        (range, "events"),
    ] {
        let mut record =
            json!({"id": "EXAMPLE-1", "affected": [fixed("libde265", "Debian:13", "5")]});
        let object = record
            .pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap();
        object.remove(key).unwrap();
        invalid_text(&record.to_string());
    }
}

#[test]
fn a_mapped_name_that_is_not_a_debian_package_is_invalid() {
    for name in ["Bad MARKER".to_string(), "a".repeat(65)] {
        let record = json!({"id": "EXAMPLE-1", "affected": [fixed(&name, "Debian:13", "5")]});
        let map = Map::from([(name, vec!["bash".to_string()])]);
        let error = convert(&record.to_string(), &map).unwrap_err();
        assert_eq!(error.reason(), "osv_invalid");
        assert!(!error.to_string().contains("MARKER"), "{error}");
    }
}

#[test]
fn a_text_over_one_mebibyte_is_invalid() {
    let head = r#"{"id": "EXAMPLE-1", "details": ""#;
    let of_size = |size: usize| format!("{head}{}\"}}", "a".repeat(size - head.len() - 2));
    let largest = of_size(1024 * 1024);
    assert_eq!(largest.len(), 1024 * 1024);
    assert_eq!(convert(&largest, &map()), Err(OsvError::NoFixed(vec![])));
    invalid_text(&of_size(1024 * 1024 + 1));
}

#[test]
fn a_nesting_over_127_levels_is_invalid() {
    // The record itself is one level.
    let of_depth = |depth: usize| {
        let (open, close) = ("[".repeat(depth - 1), "]".repeat(depth - 1));
        format!(r#"{{"id": "EXAMPLE-1", "ignored": {open}{close}}}"#)
    };
    assert_eq!(
        convert(&of_depth(127), &map()),
        Err(OsvError::NoFixed(vec![]))
    );
    invalid_text(&of_depth(128));
}

#[test]
fn long_lists_are_invalid() {
    let small = |ecosystem: &str| json!({"package": {"name": "a", "ecosystem": ecosystem}});
    assert_eq!(no_fixed(&vec![small("PyPI"); 2_000]).len(), 2_000);
    refused("osv_invalid", &vec![small("PyPI"); 2_001]);

    // The limits hold for an entry that the import does not read too.
    for ecosystem in ["Debian:13", "PyPI"] {
        let ranges =
            |count: usize| entry("libde265", ecosystem, json!(vec![range(json!([])); count]));
        let events = |count: usize| {
            let events = json!(vec![json!({"introduced": "0"}); count]);
            entry("libde265", ecosystem, json!([range(events)]))
        };
        let versions = |count: usize| listing(small(ecosystem), json!(vec!["1"; count]));
        no_fixed(&[ranges(100), events(100), versions(10_000)]);
        refused("osv_invalid", &[ranges(101)]);
        refused("osv_invalid", &[events(101)]);
        refused("osv_invalid", &[versions(10_001)]);
    }
}

#[test]
fn names_are_short_and_printable() {
    let record = |id: &str, name: &str, ecosystem: &str| {
        json!({"id": id, "affected": [entry(name, ecosystem, json!([]))]}).to_string()
    };
    let longest = "a".repeat(200);
    let result = convert(&record(&longest, &longest, &longest), &map());
    let other = skipped(&longest, &longest, SkipReason::OtherEcosystem);
    assert_eq!(result, Err(OsvError::NoFixed(vec![other])));
    let long = "a".repeat(201);
    for bad in [
        long.as_str(),
        "MARKER\u{1b}[31m",
        "MARKER\n",
        "MARKER\u{7f}",
        "MARKER\u{e9}",
    ] {
        for text in [
            record(bad, "a", "b"),
            record("a", bad, "b"),
            record("a", "b", bad),
        ] {
            let message = invalid_text(&text);
            assert!(!message.contains("MARKER"), "{message}");
        }
    }
}
