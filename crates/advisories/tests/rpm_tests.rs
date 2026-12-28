//! Tests of the form by RPM package: what it accepts, and each refusal with its reason.

use advisories::form::{
    AdvisoryFile, DataError, MAX_ENTRIES, MAX_IDS, MAX_RELEASE_FILE_BYTES, RPM_FORM_VERSION,
    ReleaseFile,
};
use advisories::rpm::{Module, RpmEntry, RpmFile};
use serde_json::{Value, json};

const MODULE_BUILD: &str = "1:18.12.1-1.module_el9.1.0+16+91bc168f";

fn entry(package: &str, version: &str) -> Value {
    json!({"package": package, "version": version, "ids": ["CVE-2026-0001"]})
}

fn module_entry(package: &str, version: &str, name: &str, stream: &str) -> Value {
    let mut entry = entry(package, version);
    entry["module"] = json!({"name": name, "stream": stream});
    entry
}

fn rpm_file(release: &str, entries: &[Value]) -> Value {
    json!({
        "form_version": 2,
        "release": release,
        "complete": true,
        "credits": ["Made-up data"],
        "entries": entries,
    })
}

fn one_entry() -> Value {
    rpm_file("rocky-9", &[entry("alpha", "0:1.0-1.el9")])
}

/// A file of form version 1, by source package.
fn source_file(release: &str) -> Value {
    json!({
        "form_version": 1,
        "release": release,
        "entries": [
            {"source": "alpha", "version": "1.0-1", "channel": "free", "ids": ["CVE-2026-0001"]},
        ],
    })
}

/// The file with one key changed.
fn with(mut file: Value, key: &str, value: Value) -> Value {
    file[key] = value;
    file
}

fn parse(value: &Value) -> Result<AdvisoryFile, DataError> {
    AdvisoryFile::parse(value.to_string().as_bytes())
}

#[track_caller]
fn invalid(value: &Value, says: &str) {
    match parse(value) {
        Err(DataError::Invalid(why)) => assert!(why.contains(says), "{why:?}, not {says:?}"),
        other => panic!("{says}: {other:?}"),
    }
}

#[track_caller]
fn too_large(result: Result<AdvisoryFile, DataError>) {
    assert!(matches!(result, Err(DataError::TooLarge(_))), "{result:?}");
}

#[test]
fn a_file_by_rpm_package_parses_and_keeps_its_value() {
    let entry = |package: &str, version: &str, module: Option<Module>| RpmEntry {
        package: package.to_string(),
        version: version.to_string(),
        module,
        ids: vec!["RHSA-2026:0001".to_string(), "CVE-2026-0001".to_string()],
    };
    let nodejs = Module {
        name: "nodejs".to_string(),
        stream: "18".to_string(),
    };
    let file = RpmFile {
        form_version: RPM_FORM_VERSION,
        release: "almalinux-9".to_string(),
        complete: false,
        credits: vec!["Made-up data, one".to_string(), "two".to_string()],
        entries: vec![
            entry("vim-X11", "2:8.2.2637-22.el9_6", None),
            entry("a_b", "0:1.0-1", None),
            entry("nodejs", MODULE_BUILD, Some(nodejs)),
        ],
    };
    let bytes = serde_json::to_vec(&file).unwrap();
    assert_eq!(AdvisoryFile::parse(&bytes), Ok(file.into()));
}

#[test]
fn a_broken_rule_of_the_form_is_invalid() {
    parse(&one_entry()).unwrap();
    let long_name = "a".repeat(101);
    for (entry, says) in [
        // Without its epoch, a version would count as epoch 0.
        (entry("alpha", "1.0-1.el9"), "bad version of alpha"),
        (entry("alpha", "0:1.0"), "bad version of alpha"),
        (entry("alpha", "0:1.0-1 2"), "bad version of alpha"),
        (entry("alpha", "x:1.0-1"), "bad version of alpha"),
        (entry("al pha", "0:1.0-1"), "bad package name"),
        (entry("al/pha", "0:1.0-1"), "bad package name"),
        (entry("-alpha", "0:1.0-1"), "bad package name"),
        (entry("", "0:1.0-1"), "bad package name"),
        (entry(&long_name, "0:1.0-1"), "bad package name"),
        (
            module_entry("alpha", MODULE_BUILD, "nodejs", "1 8"),
            "bad module",
        ),
        (module_entry("alpha", MODULE_BUILD, "", "18"), "bad module"),
        // A lost stream would count as a normal build.
        (entry("alpha", MODULE_BUILD), "the build of a module"),
        (
            with(entry("alpha", "0:1.0-1"), "ids", json!([])),
            "no advisory id",
        ),
        (
            with(entry("alpha", "0:1.0-1"), "new", json!(1)),
            "unknown field",
        ),
        (
            with(
                entry("alpha", "0:1.0-1"),
                "module",
                json!({"name": "a", "stream": "1", "new": 1}),
            ),
            "unknown field",
        ),
    ] {
        invalid(&rpm_file("rocky-9", &[entry]), says);
    }

    let mut no_state = one_entry();
    no_state.as_object_mut().unwrap().remove("complete");
    invalid(&no_state, "missing field `complete`");
    for (key, value, says) in [
        ("complete", json!(null), "expected a boolean"),
        ("credits", json!([]), "0 credit lines"),
        ("credits", json!(vec!["a"; 9]), "9 credit lines"),
        ("credits", json!(["  "]), "bad credit line"),
        ("credits", json!(["a\nb"]), "bad credit line"),
        ("credits", json!(["a".repeat(201)]), "bad credit line"),
        ("new", json!(1), "unknown field"),
    ] {
        invalid(&with(one_entry(), key, value), says);
    }
}

#[test]
fn data_over_a_limit_is_too_large() {
    let mut bytes = one_entry().to_string().into_bytes();
    bytes.resize(MAX_RELEASE_FILE_BYTES, b' ');
    AdvisoryFile::parse(&bytes).unwrap();
    bytes.push(b' ');
    too_large(AdvisoryFile::parse(&bytes));

    let mut entries: Vec<Value> = (0..MAX_ENTRIES)
        .map(|n| entry("alpha", &format!("0:1.{n}-1")))
        .collect();
    let file = parse(&rpm_file("rocky-9", &entries)).unwrap();
    assert_eq!(file.entries(), MAX_ENTRIES);
    entries.push(entry("beta", "0:1.0-1"));
    too_large(parse(&rpm_file("rocky-9", &entries)));

    let ids = |n: usize| {
        let ids: Vec<String> = (0..n).map(|n| format!("CVE-2026-{n}")).collect();
        let entry = with(entry("alpha", "0:1.0-1"), "ids", json!(ids));
        parse(&rpm_file("rocky-9", &[entry]))
    };
    ids(MAX_IDS).unwrap();
    too_large(ids(MAX_IDS + 1));
}

#[test]
fn an_unknown_form_version_is_an_unknown_form() {
    for version in [0, 3] {
        let changed = with(one_entry(), "form_version", json!(version));
        // A later form can have other keys only.
        let other_keys = json!({"form_version": version, "new": [1]});
        for file in [changed, other_keys] {
            let error = parse(&file).unwrap_err();
            assert!(matches!(error, DataError::UnknownForm(_)), "{error:?}");
        }
    }
}

/// A file of the wrong form would be compared in the version order of the other family.
#[test]
fn each_release_has_one_form() {
    invalid(&source_file("rhel-9"), "is by source package");
    let rpm = rpm_file("debian-13", &[entry("alpha", "0:1.0-1")]);
    invalid(&rpm, "is by RPM package");

    let old = source_file("debian-13");
    let file = ReleaseFile::parse(old.to_string().as_bytes()).unwrap();
    assert_eq!(parse(&old), Ok(file.into()));
}

#[test]
fn two_spellings_of_one_version_are_one_fix_of_a_stream() {
    let (a, b) = ("0:1.05-1", "0:1.5-1");
    let twice = [entry("alpha", a), entry("alpha", b)];
    invalid(&rpm_file("rocky-9", &twice), "they are equal");
    let twice = [("18", a), ("18", b)].map(|(s, v)| module_entry("alpha", v, "nodejs", s));
    invalid(&rpm_file("rocky-9", &twice), "they are equal");
    let streams = [("18", a), ("20", b)].map(|(s, v)| module_entry("alpha", v, "nodejs", s));
    parse(&rpm_file("rocky-9", &streams)).unwrap();
}
