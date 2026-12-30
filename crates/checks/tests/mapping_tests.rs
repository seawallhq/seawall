//! Tests of the benchmark mappings: the form of a mapping file, and the rules that compare the
//! mappings with the check library.
//!
//! The rules run on the embedded mappings with the built-in library, and on the fixtures in
//! tests/fixtures/mapping/. The trace rule, [`trace_problems`], runs on the fixtures only: it is not
//! on yet for the built-in library. The list of the checks that wait for CIS, [`list_problems`], is
//! compared with the ids of the rows of the catalogue. One test compares the STIG rule numbers of the
//! catalogue with the mapping of the version that it names. No test reads a CIS number from there.

use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use checks::mapping::{self, Assessment, Item, Level, Mapping, Publisher, Rule, Severity, Status};
use checks::{Check, Library, Refs, valid_id};

const AREA: &str = include_str!("fixtures/mapping/ssh.toml");
const STIG_FILE: &str = "stig-ubuntu-24.04-v99r9.toml";
const STIG: &str = include_str!("fixtures/mapping/stig-ubuntu-24.04-v99r9.toml");
const CIS_FILE: &str = "cis-ubuntu-24.04-99.0.0.toml";
const CIS: &str = include_str!("fixtures/mapping/cis-ubuntu-24.04-99.0.0.toml");

fn library(text: &str) -> Library {
    Library::parse_area("ssh", text).unwrap_or_else(|e| panic!("{e}"))
}

fn stig(text: &str) -> Mapping {
    Mapping::parse(STIG_FILE, text).unwrap_or_else(|e| panic!("{e}"))
}

fn cis(text: &str) -> Mapping {
    Mapping::parse(CIS_FILE, text).unwrap_or_else(|e| panic!("{e}"))
}

/// Replaces the first place of a text, which must be there.
fn with(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "{from:?}");
    text.replacen(from, to, 1)
}

// --- The rules ---------------------------------------------------------------------------------

/// The status of a covered item: `detected-and-fixable` when the helper performs the fix of every
/// listed check, and `detected` otherwise. `None` when a listed check is not in the library.
fn computed_status(library: &Library, item: &Item) -> Option<Status> {
    let mut status = Status::DetectedAndFixable;
    for id in &item.checks {
        if !library.check(id)?.step_is_performed() {
            status = Status::Detected;
        }
    }
    Some(status)
}

/// The status as a mapping file spells it.
fn in_file(status: Status) -> &'static str {
    match status {
        Status::DetectedAndFixable => "detected-and-fixable",
        Status::Detected => "detected",
        Status::Manual => "manual",
        Status::NotCovered => "not-covered",
        Status::NotApplicable => "not-applicable",
        Status::Unreviewed => "unreviewed",
    }
}

/// What is wrong between the mappings and the library. Each listed check exists, runs on the release
/// of the benchmark and has no `refs`. The status of a covered item is the computed one. No check
/// has the mark `cis-pending` once a CIS mapping exists for a release that it runs on.
fn library_problems(library: &Library, mappings: &[Mapping]) -> Vec<String> {
    let mut problems = Vec::new();
    for mapping in mappings {
        for item in &mapping.items {
            let at = format!("{}: {}", mapping.short, item.id);
            for id in &item.checks {
                let Some(check) = library.check(id) else {
                    problems.push(format!("{at}: {id} is not in the library"));
                    continue;
                };
                if !check.runs_on(&mapping.distribution) {
                    problems.push(format!(
                        "{at}: {id} does not run on {}",
                        mapping.distribution
                    ));
                }
                if check.refs().is_some() {
                    problems.push(format!("{at}: {id} has refs and is in a mapping"));
                }
            }
            if item.checks.is_empty() {
                continue;
            }
            if let Some(status) = computed_status(library, item)
                && status != item.status
            {
                problems.push(format!(
                    "{at}: the status is {}, not {}",
                    in_file(item.status),
                    in_file(status)
                ));
            }
        }
    }
    for check in library.profile("strict").unwrap() {
        if check.refs() == Some(&Refs::CisPending)
            && let Some(cis) = cis_mapping_of(check, mappings)
        {
            problems.push(format!("{}: cis-pending beside {}", check.id(), cis.short));
        }
    }
    problems
}

/// The first CIS mapping for a release that the check runs on. The check then waits no longer.
fn cis_mapping_of<'a>(check: &Check, mappings: &'a [Mapping]) -> Option<&'a Mapping> {
    mappings
        .iter()
        .find(|m| m.publisher == Publisher::Cis && check.runs_on(&m.distribution))
}

/// The ids of the rows of the catalogue: the first cell of each table whose header starts with the
/// column Id. The other tables have area names there.
fn catalogue_ids(text: &str) -> BTreeSet<&str> {
    let mut ids = BTreeSet::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if !line.starts_with("| Id |") {
            continue;
        }
        // The line of dashes under the header.
        lines.next();
        for row in lines.by_ref().take_while(|l| l.starts_with('|')) {
            let cell = row.split('|').nth(1).unwrap_or_default();
            ids.insert(cell.trim().trim_matches('`'));
        }
    }
    ids
}

/// What is wrong with the list of the checks that wait for CIS, and between the list, the marks of
/// the library and the mappings. `catalogue` holds the ids that the list can name.
///
/// A check has the mark `cis-pending` exactly when the list names it and no mapping item lists it.
/// [`library_problems`] refuses a mark beside a mapping item. The list names no check that runs on
/// the release of a CIS mapping. It can name a check that the library does not have yet.
fn list_problems(
    list: &str,
    catalogue: &BTreeSet<&str>,
    library: &Library,
    mappings: &[Mapping],
) -> Vec<String> {
    let mut problems = Vec::new();
    // Split at the line feed, because `str::lines` also takes away a carriage return.
    let lines = match list.strip_suffix('\n') {
        Some(text) => text.split('\n').collect(),
        None => {
            problems.push("the last line has no line end".to_string());
            if list.is_empty() {
                Vec::new()
            } else {
                list.split('\n').collect()
            }
        }
    };
    let mut listed = BTreeSet::new();
    let mut last = "";
    for (i, line) in lines.into_iter().enumerate() {
        if !valid_id(line) {
            problems.push(format!("line {}: {line:?} is not a check id", i + 1));
            continue;
        }
        if !listed.insert(line) {
            problems.push(format!("{line} is in the list twice"));
            continue;
        }
        if line < last {
            problems.push(format!("{line} is out of order"));
        }
        last = line;
        if !catalogue.contains(line) {
            problems.push(format!("{line} has no row in the catalogue"));
        }
    }

    let in_item: BTreeSet<&str> = mappings
        .iter()
        .flat_map(|m| &m.items)
        .flat_map(|item| &item.checks)
        .map(String::as_str)
        .collect();
    for check in library.profile("strict").unwrap() {
        let id = check.id();
        let is_listed = listed.contains(id);
        // The rule of the release comes first, so that nobody is told to add a mark that
        // `library_problems` refuses.
        if let Some(cis) = cis_mapping_of(check, mappings) {
            if is_listed {
                problems.push(format!("{id} is in the list beside {}", cis.short));
            }
            continue;
        }
        let has_mark = check.refs() == Some(&Refs::CisPending);
        if has_mark && !is_listed {
            problems.push(format!("{id} has the mark and is not in the list"));
        }
        if is_listed && !has_mark && !in_item.contains(id) {
            problems.push(format!("{id} is in the list and has no mark cis-pending"));
        }
    }
    problems
}

/// What the trace rule finds: a check that is in no mapping and has no `refs`, and an item that
/// nobody has reviewed. The profile `strict` holds every check of the library.
fn trace_problems(library: &Library, mappings: &[Mapping]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut listed = BTreeSet::new();
    for mapping in mappings {
        for item in &mapping.items {
            listed.extend(item.checks.iter().map(String::as_str));
            if item.status == Status::Unreviewed {
                problems.push(format!("{}: {} is unreviewed", mapping.short, item.id));
            }
        }
    }
    for check in library.profile("strict").unwrap() {
        if check.refs().is_none() && !listed.contains(check.id()) {
            problems.push(format!("{} is in no mapping and has no refs", check.id()));
        }
    }
    problems
}

// --- The form ----------------------------------------------------------------------------------

#[test]
fn a_mapping_of_each_kind_loads() {
    let stig = stig(STIG);
    assert_eq!(stig.benchmark, "Made-up STIG");
    assert_eq!(stig.short, "stig-ubuntu-24.04-v99r9");
    assert_eq!(stig.version, "V99R9");
    assert_eq!(stig.distribution, "ubuntu 24.04");
    assert_eq!(
        stig.publisher,
        Publisher::Stig {
            source_url: "https://example.com/made-up.zip".to_string(),
            source_sha256: "0123456789abcdef".repeat(4),
        }
    );
    assert_eq!(
        stig.items[1],
        Item {
            id: "TEST-99-000002".to_string(),
            rule: Rule::Stig {
                vuln_id: "V-900002".to_string(),
                rule_id: "SV-900002r900012_rule".to_string(),
                severity: Severity::CatII,
                cci: vec!["CCI-900001".to_string()],
            },
            status: Status::Detected,
            checks: vec![
                "fixture-performed".to_string(),
                "fixture-human-only".to_string()
            ],
            note: Some("The second check covers a part of the made-up rule.".to_string()),
        }
    );
    let statuses: Vec<Status> = stig.items.iter().map(|i| i.status).collect();
    assert_eq!(
        statuses,
        [
            Status::DetectedAndFixable,
            Status::Detected,
            Status::Manual,
            Status::NotCovered,
            Status::NotApplicable,
            Status::Unreviewed,
        ]
    );
    let severity = |i: usize| match &stig.items[i].rule {
        Rule::Stig { severity, .. } => *severity,
        Rule::Cis { .. } => panic!("a CIS rule in a STIG"),
    };
    assert_eq!(severity(0), Severity::CatI);
    assert_eq!(severity(2), Severity::CatIII);
    // A covered item needs no note, and an item that nobody reviewed has none.
    assert_eq!(stig.items[0].note, None);
    assert_eq!(stig.items[5].note, None);

    let cis = cis(CIS);
    assert_eq!(cis.benchmark, "Made-up CIS benchmark");
    assert_eq!(cis.short, "cis-ubuntu-24.04-99.0.0");
    assert_eq!(cis.version, "99.0.0");
    assert_eq!(cis.distribution, "ubuntu 24.04");
    assert_eq!(cis.publisher, Publisher::Cis);
    let item = |id: &str, level, assessment, status, checks: &[&str], note: Option<&str>| Item {
        id: id.to_string(),
        rule: Rule::Cis { level, assessment },
        status,
        checks: checks.iter().map(|c| c.to_string()).collect(),
        note: note.map(str::to_string),
    };
    assert_eq!(
        cis.items,
        [
            item(
                "99.1",
                Level::L1Server,
                Assessment::Automated,
                Status::Detected,
                &["fixture-staged", "fixture-pattern"],
                None,
            ),
            item(
                "99.1.10",
                Level::L2Server,
                Assessment::Manual,
                Status::Manual,
                &[],
                Some("A person decides this made-up recommendation."),
            ),
        ]
    );
}

/// Asserts that the file is refused, with a message that names the file and each of `words`.
fn refused(file: &str, text: &str, words: &[&str]) {
    let message = match Mapping::parse(file, text) {
        Ok(mapping) => panic!("accepted, not refused for {words:?}: {mapping:?}"),
        Err(e) => e.to_string(),
    };
    for word in words.iter().chain([&file]) {
        assert!(message.contains(word), "{word:?} not in {message:?}");
    }
}

#[test]
fn the_form_refuses() {
    let long_note = format!("note = \"{}\"", "n".repeat(401));
    let long_name = format!("benchmark = \"{}\"", "b".repeat(101));
    let long_url = format!("\"https://example.com/{}\"", "u".repeat(281));
    let upper_sha = format!("\"{}\"", "0123456789ABCDEF".repeat(4));
    let url = "\"https://example.com/made-up.zip\"";
    let sha = format!("\"{}\"", "0123456789abcdef".repeat(4));
    let sha = sha.as_str();
    let manual_note = "note = \"A person decides this made-up rule.\"";
    let manual_line = "note = \"A person decides this made-up rule.\"\n";
    let first = "TEST-99-000001";
    let cci = "[\"CCI-900001\", \"CCI-900002\"]";
    let one_check = "checks = [\"fixture-performed\"]";
    let first_line = "status = \"detected-and-fixable\"\n";

    // One change of the STIG each: the text, its replacement and what the message holds.
    let stig_cases: &[(&str, &str, &[&str])] = &[
        // A key that is not in the form, at the top and in an item.
        (
            "version =",
            "title = \"x\"\nversion =",
            &["title", "unknown field"],
        ),
        (
            "version =",
            "description = \"x\"\nversion =",
            &["description", "unknown field"],
        ),
        (
            first_line,
            "title = \"x\"\nstatus = \"detected\"\n",
            &["title", "unknown field"],
        ),
        (
            first_line,
            "description = \"x\"\n",
            &["description", "unknown field"],
        ),
        (
            first_line,
            "fixtext = \"x\"\n",
            &["fixtext", "unknown field"],
        ),
        (
            first_line,
            "check_text = \"x\"\n",
            &["check_text", "unknown field"],
        ),
        // The note.
        (
            manual_line,
            "",
            &["TEST-99-000003", "note", "manual needs a note"],
        ),
        (
            "note = \"No check covers this made-up rule.\"\n",
            "",
            &["TEST-99-000004", "note", "not-covered needs a note"],
        ),
        (
            "note = \"A server has no made-up desktop.\"\n",
            "",
            &["TEST-99-000005", "note", "not-applicable needs a note"],
        ),
        (
            manual_note,
            "note = \"\"",
            &["TEST-99-000003", "note", "1 to 400"],
        ),
        (
            manual_note,
            &long_note,
            &["TEST-99-000003", "note", "1 to 400"],
        ),
        (
            manual_note,
            "note = \"a\\nb\"",
            &["TEST-99-000003", "note", "one line"],
        ),
        (
            manual_note,
            "note = \" a\"",
            &["TEST-99-000003", "note", "no blank"],
        ),
        (
            manual_note,
            "note = \"a \"",
            &["TEST-99-000003", "note", "no blank"],
        ),
        (
            one_check,
            "checks = [\"fixture-performed\"]\nnote = \"\"",
            &[first, "note", "1 to 400"],
        ),
        (
            "status = \"unreviewed\"",
            "status = \"unreviewed\"\nnote = \"a\"",
            &["TEST-99-000006", "note", "unreviewed takes no note"],
        ),
        // The checks.
        (one_check, "", &[first, "checks", "needs one or more"]),
        (
            one_check,
            "checks = []",
            &[first, "checks", "needs one or more"],
        ),
        (
            "checks = [\"fixture-performed\", \"fixture-human-only\"]",
            "",
            &["TEST-99-000002", "checks", "detected needs one or more"],
        ),
        (
            "status = \"manual\"",
            "status = \"manual\"\nchecks = [\"a\"]",
            &["TEST-99-000003", "checks", "manual takes no checks"],
        ),
        (
            "checks = []",
            "checks = [\"a\"]",
            &["TEST-99-000004", "checks", "not-covered takes no"],
        ),
        (
            "status = \"not-applicable\"",
            "status = \"not-applicable\"\nchecks = [\"a\"]",
            &["TEST-99-000005", "checks", "not-applicable takes no checks"],
        ),
        (
            "status = \"unreviewed\"",
            "status = \"unreviewed\"\nchecks = [\"a\"]",
            &["TEST-99-000006", "checks", "unreviewed takes no checks"],
        ),
        (
            one_check,
            "checks = [\"a\", \"a\"]",
            &[first, "checks", "\"a\" is repeated"],
        ),
        (
            one_check,
            "checks = [\"Some text\"]",
            &[first, "checks", "not a check id"],
        ),
        // The ids.
        (
            first,
            "T-99-000001",
            &["T-99-000001", "id", "not a STIG id"],
        ),
        (
            first,
            "TESTTESTT-99-000001",
            &["TESTTESTT-99-000001", "id", "not a STIG id"],
        ),
        (
            first,
            "test-99-000001",
            &["test-99-000001", "id", "not a STIG id"],
        ),
        (
            first,
            "TEST-9-000001",
            &["TEST-9-000001", "id", "not a STIG id"],
        ),
        (
            first,
            "TEST-99-00001",
            &["TEST-99-00001", "id", "not a STIG id"],
        ),
        (
            first,
            "TEST-99-000001-1",
            &["TEST-99-000001-1", "id", "not a STIG id"],
        ),
        (first, "99.1", &["99.1", "id", "not a STIG id"]),
        (
            "\"V-900001\"",
            "\"900001\"",
            &[first, "vuln_id", "V-<digits>"],
        ),
        ("\"V-900001\"", "\"V-\"", &[first, "vuln_id", "V-<digits>"]),
        (
            "SV-900001r900011_rule",
            "SV-900001_rule",
            &[first, "rule_id", "SV-<digits>"],
        ),
        (
            "SV-900001r900011_rule",
            "SV-900001r900011",
            &[first, "rule_id", "SV-<digits>"],
        ),
        (
            "SV-900001r900011_rule",
            "SV-r900011_rule",
            &[first, "rule_id", "SV-<digits>"],
        ),
        (
            "TEST-99-000002",
            first,
            &[first, "id", "repeated in the file"],
        ),
        (
            "V-900002",
            "V-900001",
            &["TEST-99-000002", "vuln_id", "repeated in the file"],
        ),
        (
            "SV-900002r900012_rule",
            "SV-900001r900011_rule",
            &["TEST-99-000002", "rule_id", "repeated in the file"],
        ),
        (cci, "[]", &[first, "cci", "needs one or more"]),
        (
            cci,
            "[\"CCI-900001\", \"CCI-900001\"]",
            &[first, "cci", "is repeated"],
        ),
        (cci, "[\"CCI-90001\"]", &[first, "cci", "CCI-<6 digits>"]),
        (cci, "[\"900001\"]", &[first, "cci", "CCI-<6 digits>"]),
        // A key of CIS.
        (
            first_line,
            "level = \"L1 server\"\nstatus = \"manual\"\n",
            &[first, "level", "only a CIS"],
        ),
        (
            first_line,
            "assessment = \"manual\"\nstatus = \"manual\"\n",
            &[first, "assessment", "only a CIS"],
        ),
        // A key that a STIG needs.
        ("id = \"TEST-99-000001\"\n", "", &["missing field", "id"]),
        ("vuln_id = \"V-900001\"\n", "", &[first, "vuln_id: missing"]),
        (
            "rule_id = \"SV-900001r900011_rule\"\n",
            "",
            &[first, "rule_id: missing"],
        ),
        ("severity = \"CAT I\"\n", "", &[first, "severity: missing"]),
        (
            "cci = [\"CCI-900001\", \"CCI-900002\"]\n",
            "",
            &[first, "cci: missing"],
        ),
        (first_line, "", &["missing field", "status"]),
        (
            "benchmark = \"Made-up STIG\"\n",
            "",
            &["missing field", "benchmark"],
        ),
        (
            "short = \"stig-ubuntu-24.04-v99r9\"\n",
            "",
            &["missing field", "short"],
        ),
        ("version = \"V99R9\"\n", "", &["missing field", "version"]),
        (
            "distribution = \"ubuntu 24.04\"\n",
            "",
            &["missing field", "distribution"],
        ),
        ("source_url = ", "# ", &["source_url: missing"]),
        ("source_sha256 = ", "# ", &["source_sha256: missing"]),
        // The closed lists.
        (
            "\"detected-and-fixable\"",
            "\"partial\"",
            &[first, "status", "partial"],
        ),
        ("\"CAT I\"", "\"high\"", &[first, "severity", "high"]),
        // The name of the benchmark, its version and its release.
        (
            "benchmark = \"Made-up STIG\"",
            "benchmark = \"\"",
            &["benchmark", "1 to 100"],
        ),
        (
            "benchmark = \"Made-up STIG\"",
            &long_name,
            &["benchmark", "1 to 100"],
        ),
        (
            "short = \"stig-",
            "short = \"disa-",
            &["short", "stig- or cis-"],
        ),
        (
            "short = \"stig-ubuntu",
            "short = \"stig-debian",
            &["short", "stig-debian"],
        ),
        (
            "short = \"stig-ubuntu-24.04-v99r9",
            "short = \"stig-ubuntu-24.04-V99R9",
            &["short", "V99R9"],
        ),
        ("\"V99R9\"", "\"V99R8\"", &["short", "v99r8"]),
        ("\"V99R9\"", "\"99.9\"", &["version", "V<n>R<n>"]),
        ("\"V99R9\"", "\"v99r9\"", &["version", "V<n>R<n>"]),
        ("\"V99R9\"", "\"V99R09\"", &["version", "V<n>R<n>"]),
        (
            "\"ubuntu 24.04\"",
            "\"ubuntu 22.04\"",
            &["short", "ubuntu-22.04"],
        ),
        (
            "\"ubuntu 24.04\"",
            "\"ubuntu *\"",
            &["distribution", "one release"],
        ),
        (
            "\"ubuntu 24.04\"",
            "\"ubuntu\"",
            &["distribution", "one release"],
        ),
        // The source.
        (
            url,
            "\"http://example.com/made-up.zip\"",
            &["source_url", "https://"],
        ),
        (url, "\"https://\"", &["source_url", "https://"]),
        (
            url,
            "\"https://example.com/made up.zip\"",
            &["source_url", "https://"],
        ),
        (
            url,
            "\"https://example.com/\\u0007\"",
            &["source_url", "https://"],
        ),
        (url, &long_url, &["source_url", "at most 300"]),
        (
            sha,
            "\"0123456789abcdef\"",
            &["source_sha256", "64 lower-case"],
        ),
        (sha, &upper_sha, &["source_sha256", "64 lower-case"]),
    ];
    for (from, to, words) in stig_cases {
        refused(STIG_FILE, &with(STIG, from, to), words);
    }

    let level = "level = \"L1 server\"\n";
    let assessment = "assessment = \"automated\"\n";
    let cis_cases: &[(&str, &str, &[&str])] = &[
        (
            level,
            "level = \"L1 server\"\ntitle = \"x\"\n",
            &["title", "unknown field"],
        ),
        (
            level,
            "level = \"L1 server\"\nvuln_id = \"V-1\"\n",
            &["99.1", "vuln_id", "only a STIG"],
        ),
        (
            level,
            "level = \"L1 server\"\nrule_id = \"SV-1r1_rule\"\n",
            &["99.1", "rule_id", "only a STIG"],
        ),
        (
            level,
            "level = \"L1 server\"\nseverity = \"CAT I\"\n",
            &["99.1", "severity", "only a STIG"],
        ),
        (
            level,
            "level = \"L1 server\"\ncci = [\"CCI-900001\"]\n",
            &["99.1", "cci", "only a STIG"],
        ),
        (
            "[[item]]",
            "source_url = \"https://example.com\"\n[[item]]",
            &["source_url", "only a STIG"],
        ),
        (
            "[[item]]",
            "source_sha256 = \"0\"\n[[item]]",
            &["source_sha256", "only a STIG"],
        ),
        (level, "", &["99.1", "level: missing"]),
        (assessment, "", &["99.1", "assessment: missing"]),
        (
            "\"L1 server\"",
            "\"L3 server\"",
            &["99.1", "level", "L3 server"],
        ),
        (
            "\"automated\"",
            "\"scored\"",
            &["99.1", "assessment", "scored"],
        ),
        ("\"99.1\"", "\"99\"", &["99", "id", "not a CIS number"]),
        ("\"99.1\"", "\"99.\"", &["99.", "id", "not a CIS number"]),
        (
            "\"99.1\"",
            "\"99.01\"",
            &["99.01", "id", "not a CIS number"],
        ),
        ("\"99.1\"", "\"99.a\"", &["99.a", "id", "not a CIS number"]),
        (
            "\"99.1.10\"",
            "\"99.1\"",
            &["99.1", "id", "repeated in the file"],
        ),
        ("\"99.0.0\"", "\"99.0\"", &["version", "<n>.<n>.<n>"]),
        ("\"99.0.0\"", "\"V99R9\"", &["version", "<n>.<n>.<n>"]),
        ("\"99.0.0\"", "\"99.0.1\"", &["short", "99.0.1"]),
    ];
    for (from, to, words) in cis_cases {
        refused(CIS_FILE, &with(CIS, from, to), words);
    }

    // The name of the file, and a file with no item.
    refused(
        "stig-ubuntu-24.04-v99r8.toml",
        STIG,
        &["the file name is not", "v99r9.toml"],
    );
    refused(
        "stig-ubuntu-24.04-v99r9",
        STIG,
        &["the file name is not", "v99r9.toml"],
    );
    let (head, _) = STIG.split_once("[[item]]").unwrap();
    refused(STIG_FILE, head, &["item", "needs one or more"]);

    // The limits themselves are accepted.
    for length in [1, 400] {
        let note = "\u{e9}".repeat(length);
        let mapping = stig(&with(STIG, manual_note, &format!("note = \"{note}\"")));
        assert_eq!(mapping.items[2].note, Some(note));
    }
    let name = "b".repeat(100);
    let mapping = stig(&with(STIG, "Made-up STIG", &name));
    assert_eq!(mapping.benchmark, name);
    let url_of_300 = format!("\"https://example.com/{}\"", "u".repeat(280));
    stig(&with(STIG, url, &url_of_300));
}

// --- The rules on the fixtures -----------------------------------------------------------------

#[test]
fn the_rules_refuse() {
    let area = library(AREA);
    assert!(area.check("fixture-performed").unwrap().step_is_performed());
    assert!(
        !area.check("fixture-staged").unwrap().step_is_performed(),
        "the helper performs the step of fixture-staged now: give the fixture a step type that it \
         does not perform yet"
    );
    // A listed check has the pattern `ubuntu *`, which stands for the release of the benchmark.
    assert_eq!(
        area.check("fixture-pattern").unwrap().distributions(),
        ["ubuntu *"]
    );
    assert!(
        cis(CIS).items[0]
            .checks
            .contains(&"fixture-pattern".to_string())
    );
    let none: [&str; 0] = [];
    assert_eq!(library_problems(&area, &[stig(STIG), cis(CIS)]), none);

    // One change of the STIG each, and the one problem that it gives.
    let checks = "checks = [\"fixture-performed\"]";
    for (from, to, problem) in [
        (
            checks,
            "checks = [\"fixture-missing\"]",
            "TEST-99-000001: fixture-missing is not in the library",
        ),
        (
            "\"fixture-human-only\"",
            "\"fixture-human-only\", \"fixture-other-release\"",
            "TEST-99-000002: fixture-other-release does not run on ubuntu 24.04",
        ),
        (
            "\"detected-and-fixable\"",
            "\"detected\"",
            "TEST-99-000001: the status is detected, not detected-and-fixable",
        ),
        (
            checks,
            "checks = [\"fixture-human-only\"]",
            "TEST-99-000001: the status is detected-and-fixable, not detected",
        ),
        (
            checks,
            "checks = [\"fixture-performed\", \"fixture-staged\"]",
            "TEST-99-000001: the status is detected-and-fixable, not detected",
        ),
    ] {
        // The check for another release has no mark here, so the release is its only problem.
        let marks = "refs = \"none\"\nrefs_reason = \"No made-up benchmark has it.\"\n";
        let area = library(&with(AREA, marks, ""));
        let changed = stig(&with(STIG, from, to));
        assert_eq!(
            library_problems(&area, &[changed]),
            [format!("stig-ubuntu-24.04-v99r9: {problem}")]
        );
    }

    // A mark on a listed check, beside a STIG mapping only.
    let title = "title = \"A check whose step the helper performs\"\n";
    for mark in [
        "refs = \"none\"\nrefs_reason = \"Made up.\"\n",
        "refs = \"cis-pending\"\n",
    ] {
        let marked = library(&with(AREA, title, &format!("{title}{mark}")));
        assert_eq!(
            library_problems(&marked, &[stig(STIG)]),
            [
                "stig-ubuntu-24.04-v99r9: TEST-99-000001: fixture-performed has refs and is in a mapping",
                "stig-ubuntu-24.04-v99r9: TEST-99-000002: fixture-performed has refs and is in a mapping",
            ],
            "{mark}"
        );
    }

    // A check that waits for a CIS mapping, beside one for another release and one for its release.
    let waiting = marked(&["fixture-other-release"]);
    assert_eq!(library_problems(&waiting, &[stig(STIG)]), none);
    assert_eq!(library_problems(&waiting, &[stig(STIG), cis(CIS)]), none);
    let waiting = marked(&["fixture-human-only", "fixture-other-release"]);
    assert_eq!(library_problems(&waiting, &[]), none);
    assert_eq!(
        library_problems(&waiting, &[cis(CIS)]),
        ["fixture-human-only: cis-pending beside cis-ubuntu-24.04-99.0.0"]
    );
}

/// The fixture library with the mark `cis-pending` on exactly these checks, and no other mark.
fn marked(ids: &[&str]) -> Library {
    let none = "refs = \"none\"\nrefs_reason = \"No made-up benchmark has it.\"\n";
    let mut text = with(AREA, none, "");
    for id in ids {
        let line = format!("id = \"{id}\"\n");
        text = with(&text, &line, &format!("{line}refs = \"cis-pending\"\n"));
    }
    library(&text)
}

/// The ids of a made-up catalogue: each check of the fixture library, and one that it does not have.
fn fixture_catalogue() -> BTreeSet<&'static str> {
    BTreeSet::from([
        "fixture-human-only",
        "fixture-other-release",
        "fixture-pattern",
        "fixture-performed",
        "fixture-planned",
        "fixture-staged",
    ])
}

/// Asserts the exact problems of a list.
fn list_gives(list: &str, library: &Library, mappings: &[Mapping], problems: &[&str]) {
    assert_eq!(
        list_problems(list, &fixture_catalogue(), library, mappings),
        problems,
        "{list:?}"
    );
}

#[test]
fn the_list_and_the_marks_agree() {
    let other = "fixture-other-release\n";
    let waiting = marked(&["fixture-other-release"]);
    list_gives(other, &waiting, &[], &[]);

    // A mark on a check that the list does not name.
    list_gives(
        "fixture-planned\n",
        &waiting,
        &[],
        &["fixture-other-release has the mark and is not in the list"],
    );

    // A listed check with no mark, and one with the other mark.
    let missing = "fixture-other-release is in the list and has no mark cis-pending";
    list_gives(other, &marked(&[]), &[], &[missing]);
    list_gives(other, &library(AREA), &[], &[missing]);

    // A mapping item takes the place of the mark, and the check stays in the list.
    let performed = "fixture-performed\n";
    list_gives(performed, &marked(&[]), &[stig(STIG)], &[]);
    list_gives(
        performed,
        &marked(&[]),
        &[],
        &["fixture-performed is in the list and has no mark cis-pending"],
    );

    // A row of the catalogue whose check is not in the library yet.
    list_gives("fixture-planned\n", &marked(&[]), &[stig(STIG)], &[]);
}

#[test]
fn the_list_refuses() {
    // Both checks have the mark, so each problem comes from the form of the list.
    let area = marked(&["fixture-human-only", "fixture-pattern"]);
    let (first, last) = ("fixture-human-only\n", "fixture-pattern\n");
    list_gives(&format!("{first}{last}"), &area, &[], &[]);

    for (list, problem) in [
        (
            format!("{first}fixture-missing\n{last}"),
            "fixture-missing has no row in the catalogue",
        ),
        // The name of an area has the form of an id.
        (
            format!("{first}{last}ssh\n"),
            "ssh has no row in the catalogue",
        ),
        (
            format!("{first}{first}{last}"),
            "fixture-human-only is in the list twice",
        ),
        (
            format!("{first}{last}{first}"),
            "fixture-human-only is in the list twice",
        ),
        (
            format!("{last}{first}"),
            "fixture-human-only is out of order",
        ),
        (
            format!("{first}fixture-pattern"),
            "the last line has no line end",
        ),
    ] {
        list_gives(&list, &area, &[], &[problem]);
    }

    // A line that holds anything but an id. The number is no number of a benchmark.
    for line in [
        "fixture-planned 1",
        "fixture-planned # made up",
        "# made up",
        "",
        " fixture-planned",
        "fixture-planned ",
        "fixture-planned\r",
    ] {
        list_gives(
            &format!("{first}{last}{line}\n"),
            &area,
            &[],
            &[&format!("line 3: {line:?} is not a check id")],
        );
    }

    list_gives("", &marked(&[]), &[], &["the last line has no line end"]);
}

#[test]
fn a_cis_mapping_ends_the_wait_of_the_checks_of_its_release() {
    // Two checks are in an item of the STIG, so they have no mark.
    let area = marked(&["fixture-other-release", "fixture-pattern"]);
    let list = "fixture-human-only\nfixture-other-release\nfixture-pattern\nfixture-performed\n";
    list_gives(list, &area, &[stig(STIG)], &[]);
    list_gives(
        list,
        &area,
        &[stig(STIG), cis(CIS)],
        &[
            "fixture-human-only is in the list beside cis-ubuntu-24.04-99.0.0",
            "fixture-pattern is in the list beside cis-ubuntu-24.04-99.0.0",
            "fixture-performed is in the list beside cis-ubuntu-24.04-99.0.0",
        ],
    );

    // With a mark and without one, the line is the one problem of the list.
    for area in [marked(&["fixture-human-only"]), marked(&[])] {
        list_gives(
            "fixture-human-only\n",
            &area,
            &[cis(CIS)],
            &["fixture-human-only is in the list beside cis-ubuntu-24.04-99.0.0"],
        );
    }
}

#[test]
fn the_ids_of_the_catalogue_come_from_the_area_tables() {
    let text = "| Area | Checks |\n| --- | --- |\n| `ssh` | 1 |\n\n\
        | Id | Fix |\n| --- | --- |\n| `fixture-b` | Advice only |\n| `fixture-a` | `x` |\n\n\
        | `logging` | 1 |\n";
    assert_eq!(
        catalogue_ids(text),
        BTreeSet::from(["fixture-a", "fixture-b"])
    );
}

#[test]
fn the_trace_rule_shows_both_results() {
    let reviewed = with(
        STIG,
        "status = \"unreviewed\"",
        "status = \"not-covered\"\nnote = \"Made up.\"",
    );
    let none: [&str; 0] = [];
    assert_eq!(
        trace_problems(&library(AREA), &[stig(&reviewed), cis(CIS)]),
        none
    );
    // The mark for a waiting CIS mapping counts too.
    let mark = "refs = \"none\"\nrefs_reason = \"No made-up benchmark has it.\"\n";
    let waiting = library(&with(AREA, mark, "refs = \"cis-pending\"\n"));
    assert_eq!(trace_problems(&waiting, &[stig(&reviewed), cis(CIS)]), none);

    let unmarked = library(&with(AREA, mark, ""));
    assert_eq!(
        trace_problems(&unmarked, &[stig(STIG), cis(CIS)]),
        [
            "stig-ubuntu-24.04-v99r9: TEST-99-000006 is unreviewed",
            "fixture-other-release is in no mapping and has no refs",
        ]
    );
}

// --- The embedded mappings ---------------------------------------------------------------------

#[test]
fn the_list_of_the_checks_that_wait_for_cis_holds() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read =
        |path: &str| fs::read_to_string(root.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"));
    let mappings = mapping::built_in().unwrap_or_else(|e| panic!("{e}"));
    let library = Library::built_in().unwrap_or_else(|e| panic!("{e}"));
    let none: [&str; 0] = [];
    assert_eq!(
        list_problems(
            &read("checks-library/cis-pending.txt"),
            &catalogue_ids(&read("docs/designs/check_library_catalogue.md")),
            &library,
            &mappings
        ),
        none
    );
}

#[test]
fn the_built_in_mappings_hold() {
    let mappings = mapping::built_in().unwrap_or_else(|e| panic!("{e}"));
    let library = Library::built_in().unwrap_or_else(|e| panic!("{e}"));
    let none: [&str; 0] = [];
    assert_eq!(library_problems(&library, &mappings), none);

    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../checks-library/mapping");
    let on_disk: BTreeSet<String> = match fs::read_dir(&folder) {
        Ok(entries) => entries
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(".toml"))
            .collect(),
        // Git keeps no empty folder, so without a mapping file there is no folder.
        Err(e) if e.kind() == ErrorKind::NotFound => BTreeSet::new(),
        Err(e) => panic!("{}: {e}", folder.display()),
    };
    let embedded: BTreeSet<String> = mappings
        .iter()
        .map(|m| format!("{}.toml", m.short))
        .collect();
    assert_eq!(
        embedded, on_disk,
        "run cargo clean -p checks when the folder changed during a build"
    );
}

/// The catalogue says which rules the checks serve and which rules no check names. So together it
/// names every rule of the STIG version that its "How to read a row" gives, and no other one.
#[test]
fn the_catalogue_names_the_rules_of_its_stig() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/designs/check_library_catalogue.md");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let version = text
        .lines()
        .find_map(|line| line.strip_prefix("*   **STIG.** "))
        .and_then(|line| line.split_once("Ubuntu 24.04 LTS STIG, "))
        .and_then(|(_, rest)| rest.split_once(','))
        .map(|(version, _)| version)
        .expect("How to read a row gives the version of the STIG");

    let mappings = mapping::built_in().unwrap_or_else(|e| panic!("{e}"));
    let mapping = mappings
        .iter()
        .find(|m| {
            matches!(m.publisher, Publisher::Stig { .. })
                && m.distribution == "ubuntu 24.04"
                && m.version == version
        })
        .unwrap_or_else(|| panic!("no built-in STIG mapping of ubuntu 24.04 has {version}"));
    let in_mapping: BTreeSet<&str> = mapping.items.iter().map(|i| i.id.as_str()).collect();

    let prefix = "UBTU-24-";
    let in_catalogue: BTreeSet<&str> = text
        .match_indices(prefix)
        .map(|(start, _)| {
            let id = &text[start..];
            let end = id[prefix.len()..]
                .find(|c: char| !c.is_ascii_alphanumeric())
                .map_or(id.len(), |n| prefix.len() + n);
            &id[..end]
        })
        .collect();

    let differ: Vec<&&str> = in_mapping.symmetric_difference(&in_catalogue).collect();
    assert!(
        differ.is_empty(),
        "only in one of {} and the catalogue: {differ:?}",
        mapping.short
    );
}
