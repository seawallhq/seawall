//! Tests of the outside check file format through the public API: each form that is refused, the
//! lists of names, and the states of a result and of a check line.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use checks::Library;
use checks::outside::{
    OBSERVATIONS, OutsideCheck, OutsideError, ResultState, Scope, line_state, parse_names,
    parse_outside,
};

/// A valid passive file with every key that such a file can have.
const FIXTURE: &str = r#"id = "dmarc-weak"
phase = "passive"
scope = "domain"
observe = "dmarc_policy"
finding = ["none", "reject_partial"]
related_inside = ""

[guidance]
title = "TITLE"
change = "CHANGE"
breaks = "BREAKS"
verify = "VERIFY"
not_checked = "NOT_CHECKED"
"#;

/// The five texts of `[guidance]`, each with its value in [`FIXTURE`].
const TEXTS: [(&str, &str); 5] = [
    ("title", "TITLE"),
    ("change", "CHANGE"),
    ("breaks", "BREAKS"),
    ("verify", "VERIFY"),
    ("not_checked", "NOT_CHECKED"),
];

/// The built-in library, which this program parses once. No test can change it.
static LIBRARY: LazyLock<Library> =
    LazyLock::new(|| Library::built_in().expect("the inside library"));

fn parse_as(file_name: &str, text: &str) -> Result<OutsideCheck, OutsideError> {
    let inside_ids: BTreeSet<&str> = LIBRARY.ids().collect();
    parse_outside(file_name, text, &inside_ids)
}

fn parse(text: &str) -> Result<OutsideCheck, OutsideError> {
    parse_as("dmarc-weak.toml", text)
}

/// The fixture with one part replaced. The part is in the fixture exactly once.
fn edit(from: &str, to: &str) -> String {
    assert_eq!(FIXTURE.matches(from).count(), 1, "{from:?}");
    FIXTURE.replace(from, to)
}

/// The fixture with another text for one key of `[guidance]`.
fn with_text(key: &str, value: &str, text: &str) -> String {
    edit(
        &format!("\n{key} = \"{value}\""),
        &format!("\n{key} = \"{text}\""),
    )
}

/// Checks that the text is refused with the variant, in a message that names the file and `part`.
#[track_caller]
fn refused(text: &str, variant: fn(String) -> OutsideError, part: &str) {
    let error = parse(text).expect_err(text);
    let message = error.to_string();
    assert_eq!(error, variant(message.clone()), "{text}");
    assert!(message.starts_with("dmarc-weak.toml: "), "{message}");
    assert!(message.contains(part), "{message} does not name {part}");
}

// --- Files that load -------------------------------------------------------------------------

#[test]
fn a_valid_file_loads_with_its_values() {
    let check = parse(FIXTURE).expect("the fixture");
    assert_eq!(check.id(), "dmarc-weak");
    assert_eq!(check.phase().as_str(), "passive");
    assert_eq!(check.scope(), Scope::Domain);
    assert_eq!(check.scope().as_str(), "domain");
    assert_eq!(check.observation().name, "dmarc_policy");
    assert_eq!(check.finding(), ["none", "reject_partial"]);
    assert_eq!(check.related_inside(), None);
    let guidance = check.guidance();
    assert_eq!(guidance.title, "TITLE");
    assert_eq!(guidance.change, "CHANGE");
    assert_eq!(guidance.breaks, "BREAKS");
    assert_eq!(guidance.verify, "VERIFY");
    assert_eq!(guidance.not_checked.as_deref(), Some("NOT_CHECKED"));
}

#[test]
fn related_inside_is_optional_and_names_an_inside_check() {
    let absent = parse(&edit("related_inside = \"\"\n", "")).expect("no key");
    assert_eq!(absent.related_inside(), None);
    let named = edit(
        "related_inside = \"\"",
        "related_inside = \"ssh-password-login\"",
    );
    let named = parse(&named).expect("an inside check");
    assert_eq!(named.related_inside(), Some("ssh-password-login"));

    refused(
        &edit(
            "related_inside = \"\"",
            "related_inside = \"no-such-check\"",
        ),
        OutsideError::UnknownInside,
        "related_inside: \"no-such-check\"",
    );
    // The ids are those that the caller gives, and no others.
    let error = parse_outside(
        "dmarc-weak.toml",
        &edit(
            "related_inside = \"\"",
            "related_inside = \"ssh-password-login\"",
        ),
        &BTreeSet::new(),
    )
    .expect_err("no inside ids");
    assert!(matches!(error, OutsideError::UnknownInside(_)), "{error:?}");
}

#[test]
fn not_checked_is_optional() {
    for text in [
        edit("not_checked = \"NOT_CHECKED\"\n", ""),
        with_text("not_checked", "NOT_CHECKED", ""),
    ] {
        let check = parse(&text).expect(&text);
        assert_eq!(check.guidance().not_checked, None);
    }
}

#[test]
fn each_placeholder_loads_in_each_text() {
    for placeholder in [
        "{domain}",
        "{host}",
        "{address}",
        "{port}",
        "{value}",
        "{evidence}",
        "{suggested}",
        "{reason}",
    ] {
        for (key, value) in TEXTS {
            // Alone, and twice with a character of more than one byte before it.
            for text in [
                placeholder.to_string(),
                format!("é{placeholder}{placeholder}."),
            ] {
                parse(&with_text(key, value, &text))
                    .unwrap_or_else(|e| panic!("{key} {text}: {e}"));
            }
        }
    }
}

// --- Keys ------------------------------------------------------------------------------------

#[test]
fn an_unknown_key_is_refused_at_each_level() {
    refused(
        &edit("scope =", "severity = \"high\"\nscope ="),
        OutsideError::Toml,
        "severity",
    );
    refused(
        &edit("title =", "summary = \"x\"\ntitle ="),
        OutsideError::Toml,
        "summary",
    );
    refused(
        &format!("{FIXTURE}\n[extra]\n"),
        OutsideError::Toml,
        "extra",
    );
}

#[test]
fn a_text_that_is_not_toml_is_refused() {
    refused("id = ", OutsideError::Toml, "");
}

#[test]
fn each_required_key_is_required() {
    for key in [
        "id", "phase", "scope", "observe", "finding", "title", "change", "breaks", "verify",
    ] {
        let start = format!("{key} = ");
        let lines: Vec<&str> = FIXTURE.lines().filter(|l| !l.starts_with(&start)).collect();
        assert_eq!(lines.len(), FIXTURE.lines().count() - 1, "{key}");
        refused(
            &lines.join("\n"),
            OutsideError::Toml,
            &format!("missing field `{key}`"),
        );
    }
    let no_guidance = FIXTURE.split("[guidance]").next().expect("a part");
    refused(no_guidance, OutsideError::Toml, "missing field `guidance`");
}

#[test]
fn a_passive_file_has_no_key_of_an_active_file() {
    for (key, values) in [
        ("applies", ["\"any\"", "\"\""]),
        ("ports", ["[443]", "[]"]),
        ("paths", ["[\"/.env\"]", "[]"]),
    ] {
        for value in values {
            refused(
                &edit("related_inside = \"\"", &format!("{key} = {value}")),
                OutsideError::ActiveKey,
                &format!("{key}: "),
            );
        }
    }
}

// --- Values ----------------------------------------------------------------------------------

#[test]
fn a_bad_id_is_refused() {
    for id in ["Dmarc", "-a", "", "a_b", &"a".repeat(65)] {
        refused(
            &edit("id = \"dmarc-weak\"", &format!("id = \"{id}\"")),
            OutsideError::BadId,
            "id: ",
        );
    }
    let longest = "a".repeat(64);
    let text = edit("id = \"dmarc-weak\"", &format!("id = \"{longest}\""));
    parse_as(&format!("{longest}.toml"), &text).expect("an id of 64 characters");
}

#[test]
fn a_file_name_other_than_the_id_is_refused() {
    for name in [
        "dmarc-missing.toml",
        "dmarc-weak",
        "dmarc-weak.txt",
        "outside/dmarc-weak.toml",
        "",
    ] {
        let error = parse_as(name, FIXTURE).expect_err(name);
        assert!(
            matches!(error, OutsideError::FileName(_)),
            "{name}: {error:?}"
        );
    }
}

#[test]
fn an_unknown_phase_or_scope_is_refused() {
    refused(
        &edit("\"passive\"", "\"probe\""),
        OutsideError::BadPhase,
        "phase: \"probe\"",
    );
    refused(
        &edit("\"domain\"", "\"zone\""),
        OutsideError::BadScope,
        "scope: \"zone\"",
    );
}

#[test]
fn an_unknown_observation_is_refused() {
    refused(
        &edit("\"dmarc_policy\"", "\"dmarc_colour\""),
        OutsideError::UnknownObservation,
        "observe: \"dmarc_colour\"",
    );
    // The active observations are not built yet.
    refused(
        &edit("\"dmarc_policy\"", "\"tcp_open\"").replace("\"passive\"", "\"active\""),
        OutsideError::UnknownObservation,
        "observe: \"tcp_open\"",
    );
}

#[test]
fn a_phase_or_scope_that_does_not_fit_the_observation_is_refused() {
    refused(
        &edit("\"passive\"", "\"active\""),
        OutsideError::PhaseMismatch,
        "phase: ",
    );
    refused(
        &edit("\"domain\"", "\"host\""),
        OutsideError::ScopeMismatch,
        "scope: ",
    );
}

#[test]
fn a_bad_finding_list_is_refused() {
    let list = "[\"none\", \"reject_partial\"]";
    refused(&edit(list, "[]"), OutsideError::EmptyFinding, "finding: ");
    for (values, part) in [
        ("[\"missing\"]", "\"missing\""),
        ("[\"none\", \"\"]", "\"\""),
        // A "Not checked" value is a reason and never a finding.
        ("[\"file_proof_only\"]", "\"file_proof_only\""),
        ("[\"none\", \"none\"]", "\"none\" is repeated"),
    ] {
        refused(
            &edit(list, values),
            OutsideError::BadFinding,
            &format!("finding: {part}"),
        );
    }
}

// --- Guidance texts --------------------------------------------------------------------------

#[test]
fn a_text_has_at_most_1000_characters_and_only_not_checked_can_be_empty() {
    for (key, value) in TEXTS {
        // Characters are counted, not bytes.
        for character in ["a", "é"] {
            let longest = with_text(key, value, &character.repeat(1000));
            parse(&longest).unwrap_or_else(|e| panic!("{key}: {e}"));
            refused(
                &with_text(key, value, &character.repeat(1001)),
                OutsideError::BadText,
                &format!("guidance.{key}: "),
            );
        }
        if key != "not_checked" {
            refused(
                &with_text(key, value, ""),
                OutsideError::BadText,
                &format!("guidance.{key}: "),
            );
        }
    }
}

#[test]
fn a_brace_outside_a_listed_placeholder_is_refused() {
    for (key, value) in TEXTS {
        for text in [
            "a {name} b",
            "{Domain}",
            "{ domain }",
            "{}",
            "a { b",
            "a } b",
            "{domain",
            "domain}",
            "{{domain}}",
            "{domain}}",
            "{domain} then {name}",
        ] {
            refused(
                &with_text(key, value, text),
                OutsideError::BadPlaceholder,
                &format!("guidance.{key}: "),
            );
        }
    }
}

// --- Lists of names --------------------------------------------------------------------------

#[test]
fn a_list_of_names_keeps_its_order() {
    let longest = "a".repeat(63);
    let names = parse_names("labels.txt", &format!("www\nns-1\n0\n{longest}\n")).expect("a list");
    assert_eq!(names, ["www", "ns-1", "0", &longest]);
}

#[test]
fn a_bad_list_of_names_is_refused_with_the_line() {
    let long = format!("www\n{}\n", "a".repeat(64));
    for (text, line) in [
        ("", 1),
        ("\n", 1),
        ("www\n\nmail\n", 2),
        ("www\nmail\nwww\n", 3),
        ("www\nMail\n", 2),
        ("-www\n", 1),
        ("www-\n", 1),
        (long.as_str(), 2),
        ("www\na.b\n", 2),
        ("www\n_dmarc\n", 2),
        ("www\nmail", 2),
        ("# a comment\nwww\n", 1),
        ("www \n", 1),
        ("www\r\n", 1),
    ] {
        let error = parse_names("labels.txt", text).expect_err(text);
        assert!(
            matches!(error, OutsideError::BadName(_)),
            "{text:?}: {error:?}"
        );
        let start = format!("labels.txt: line {line}: ");
        assert!(error.to_string().starts_with(&start), "{text:?}: {error}");
    }
}

// --- States ----------------------------------------------------------------------------------

#[test]
fn each_value_of_each_observation_has_its_state() {
    for observation in &OBSERVATIONS {
        for finding in observation.values {
            let text = FIXTURE
                .replace("\"dmarc_policy\"", &format!("{:?}", observation.name))
                .replace("\"domain\"", &format!("{:?}", observation.scope.as_str()))
                .replace("[\"none\", \"reject_partial\"]", &format!("[{finding:?}]"));
            let check = parse(&text).unwrap_or_else(|e| panic!("{e}"));
            for value in observation.values {
                let expected = if value == finding {
                    ResultState::Finding
                } else {
                    ResultState::Clean
                };
                assert_eq!(
                    check.state_of(value),
                    Some(expected),
                    "{} {value}",
                    observation.name
                );
            }
            for value in observation.not_checked {
                assert_eq!(check.state_of(value), Some(ResultState::NotChecked));
            }
            for value in ["", "timeout", "no_https"] {
                assert_eq!(check.state_of(value), None, "{value:?}");
            }
        }
    }
}

#[test]
fn the_states_have_the_names_of_the_record() {
    let names = [
        ResultState::Clean,
        ResultState::Finding,
        ResultState::CheckFailed,
        ResultState::NotChecked,
    ]
    .map(ResultState::as_str);
    assert_eq!(names, ["clean", "finding", "check_failed", "not_checked"]);
}

#[test]
fn a_line_is_clean_only_when_every_result_is_in_each_order_of_the_states() {
    use ResultState::{CheckFailed, Clean, Finding, NotChecked};

    let mut sequences: Vec<Vec<ResultState>> = vec![Vec::new()];
    let mut checked = 0;
    for _ in 1..=4 {
        sequences = sequences
            .iter()
            .flat_map(|sequence| {
                [Clean, Finding, CheckFailed, NotChecked].map(|state| {
                    let mut longer = sequence.clone();
                    longer.push(state);
                    longer
                })
            })
            .collect();
        for sequence in &sequences {
            let expected = if sequence.contains(&Finding) {
                Finding
            } else if sequence.contains(&CheckFailed) {
                CheckFailed
            } else if sequence.contains(&NotChecked) {
                NotChecked
            } else {
                Clean
            };
            let state = line_state(sequence.iter().copied());
            assert_eq!(state, Some(expected), "{sequence:?}");
            let all_clean = sequence.iter().all(|s| *s == Clean);
            assert_eq!(state == Some(Clean), all_clean, "{sequence:?}");
            checked += 1;
        }
    }
    assert_eq!(checked, 340);
}

#[test]
fn a_line_with_no_result_has_no_state() {
    assert_eq!(line_state([]), None);
}
