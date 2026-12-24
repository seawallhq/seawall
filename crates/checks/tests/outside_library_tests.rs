//! Tests of the shipped files of checks-library/outside/ against the tables and lists of "Outside
//! checks" in docs/designs/domain_assessment.md.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use checks::Library;
use checks::outside::{OBSERVATIONS, OutsideLibrary, Scope};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn design() -> String {
    fs::read_to_string(repo().join("docs/designs/domain_assessment.md")).expect("the design")
}

fn outside() -> OutsideLibrary {
    let library = Library::built_in().expect("the inside library");
    let inside_ids: BTreeSet<&str> = library.ids().collect();
    OutsideLibrary::built_in(&inside_ids).unwrap_or_else(|e| panic!("{e}"))
}

/// The back-quoted words of a text, without those in parentheses.
fn quoted(text: &str) -> Vec<String> {
    let mut depth = 0;
    let outer: String = text
        .chars()
        .filter(|c| {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => return depth == 0,
            }
            false
        })
        .collect();
    outer
        .split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_string)
        .collect()
}

/// The cells of each row of phase `passive` of the table with this header line.
fn passive_rows(design: &str, header: &str) -> Vec<Vec<String>> {
    let table = design
        .split_once(header)
        .unwrap_or_else(|| panic!("no table {header}"))
        .1;
    table
        .lines()
        .skip(2)
        .take_while(|l| l.starts_with('|'))
        .map(|l| {
            l.trim_matches('|')
                .split('|')
                .map(|c| c.trim().to_string())
                .collect::<Vec<_>>()
        })
        .filter(|row| row[1] == "passive")
        .collect()
}

/// The back-quoted names of the first sentence of the paragraph with this label, after its colon.
fn design_list(design: &str, label: &str) -> Vec<String> {
    let line = design
        .lines()
        .find(|l| l.starts_with(label))
        .unwrap_or_else(|| panic!("no paragraph {label}"));
    let list = line.split_once(": ").expect("a list").1;
    quoted(list.split(". ").next().expect("a sentence"))
}

#[test]
fn every_file_of_the_folder_is_in_the_library() {
    let outside = outside();
    let mut expected: BTreeSet<String> = outside
        .checks()
        .map(|c| format!("{}.toml", c.id()))
        .collect();
    expected.extend(["labels.txt", "dkim-selectors.txt"].map(str::to_string));
    let files: BTreeSet<String> = fs::read_dir(repo().join("checks-library/outside"))
        .expect("the folder")
        .map(|e| {
            e.expect("an entry")
                .file_name()
                .into_string()
                .expect("UTF-8")
        })
        .collect();
    assert_eq!(files, expected);
}

#[test]
fn each_check_equals_its_row_of_the_design() {
    let outside = outside();
    let rows = passive_rows(
        &design(),
        "| Check id | Phase | Observation | Finding values | Ports | Applies | Related inside check |",
    );
    assert_eq!(rows.len(), 10);
    assert_eq!(outside.checks().count(), 10);
    for row in rows {
        let id = &quoted(&row[0])[0];
        let check = outside.check(id).unwrap_or_else(|| panic!("no {id}"));
        assert_eq!(check.id(), id);
        assert_eq!(check.phase().as_str(), row[1], "{id}");
        assert_eq!([check.observation().name], *quoted(&row[2]), "{id}");
        assert_eq!(check.finding(), quoted(&row[3]), "{id}");
        assert_eq!([&row[4], &row[5]], ["", ""], "{id}: ports and applies");
        let related: Vec<&str> = check.related_inside().into_iter().collect();
        assert_eq!(related, quoted(&row[6]), "{id}");
    }
}

#[test]
fn the_observations_equal_the_passive_rows_of_the_design() {
    let rows = passive_rows(
        &design(),
        "| Observation | Phase | Scope | Values | Not checked |",
    );
    assert_eq!(rows.len(), OBSERVATIONS.len());
    for (observation, row) in OBSERVATIONS.iter().zip(rows) {
        let name = observation.name;
        assert_eq!([name], *quoted(&row[0]));
        assert_eq!(observation.phase.as_str(), row[1], "{name}");
        assert_eq!(observation.scope.as_str(), row[2], "{name}");
        assert_eq!(observation.values, quoted(&row[3]), "{name}");
        assert_eq!(observation.not_checked, quoted(&row[4]), "{name}");
    }
}

#[test]
fn the_labels_and_selectors_are_the_distinct_names_of_the_design() {
    let (outside, design) = (outside(), design());
    for (names, label, count) in [
        (outside.labels(), "**Labels.**", 50),
        (outside.dkim_selectors(), "**DKIM selectors.**", 20),
    ] {
        assert_eq!(names, design_list(&design, label), "{label}");
        assert_eq!(names.len(), count, "{label}");
        let distinct: BTreeSet<&String> = names.iter().collect();
        assert_eq!(distinct.len(), count, "{label}");
    }
}

#[test]
fn the_guidance_uses_only_the_placeholders_that_its_card_can_fill() {
    for check in outside().checks() {
        let id = check.id();
        let guidance = check.guidance();
        let not_checked = guidance.not_checked.as_deref().unwrap_or_default();
        assert!(not_checked.contains("{reason}"), "{id}");
        let texts = [
            &guidance.title,
            &guidance.change,
            &guidance.breaks,
            &guidance.verify,
            not_checked,
        ]
        .join("\n");
        // "Guidance cards and status" of the design computes a suggestion for these three.
        let suggests = ["dmarc-missing", "dmarc-weak", "spf-permissive"].contains(&id);
        assert_eq!(texts.contains("{suggested}"), suggests, "{id}");
        if check.scope() == Scope::Domain {
            for placeholder in ["{host}", "{address}", "{port}"] {
                assert!(!texts.contains(placeholder), "{id}: {placeholder}");
            }
        }
    }
}

#[test]
fn the_mta_sts_policy_file_comes_before_its_record() {
    let outside = outside();
    let check = outside.check("mta-sts-missing").expect("the check");
    let change = &check.guidance().change;
    let file = change
        .find("https://mta-sts.{domain}/.well-known/mta-sts.txt")
        .expect("the policy file");
    let record = change.find("_mta-sts.{domain}").expect("the record");
    assert!(file < record, "{change}");
}

#[test]
fn the_spf_card_has_its_own_instruction_for_a_redirect() {
    let outside = outside();
    let guidance = outside
        .check("spf-permissive")
        .expect("the check")
        .guidance();
    // Receivers ignore redirect= in a record that has an all term (RFC 7208, section 6.1).
    for text in [
        "For a record with an all term, or with no redirect=, publish {suggested}",
        "with include: in place of redirect=",
        "Never add -all after redirect=",
    ] {
        assert!(guidance.change.contains(text), "{text}");
    }
    assert!(guidance.verify.contains("redirect="));
}

#[test]
fn the_mail_cards_name_what_makes_a_record_invalid() {
    let outside = outside();
    let guidance = |id: &str| outside.check(id).expect("the check").guidance();
    let spf = guidance("spf-permissive");
    let dmarc = guidance("dmarc-weak");
    let level = guidance("spoofing-risk");
    for (card, texts) in [
        (
            &spf.change,
            &[
                "several SPF records, fix spf-missing first",
                "each term that is not valid SPF",
                "each include: of a record that lets every server pass",
                "each network with the prefix /0",
            ][..],
        ),
        (&spf.verify, &["one SPF record with only valid terms"]),
        (
            &dmarc.change,
            &[
                "several DMARC records, fix dmarc-missing first",
                "has p=none or no valid p, replace",
                // The advice never lowers a policy.
                "already has p=reject or p=quarantine, keep p.",
                "Put v=DMARC1 at the very start of the record",
                "invalid or repeated tag, and remove pct and t=y",
                "When p itself is repeated, keep the strictest one",
            ],
        ),
        (
            &level.change,
            &[
                "low only when both records are valid",
                "A pct below 100, t=y, sp=none and np=none each keep p=reject",
                "reads only the DMARC record of {domain} itself",
                "the policy of a parent domain can already apply",
            ],
        ),
    ] {
        for text in texts {
            assert!(card.contains(text), "{text}: {card}");
        }
    }
}

#[test]
fn the_dkim_card_adds_the_new_selector_to_the_scope_file() {
    let outside = outside();
    let change = &outside
        .check("dkim-weak")
        .expect("the check")
        .guidance()
        .change;
    let scope_file = change.find("dkim_selectors").expect("the scope file key");
    let removal = change.find("remove the record").expect("the removal");
    assert!(scope_file < removal, "{change}");
}

#[test]
fn the_dmarc_and_caa_cards_read_the_parent_domains_before_a_record_is_published() {
    let outside = outside();
    for id in ["dmarc-missing", "caa-missing"] {
        let change = &outside.check(id).expect("the check").guidance().change;
        let parent = change.find("parent domains").expect("the parent domains");
        let publish = change
            .find("ublish one TXT record")
            .or_else(|| change.find("Publish a CAA record"))
            .expect("the record to publish");
        assert!(parent < publish, "{id}: {change}");
    }
    let dmarc = outside.check("dmarc-missing").expect("the check");
    assert!(
        dmarc
            .guidance()
            .change
            .contains("never publish a weaker policy")
    );
}

#[test]
fn the_inside_library_lists_its_ids_in_order() {
    let library = Library::built_in().expect("the inside library");
    let ids: Vec<&str> = library.ids().collect();
    assert!(ids.is_sorted());
    assert!(ids.contains(&"ssh-password-login"));
    assert!(ids.iter().all(|id| library.check(id).is_some()));
    // Every check is in the profile `strict`.
    let strict = library.profile("strict").expect("the profile");
    assert_eq!(ids.len(), strict.len());
}
