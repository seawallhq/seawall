//! Tests of the draft checks: the rendering of triples, the way back and the marks.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use checks::draft::{
    DISTRIBUTIONS, DraftError, Map, Mark, Presence, Triple, marks, render, triples,
};
use checks::{Check, Context, Fact, Library, ReadKey, ReadOutcome, State};

const LIBDE265: &str = r#"[[check]]
id = "libde265-dsa"
title = "Every installed package is at or above its security fix"
area = "packages"
class = "human-only"
exposure = "initial-access"
distributions = ["debian 13", "ubuntu 24.04"]
profiles = ["baseline", "strict"]
retest = "always"
read = [
  { fact = "package_version", argument = "libde265-0", finding_when = { version_below = "1.1.3-0+deb13u1" }, finding_when_by_distribution = { "ubuntu 24.04" = { version_below = "1.0.15-1ubuntu0.2" } } },
]
advice = "The installed version is below the version that fixes known vulnerabilities. Upgrade it to 1.1.3-0+deb13u1 or later on Debian 13, or to 1.0.15-1ubuntu0.2 or later on Ubuntu 24.04. Seawall does not upgrade packages."
"#;

const GENERAL_ADVICE: &str = "The installed version is below the version that fixes known \
    vulnerabilities. Upgrade it to the fixed version that this check gives for the package and the \
    distribution, or later. Seawall does not upgrade packages.";

fn triple(package: &str, distribution: &str, fixed_version: &str) -> Triple {
    Triple {
        package: package.to_string(),
        distribution: distribution.to_string(),
        fixed_version: fixed_version.to_string(),
    }
}

fn map(entries: &[(&str, &[&str])]) -> Map {
    entries
        .iter()
        .map(|(source, binaries)| {
            let binaries = binaries.iter().map(|b| b.to_string()).collect();
            (source.to_string(), binaries)
        })
        .collect()
}

/// Renders without a map.
fn plain(triples: &[Triple]) -> Result<String, DraftError> {
    render("draft", triples, &Map::new())
}

/// Parses an area file `packages` and gives its check.
fn parse(text: &str, id: &str) -> Check {
    let library = Library::parse_area("packages", text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    library.check(id).expect("the check of the draft").clone()
}

fn state(check: &Check, distribution: &str, version: &str) -> State {
    let reads: BTreeMap<ReadKey, ReadOutcome> = check
        .needed_reads()
        .into_iter()
        .map(|key| (key, ReadOutcome::Complete(version.to_string())))
        .collect();
    check
        .evaluate(&Context {
            distribution: Some(distribution),
            reads: &reads,
            requirements: &BTreeMap::new(),
            today: "2026-12-23",
            advisories: None,
        })
        .state
}

#[test]
fn the_bytes_are_fixed_for_every_order_of_the_triples() {
    let debian = triple("libde265-0", "debian 13", "1.1.3-0+deb13u1");
    let ubuntu = triple("libde265-0", "ubuntu 24.04", "1.0.15-1ubuntu0.2");
    for order in [[&debian, &ubuntu], [&ubuntu, &debian]] {
        let order = order.map(Clone::clone);
        assert_eq!(
            render("libde265-dsa", &order, &Map::new()).as_deref(),
            Ok(LIBDE265)
        );
    }

    let four = [
        triple("zlib1g", "debian 12", "1"),
        triple("zlib1g", "debian 13", "2"),
        triple("bash", "debian 12", "3"),
        triple("bash", "debian 13", "4"),
    ];
    let text = plain(&four).unwrap();
    assert!(text.find("\"bash\"") < text.find("\"zlib1g\""));
    for a in 0..4 {
        for b in 0..4 {
            let mut order = four.clone();
            order.swap(a, b);
            assert_eq!(plain(&order).as_ref(), Ok(&text));
        }
    }
}

#[test]
fn the_package_file_of_the_library_round_trips() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../checks-library/packages.toml");
    let text = fs::read_to_string(path).unwrap();
    // A draft carries no mark for a benchmark, so the one mark of the file is left out.
    let mark = "refs = \"cis-pending\"\n";
    assert_eq!(text.matches(mark).count(), 1);
    let library = Library::parse_area("packages", &text.replacen(mark, "", 1)).unwrap();
    let id = "package-below-fixed";
    let rendered = render(id, &triples(library.check(id).unwrap()), &Map::new()).unwrap();
    assert_eq!(Library::parse_area("packages", &rendered), Ok(library));
    let again = render(id, &triples(&parse(&rendered, id)), &Map::new());
    assert_eq!(again, Ok(rendered));
}

#[test]
fn every_form_of_a_package_name_renders() {
    for name in [
        "bash",
        "libstdc++6",
        "python3.13",
        "linux-image-amd64",
        "0ad",
    ] {
        let input = [triple(name, "debian 13", "1.0")];
        assert_eq!(triples(&parse(&plain(&input).unwrap(), "draft")), input);
    }
}

#[test]
fn the_map_names_the_binary_packages() {
    let input = [
        triple("curl", "debian 13", "8.0-1"),
        triple("bash", "debian 13", "5.0-1"),
    ];
    let names = map(&[("curl", &["libcurl4t64", "curl"])]);
    let check = parse(&render("draft", &input, &names).unwrap(), "draft");
    assert_eq!(
        triples(&check),
        [
            triple("bash", "debian 13", "5.0-1"),
            triple("curl", "debian 13", "8.0-1"),
            triple("libcurl4t64", "debian 13", "8.0-1"),
        ]
    );

    let one = map(&[("curl", &["common"]), ("bash", &["common"])]);
    assert!(matches!(
        render("draft", &input, &one),
        Err(DraftError::TwoVersions(_))
    ));
    let equal = [
        triple("curl", "debian 13", "8.0-1"),
        triple("bash", "debian 13", "8.0-1"),
    ];
    let check = parse(&render("draft", &equal, &one).unwrap(), "draft");
    assert_eq!(triples(&check), [triple("common", "debian 13", "8.0-1")]);

    assert!(matches!(
        render("draft", &input, &map(&[("curl", &[])])),
        Err(DraftError::EmptyMapEntry(_))
    ));
    assert!(matches!(
        render("draft", &input, &map(&[("curl", &["Bad"])])),
        Err(DraftError::BadPackage(_))
    ));
}

#[test]
fn a_bad_id_and_no_triple_are_refused() {
    let input = [triple("bash", "debian 13", "1.0")];
    for id in ["", "Draft", "a\"b", "a\nb"] {
        let error = render(id, &input, &Map::new()).unwrap_err();
        assert!(matches!(error, DraftError::BadId(_)), "{id:?}");
    }
    assert!(matches!(plain(&[]), Err(DraftError::NoTriple(_))));
}

#[test]
fn package_names_are_checked_at_their_edges() {
    for name in ["ab".to_string(), "a".repeat(64)] {
        parse(
            &plain(&[triple(&name, "debian 13", "1.0")]).unwrap(),
            "draft",
        );
    }
    let long = "a".repeat(65);
    for name in [
        "",
        "a",
        long.as_str(),
        "Bash",
        "-ab",
        "ba\"sh",
        "ba\nsh",
        "ba sh",
    ] {
        let error = plain(&[triple(name, "debian 13", "1.0")]).unwrap_err();
        assert!(matches!(error, DraftError::BadPackage(_)), "{name:?}");
    }
}

#[test]
fn distributions_are_a_closed_list() {
    for distribution in DISTRIBUTIONS {
        let input = [triple("bash", distribution, "1.0")];
        assert_eq!(triples(&parse(&plain(&input).unwrap(), "draft")), input);
    }
    for distribution in ["debian 11", "debian 14", "Debian 13", "debian 13\n", ""] {
        let error = plain(&[triple("bash", distribution, "1.0")]).unwrap_err();
        assert!(
            matches!(error, DraftError::BadDistribution(_)),
            "{distribution:?}"
        );
    }
}

#[test]
fn fixed_versions_are_checked_at_their_edges() {
    for version in ["1".repeat(64), "0.1".to_string(), "1:0".to_string()] {
        parse(
            &plain(&[triple("bash", "debian 13", &version)]).unwrap(),
            "draft",
        );
    }
    let long = "1".repeat(65);
    for version in [
        "",
        long.as_str(),
        "<end-of-life>",
        "1\"",
        "1\n",
        "0",
        "0-0",
        "0~1",
    ] {
        let error = plain(&[triple("bash", "debian 13", version)]).unwrap_err();
        assert!(matches!(error, DraftError::BadVersion(_)), "{version:?}");
    }
}

#[test]
fn a_refused_value_is_not_in_the_message() {
    let bad = "MARKER\u{1b}[31m";
    for input in [
        triple(bad, "debian 13", "1.0"),
        triple("bash", bad, "1.0"),
        triple("bash", "debian 13", bad),
    ] {
        let message = plain(&[input]).unwrap_err().to_string();
        assert!(!message.contains("MARKER"), "{message}");
    }
    let message = render(bad, &[], &Map::new()).unwrap_err().to_string();
    assert!(!message.contains("MARKER"), "{message}");
}

#[test]
fn a_repeated_triple_counts_once_and_two_versions_are_refused() {
    let one = triple("bash", "debian 13", "1.0");
    assert_eq!(
        plain(&[one.clone(), one.clone()]),
        plain(std::slice::from_ref(&one))
    );
    for other in ["1.1", "1.0-0"] {
        assert_eq!(
            plain(&[one.clone(), triple("bash", "debian 13", other)]),
            Err(DraftError::TwoVersions(format!(
                "bash has two fixed versions for debian 13: 1.0 and {other}"
            )))
        );
    }
}

#[test]
fn a_package_without_a_version_for_a_listed_distribution_is_refused() {
    let input = [
        triple("bash", "debian 13", "1.0"),
        triple("curl", "debian 13", "1.0"),
        triple("curl", "ubuntu 24.04", "1.0"),
    ];
    assert_eq!(
        plain(&input),
        Err(DraftError::UnevenTriples(
            "bash has no fixed version for ubuntu 24.04, which another package has".to_string()
        ))
    );
}

#[test]
fn a_draft_has_at_most_eight_packages() {
    let input: Vec<Triple> = (0..9)
        .map(|i| triple(&format!("package{i}"), "debian 13", "1.0"))
        .collect();
    let check = parse(&plain(&input[..8]).unwrap(), "draft");
    assert_eq!(check.needed_reads().len(), 8);
    assert!(matches!(plain(&input), Err(DraftError::TooManyPackages(_))));
}

#[test]
fn the_largest_drafts_fit_the_format() {
    // The first digit differs between packages when `shared` is false.
    let largest = |shared: bool| -> Vec<Triple> {
        let packages = 0..8;
        packages
            .flat_map(|p| {
                DISTRIBUTIONS.map(|distribution| {
                    let digit = if shared { 1 } else { p + 1 };
                    let version = format!("{digit}{}", "0".repeat(63));
                    triple(&format!("{p}{}", "a".repeat(63)), distribution, &version)
                })
            })
            .collect()
    };
    let id = "a".repeat(64);
    for (shared, general) in [(true, false), (false, true)] {
        let text = render(&id, &largest(shared), &Map::new()).unwrap();
        assert!(text.len() < 24 * 1024);
        let check = parse(&text, &id);
        assert_eq!(triples(&check).len(), 40);
        assert!(check.advice().len() <= 600);
        assert_eq!(check.advice() == GENERAL_ADVICE, general);
    }
}

#[test]
fn the_advice_names_the_versions_that_all_packages_share() {
    let advice = |input: &[Triple]| parse(&plain(input).unwrap(), "draft").advice().to_string();
    let bash = triple("bash", "debian 12", "1.0");
    assert!(
        advice(std::slice::from_ref(&bash)).contains("Upgrade it to 1.0 or later on Debian 12. ")
    );
    assert!(advice(&[bash.clone(), triple("curl", "debian 12", "1.0")]).contains(" 1.0 or later"));
    assert_eq!(
        advice(&[bash.clone(), triple("curl", "debian 12", "1.1")]),
        GENERAL_ADVICE
    );
    let three = [
        bash,
        triple("bash", "debian 13", "2.0"),
        triple("bash", "ubuntu 26.04", "3.0"),
    ];
    assert!(advice(&three).contains(
        "to 1.0 or later on Debian 12, to 2.0 or later on Debian 13, or to 3.0 or later on Ubuntu 26.04."
    ));
}

#[test]
fn a_draft_reads_each_package_once_and_compares_each_distribution() {
    let check = parse(LIBDE265, "libde265-dsa");
    assert_eq!(
        check.needed_reads(),
        [ReadKey {
            fact: Fact::PackageVersion,
            words: vec!["libde265-0".to_string()],
        }]
    );
    for (distribution, version, expected) in [
        ("debian 13", "1.1.3-0", State::Finding),
        ("debian 13", "1.1.3-0+deb13u1", State::Clean),
        ("ubuntu 24.04", "1.0.15-1ubuntu0.1", State::Finding),
        ("ubuntu 24.04", "1.0.15-1ubuntu0.2", State::Clean),
        ("debian 12", "1.0", State::Skipped),
    ] {
        assert_eq!(state(&check, distribution, version), expected, "{version}");
    }
}

#[test]
fn a_check_of_another_fact_has_no_triple() {
    let library = Library::built_in().unwrap();
    assert_eq!(triples(library.check("ssh-password-login").unwrap()), []);
}

#[test]
fn marks_find_whole_tokens_only() {
    use Presence::{InInput, NotInInput};
    let version = "1.2.3-1";
    for (text, expected) in [
        ("Fixed in 1.2.3-1 for all.", InInput),
        ("1.2.3-1 has the fix", InInput),
        ("the fix is in 1.2.3-1", InInput),
        ("1.2.3-1", InInput),
        ("(1.2.3-1)", InInput),
        ("1.2.3-1, 1.2.4-1", InInput),
        ("in 1.2.3-1+deb13u1", NotInInput),
        ("in 1.2.3-1~bpo1", NotInInput),
        ("in 1.2.3-1-2", NotInInput),
        ("in 1.2.3-1.1", NotInInput),
        ("in 1.2.3-1:2", NotInInput),
        // A `.`, `:` or `-` before a blank or the end of the text ends the sentence, not the value.
        ("in 1.2.3-1.", InInput),
        ("in 1.2.3-1:", InInput),
        ("in 1.2.3-1- now", InInput),
        ("(\"in 1.2.3-1.\"), now", InInput),
        // A wildcard or a placeholder goes on with the value.
        ("in the 1.2.3-1.* series", NotInInput),
        ("in 1.2.3-1-<abi>", NotInInput),
        ("in 1.2.3-1-`uname -r`", NotInInput),
        ("in 1.2.3-1+ now", NotInInput),
        ("in 1.2.3-12", NotInInput),
        ("in 1:1.2.3-1", NotInInput),
        ("in +1.2.3-1", NotInInput),
        ("in ~1.2.3-1", NotInInput),
        ("in -1.2.3-1", NotInInput),
        ("in .1.2.3-1", NotInInput),
        ("in 11.2.3-1", NotInInput),
        ("in \u{e9}1.2.3-1", NotInInput),
        ("in 1.2.3-1\u{e9}", NotInInput),
        ("in \u{201c}1.2.3-1\u{201d}", InInput),
        ("1.2.3-1+deb13u1 and then 1.2.3-1", InInput),
        ("1.2.4-1", NotInInput),
        ("", NotInInput),
    ] {
        let mark = marks(text, &[triple("bash", "debian 13", version)]);
        assert_eq!(mark[0].fixed_version, expected, "{text:?}");
        assert_eq!(mark[0].package, NotInInput, "{text:?}");
    }
    // A hit that starts inside an earlier one.
    assert_eq!(
        marks("xa a a", &[triple("a a", "", "")])[0].package,
        InInput
    );
    // An empty value is never in the text.
    assert_eq!(marks("a  b", &[triple("", "", "")])[0].package, NotInInput);
}

#[test]
fn marks_keep_the_order_of_the_triples() {
    let input = [
        triple("bash", "debian 13", "1.0"),
        triple("curl", "debian 13", "2.0"),
    ];
    let mark = |package, fixed_version| Mark {
        package,
        fixed_version,
    };
    assert_eq!(
        marks("bash is fixed in 2.0", &input),
        [
            mark(Presence::InInput, Presence::NotInInput),
            mark(Presence::NotInInput, Presence::InInput),
        ]
    );
    assert_eq!(Presence::InInput.as_str(), "in_input");
    assert_eq!(Presence::NotInInput.as_str(), "not_in_input");
}
