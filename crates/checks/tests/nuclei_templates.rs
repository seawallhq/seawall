//! Tests of the nuclei template set: the committed set, each rule and each limit of its form, and
//! the lists of the rules against the documents. They read only files of the repository.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use checks::nuclei::{
    CHECKS, EXCLUDED_PROTOCOLS, EXCLUDED_TAGS, FLAW_FOLDERS, MAX_REQUESTS, PROTOCOLS, TemplateSet,
    TemplateSetError,
};

const PATH: &str = "http/exposed-panels/example-login.yaml";

const HEAD: &str = r#"# The nuclei templates that a person reviewed and allowed. checks-library/README.md gives the rules.
# `seawall-data nuclei-templates` writes this file and keeps no other comment.
version = 1
nuclei = "3.11.1"
templates = "v10.5.4"
templates_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"

[binary]
x86_64 = "1111111111111111111111111111111111111111111111111111111111111111"
aarch64 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
"#;

const ENTRY: &str = r#"
[[template]]
path = "http/exposed-panels/example-login.yaml"
sha256 = ""
protocol = "http"
requests = 1
tags = ["panel", "login"]
check = "admin-panel-exposed"
version_only = false
flaw_trigger = false
reviewed = "2027-01-15"
reviewer = "example"
flaw_trigger_review = ""
"#;

fn read(path: &str) -> String {
    fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(path),
    )
    .unwrap()
}

/// The text with the line of `key` replaced. The key must have one line.
fn with(text: &str, key: &str, value: &str) -> String {
    let start = format!("{key} = ");
    let mut found = 0;
    let lines: Vec<String> = text
        .lines()
        .map(|line| {
            if line.starts_with(&start) {
                found += 1;
                format!("{start}{value}")
            } else {
                line.to_string()
            }
        })
        .collect();
    assert_eq!(found, 1, "{key}");
    lines.join("\n") + "\n"
}

/// The text of [`ENTRY`] with these keys changed.
fn entry(changes: &[(&str, &str)]) -> String {
    changes
        .iter()
        .fold(ENTRY.to_string(), |text, (key, value)| {
            with(&text, key, value)
        })
}

fn parse_entries(entries: &[String]) -> Result<TemplateSet, TemplateSetError> {
    TemplateSet::parse(&format!("{HEAD}{}", entries.concat()))
}

fn parse_entry(changes: &[(&str, &str)]) -> Result<TemplateSet, TemplateSetError> {
    parse_entries(&[entry(changes)])
}

/// The entry is refused with this detail, and the error names its path.
fn assert_rule(changes: &[(&str, &str)], detail: &str) {
    let error = parse_entry(changes).expect_err(detail);
    assert_eq!(error.detail(), detail, "{changes:?}: {error}");
    let path = changes.iter().find(|(key, _)| *key == "path");
    let path = path.map_or(PATH, |(_, value)| value.trim_matches('"'));
    let message = error.to_string();
    assert!(
        message.starts_with(&format!("{detail}: `{path}`")),
        "{message}"
    );
}

/// The entry with this value is refused as `form`.
fn assert_form(key: &str, value: &str) {
    let error = parse_entry(&[(key, value)]).expect_err(value);
    assert_eq!(error.detail(), "form", "{key} = {value}: {error}");
    assert!(error.to_string().starts_with("form: "), "{error}");
}

fn quoted(text: &str) -> String {
    format!("\"{text}\"")
}

#[test]
fn the_committed_set_holds_the_rules() {
    let text = read("checks-library/nuclei/templates.toml");
    let set = TemplateSet::parse(&text).unwrap();
    assert_eq!(set.nuclei, "3.11.1");
    assert_eq!(set.templates, "v10.5.4");
    assert_eq!(
        set.templates_sha256,
        "5b4fec2548e069329832930905ac5237f6d8861f0653977ae34dd2664b379032"
    );
    for entry in &set.entries {
        assert!(!entry.sha256.is_empty(), "{} has no sha256", entry.path);
    }
    assert_eq!(set.render(), text, "run seawall-data nuclei-templates");
}

#[test]
fn a_set_with_no_entry_is_valid() {
    let set = TemplateSet::parse(HEAD).unwrap();
    assert!(set.entries.is_empty());
    assert_eq!(set.render(), HEAD);
}

#[test]
fn each_allowed_protocol_and_check_is_accepted() {
    for protocol in PROTOCOLS {
        let path = quoted(&format!("{protocol}/example.yaml"));
        parse_entry(&[("path", &path), ("protocol", &quoted(protocol))]).unwrap();
    }
    for check in CHECKS {
        parse_entry(&[("check", &quoted(check))]).unwrap();
    }
    let set = parse_entry(&[("requests", "5")]).unwrap();
    assert_eq!(set.entries[0].requests, 5);
}

#[test]
fn each_excluded_tag_is_refused() {
    for tag in EXCLUDED_TAGS {
        assert_rule(
            &[("tags", &format!("[\"panel\", \"{tag}\"]"))],
            "excluded_tag",
        );
    }
}

#[test]
fn each_excluded_protocol_is_refused() {
    for protocol in EXCLUDED_PROTOCOLS {
        let protocol = quoted(protocol);
        assert_rule(&[("protocol", &protocol)], "excluded_protocol");
        // The folder of the release for that protocol is not a form fault.
        let path = format!("\"{}/example.yaml\"", protocol.trim_matches('"'));
        assert_rule(
            &[("path", &path), ("protocol", &protocol)],
            "excluded_protocol",
        );
    }
}

#[test]
fn the_number_of_requests_has_bounds() {
    assert_rule(&[("requests", "6")], "too_many_requests");
    assert_form("requests", "0");
    assert_form("requests", "-1");
    assert_form("requests", "1.0");
}

#[test]
fn an_unknown_check_is_refused() {
    assert_rule(&[("check", "\"login-page\"")], "unknown_check");
    let error = parse_entry(&[("check", r#""a\u001b[31m""#)]).unwrap_err();
    assert!(!error.to_string().contains('\u{1b}'));
}

#[test]
fn a_cve_template_needs_its_separate_review() {
    let tagged = ("tags", "[\"cve\", \"example\"]");
    let reason = ("flaw_trigger_review", "\"The request changes nothing.\"");
    let version = ("version_only", "true");
    assert_rule(&[tagged], "flaw_trigger_review");
    let blank = ("flaw_trigger_review", "\"  \"");
    assert_rule(&[tagged, blank], "flaw_trigger_review");
    parse_entry(&[tagged, reason]).unwrap();
    parse_entry(&[tagged, version]).unwrap();

    for path in ["http/cves/2026/example.yaml", "http/CVEs/example.yaml"] {
        let path = ("path", quoted(path));
        let path = (path.0, path.1.as_str());
        assert_rule(&[path], "flaw_trigger_review");
        parse_entry(&[path, reason]).unwrap();
        parse_entry(&[path, version]).unwrap();
    }
}

#[test]
fn each_mark_of_a_known_flaw_needs_the_separate_review() {
    let reason = ("flaw_trigger_review", "\"The request changes nothing.\"");
    let version = ("version_only", "true");
    let needs_review = |change: (&str, &str)| {
        assert_rule(&[change], "flaw_trigger_review");
        parse_entry(&[change, reason]).unwrap();
        parse_entry(&[change, version]).unwrap();
    };
    for tag in [
        "cve2026",
        "CVE2026",
        "cve22",
        "cve-2026-1234",
        "cve2026example",
        "cnvd",
        "cnvd2026",
    ] {
        needs_review(("tags", &format!("[\"{tag}\", \"example\"]")));
    }
    for folder in FLAW_FOLDERS {
        needs_review(("path", &quoted(&format!("http/{folder}/example.yaml"))));
    }
    for name in ["CVE-2026-1234", "cve-2026-1234", "CNVD-2026-1234"] {
        needs_review(("path", &quoted(&format!("http/other/{name}.yaml"))));
    }
    for tag in ["cvent", "cve-search", "example-cve"] {
        parse_entry(&[("tags", &format!("[\"{tag}\"]"))]).unwrap();
    }
}

#[test]
fn a_flaw_trigger_needs_its_separate_review() {
    let trigger = ("flaw_trigger", "true");
    let blank = ("flaw_trigger_review", "\"  \"");
    let reason = ("flaw_trigger_review", "\"The request changes nothing.\"");
    assert_rule(&[trigger], "flaw_trigger_review");
    assert_rule(&[trigger, blank], "flaw_trigger_review");
    parse_entry(&[trigger, reason]).unwrap();
    // A request that only reads a version triggers no flaw.
    let error = parse_entry(&[trigger, reason, ("version_only", "true")]).unwrap_err();
    assert_eq!(error.detail(), "form", "{error}");
}

#[test]
fn an_unknown_or_missing_key_is_refused() {
    let form = |text: String| {
        let error = TemplateSet::parse(&text).expect_err(&text);
        assert_eq!(error.detail(), "form", "{text}: {error}");
    };
    form(format!("extra = 1\n{HEAD}"));
    form(format!("{HEAD}extra = 1\n"));
    form(format!("{HEAD}{ENTRY}extra = 1\n"));
    form(format!("{HEAD}{ENTRY}[other]\n"));
    let text = format!("{HEAD}{ENTRY}");
    TemplateSet::parse(&text).unwrap();
    let keys: Vec<&str> = text.lines().filter(|line| line.contains(" = ")).collect();
    assert_eq!(keys.len(), 17);
    for key in keys {
        form(text.replace(&format!("{key}\n"), ""));
    }
    form(HEAD.split("\n[binary]").next().unwrap().to_string());
}

#[test]
fn values_without_keys_are_refused() {
    let top = HEAD.split("\n[binary]").next().unwrap();
    let hash = "1".repeat(64);
    let error = TemplateSet::parse(&format!("{top}binary = [\"{hash}\", \"{hash}\"]\n"));
    assert_eq!(error.unwrap_err().detail(), "form");
    let values = format!(
        "template = [[\"{PATH}\", \"\", \"http\", 1, [], \"default-page\", true, false, \"2027-01-15\", \"example\", \"\"]]\n"
    );
    let text = HEAD.replace("\n[binary]", &format!("{values}\n[binary]"));
    assert_eq!(TemplateSet::parse(&text).unwrap_err().detail(), "form");
}

#[test]
fn the_values_of_the_head_have_a_form() {
    let hash = "a".repeat(64);
    let cases = [
        ("version", vec!["2".into(), "0".into(), "\"1\"".into()]),
        (
            "nuclei",
            vec![
                quoted("3.11"),
                quoted("03.11.1"),
                quoted("3.11.1.0"),
                quoted("3..1"),
                quoted("v3.11.1"),
                quoted("3.11.1-rc1"),
            ],
        ),
        (
            "templates",
            vec![quoted("10.5.4"), quoted("v10.5"), quoted("v10.05.4")],
        ),
        (
            "templates_sha256",
            vec![quoted(""), quoted(&hash[1..]), quoted(&hash.to_uppercase())],
        ),
        (
            "x86_64",
            vec![quoted(""), quoted(&hash[1..]), quoted(&hash.to_uppercase())],
        ),
        (
            "aarch64",
            vec![quoted(""), quoted(&hash[1..]), quoted(&hash.to_uppercase())],
        ),
    ];
    for (key, values) in cases {
        for value in values {
            let error = TemplateSet::parse(&with(HEAD, key, &value)).expect_err(&value);
            assert_eq!(error.detail(), "form", "{key} = {value}: {error}");
        }
    }
}

#[test]
fn the_values_of_an_entry_have_a_form() {
    let digits = "a".repeat(64);
    for hash in [&digits[1..], &digits.to_uppercase(), &"g".repeat(64)] {
        assert_form("sha256", &quoted(hash));
    }
    parse_entry(&[("sha256", &quoted(&digits))]).unwrap();

    let long = |length: usize| format!("http/{}.yaml", "a".repeat(length - 10));
    parse_entry(&[("path", &quoted(&long(255)))]).unwrap();
    for path in [
        "/http/example.yaml",
        "http/../example.yaml",
        "http/./example.yaml",
        "http//example.yaml",
        "http/example.yml",
        "http/example.yaml/",
        "http/an example.yaml",
        "http\\\\example.yaml",
        "code/x.yaml",
        "cloud/x.yaml",
        "x.yaml",
        "",
        &long(256),
    ] {
        assert_form("path", &quoted(path));
    }
    let error = parse_entries(&[entry(&[]), entry(&[])]).unwrap_err();
    assert_eq!(
        error.to_string(),
        format!("form: `{PATH}`: the path is repeated")
    );

    for protocol in ["tcp", "HTTP", ""] {
        assert_form("protocol", &quoted(protocol));
    }
    for tags in [
        r#"["panel", "panel"]"#,
        r#"[""]"#,
        r#"["a,b"]"#,
        r#"[" a"]"#,
        r#"["a "]"#,
        r#"["a\tb"]"#,
        r#"["é"]"#,
        &format!("[\"{}\"]", "a".repeat(65)),
    ] {
        assert_form("tags", tags);
    }
    let tags = |count: usize| {
        let tags: Vec<String> = (0..count).map(|i| format!("\"tag{i}\"")).collect();
        format!("[{}]", tags.join(", "))
    };
    parse_entry(&[("tags", &tags(64))]).unwrap();
    parse_entry(&[("tags", &format!("[\"{}\"]", "a".repeat(64)))]).unwrap();
    assert_form("tags", &tags(65));

    for date in [
        "2027-02-30",
        "2027-1-15",
        "2027-02-29",
        "2027-13-01",
        "2027-00-01",
        "2027-01-00",
        "2100-02-29",
        "2027/01/15",
        "",
    ] {
        assert_form("reviewed", &quoted(date));
    }
    parse_entry(&[("reviewed", "\"2028-02-29\"")]).unwrap();

    assert_form("version_only", "\"true\"");
    assert_form("flaw_trigger", "\"true\"");
    assert_form("reviewer", "\"\"");
    assert_form("reviewer", r#""a\u001bb""#);
    assert_form("reviewer", &quoted(&"é".repeat(201)));
    parse_entry(&[("reviewer", &quoted(&"é".repeat(200)))]).unwrap();
    assert_form("flaw_trigger_review", r#""a\nb""#);
    assert_form("flaw_trigger_review", &quoted(&"a".repeat(2001)));
    parse_entry(&[("flaw_trigger_review", &quoted(&"a".repeat(2000)))]).unwrap();
}

#[test]
fn the_size_of_a_set_has_limits() {
    let limit = 1024 * 1024;
    let fill = |size: usize| format!("{HEAD}#{}", "a".repeat(size - HEAD.len() - 1));
    TemplateSet::parse(&fill(limit)).unwrap();
    let error = TemplateSet::parse(&fill(limit + 1)).unwrap_err();
    assert_eq!(
        error.to_string(),
        format!("form: the set is over {limit} bytes")
    );

    let entries: Vec<String> = (0..4097)
        .map(|i| {
            entry(&[
                ("path", &format!("\"dns/{i}.yaml\"")),
                ("protocol", "\"dns\""),
                ("tags", "[]"),
                ("check", "\"default-page\""),
                ("reviewer", "\"a\""),
            ])
        })
        .collect();
    assert!(HEAD.len() + entries.concat().len() <= limit);
    parse_entries(&entries[..4096]).unwrap();
    let error = parse_entries(&entries).unwrap_err();
    assert_eq!(
        error.to_string(),
        "form: the set has more than 4096 entries"
    );
}

#[test]
fn render_writes_the_one_form() {
    let set = parse_entry(&[]).unwrap();
    assert_eq!(set.render(), format!("{HEAD}{ENTRY}"));

    let other = |path: &str| entry(&[("path", &quoted(path)), ("reviewer", r#""a \"b\" \\ c""#)]);
    let odd = with(
        &other("http/a.yaml"),
        "flaw_trigger_review",
        r#""\\\"\\\\ é""#,
    );
    let mut set = parse_entries(&[other("http/b.yaml"), odd, other("dns/z.yaml")]).unwrap();
    assert_eq!(set.entries[0].reviewer, r#"a "b" \ c"#);
    assert_eq!(set.entries[1].flaw_trigger_review, r#"\"\\ é"#);
    let again = TemplateSet::parse(&set.render()).unwrap();
    set.entries.sort_by(|a, b| a.path.cmp(&b.path));
    assert_eq!(again, set);
    let paths: Vec<&str> = again.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["dns/z.yaml", "http/a.yaml", "http/b.yaml"]);
}

/// The values of the lists that this section of a document does not name in backticks.
fn unnamed(section: &str) -> Vec<&'static str> {
    let values = EXCLUDED_TAGS
        .iter()
        .chain(&EXCLUDED_PROTOCOLS)
        .chain(&FLAW_FOLDERS)
        .chain(&CHECKS);
    let mut missing: Vec<&str> = values
        .copied()
        .filter(|value| !section.contains(&format!("`{value}`")))
        .collect();
    if !section.contains("more than 5 requests") {
        missing.push("more than 5 requests");
    }
    missing
}

#[test]
fn the_documents_name_the_lists() {
    assert_eq!(
        EXCLUDED_TAGS,
        [
            "intrusive",
            "dos",
            "fuzz",
            "fuzzing",
            "bruteforce",
            "creds-stuffing",
            "default-login",
            "default-logins",
            "default-credentials",
            "oast"
        ]
    );
    assert_eq!(FLAW_FOLDERS, ["cves", "cnvd", "vulnerabilities"]);
    assert_eq!(
        EXCLUDED_PROTOCOLS,
        ["code", "file", "headless", "javascript", "workflow"]
    );
    assert_eq!(
        CHECKS,
        ["admin-panel-exposed", "default-page", "known-version"]
    );
    assert_eq!(MAX_REQUESTS, 5);

    for (path, start, end) in [
        (
            "docs/designs/domain_assessment.md",
            "\n**The template set.**",
            "\n**Holding nuclei to the session's addresses.**",
        ),
        (
            "checks-library/README.md",
            "\n## Nuclei template set\n",
            "\n## ",
        ),
    ] {
        let text = read(path);
        let (_, rest) = text.split_once(start).expect(path);
        let (section, _) = rest.split_once(end).expect(path);
        assert_eq!(unnamed(section), Vec::<&str>::new(), "{path}");
        let renamed = section.replace("`bruteforce`", "`brute-force`");
        assert_eq!(unnamed(&renamed), ["bruteforce"], "{path}");
    }
}

#[test]
fn the_folder_does_not_give_the_protocol() {
    let path = ("path", "\"http/token-spray/api-mailchimp.yaml\"");
    parse_entry(&[path, ("protocol", "\"network\"")]).unwrap();
    let path = ("path", "\"http/osint/user-enumeration/piratebay.yaml\"");
    assert_rule(&[path, ("protocol", "\"headless\"")], "excluded_protocol");
}

#[test]
fn tags_are_kept_as_the_template_has_them() {
    let tags = r#"["4D", "Microsoft", "microsoft", "fritz!box", "User Meta", "joomla\\!"]"#;
    let set = parse_entry(&[("tags", tags)]).unwrap();
    let kept: BTreeSet<&str> = set.entries[0].tags.iter().map(String::as_str).collect();
    assert_eq!(kept.len(), 6);
    assert!(kept.contains("Microsoft") && kept.contains(r"joomla\!"));
    assert!(set.render().contains(&format!("\ntags = {tags}\n")));
    assert_eq!(TemplateSet::parse(&set.render()).unwrap(), set);

    for tag in ["DoS", "OAST", "intrusive.vkev", "example.Fuzzing"] {
        assert_rule(&[("tags", &format!("[\"{tag}\"]"))], "excluded_tag");
    }
    assert_rule(&[("tags", "[\"CVE\"]")], "flaw_trigger_review");
}

#[test]
fn the_first_fault_is_the_reason() {
    let tag = entry(&[("tags", "[\"dos\"]")]);
    let bad = entry(&[("path", "\"http/bad path.yaml\"")]);
    let error = parse_entries(&[tag.clone(), bad]).unwrap_err();
    let message = error.to_string();
    assert!(
        message.starts_with("form: `http/bad path.yaml`: "),
        "{message}"
    );

    let requests = entry(&[("path", "\"http/a.yaml\""), ("requests", "6")]);
    let error = parse_entries(&[tag.clone(), requests.clone()]).unwrap_err();
    assert_eq!(error.detail(), "excluded_tag");
    let error = parse_entries(&[requests, tag]).unwrap_err();
    assert_eq!(error.detail(), "too_many_requests");
}

#[test]
fn a_message_is_short_and_holds_no_control_character() {
    let key = format!("\"\\u001b{}\" = 1\n", "a".repeat(5000));
    let error = TemplateSet::parse(&format!("{key}{HEAD}")).unwrap_err();
    let message = error.to_string();
    assert!(message.starts_with("form: line 1: "), "{message}");
    assert!(message.chars().count() < 250, "{message}");
    assert!(!message.chars().any(char::is_control), "{message}");

    let path = quoted(&format!("\\u001b{}", "a".repeat(5000)));
    let message = parse_entry(&[("path", &path)]).unwrap_err().to_string();
    assert!(message.starts_with("form: ` aaa"), "{message}");
    assert!(message.chars().count() < 500, "{message}");
}
