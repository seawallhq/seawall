//! Tests of seawall-library import-stig on tests/fixtures/xccdf-small.xml, a made-up file with the
//! structure of a DISA STIG, and on copies of it with one change each.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use checks::mapping::{Mapping, Publisher, Status};

const XML: &str = include_str!("fixtures/xccdf-small.xml");
const EXPECTED: &str = include_str!("fixtures/xccdf-small.toml");
const VERSION: &str = "V99R9";
const URL: &str = "https://stig.example/made-up.zip";
const SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_seawall-library"))
        .arg("import-stig")
        .args(args)
        .output()
        .unwrap()
}

/// The file, then the options in another order than in the usage line.
fn import(file: &str) -> Output {
    run(&[
        file,
        "--source-sha256",
        SHA256,
        "--version",
        VERSION,
        "--source-url",
        URL,
    ])
}

fn fixture() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/xccdf-small.xml");
    path.to_str().unwrap().to_string()
}

/// Exit 1 or 2, no standard output and one line on standard error, which it returns.
fn refused(output: &Output, code: i32, what: &str) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(code), "{what}: {stderr}");
    assert!(output.stdout.is_empty(), "{what}");
    assert_eq!(stderr.lines().count(), 1, "{what}: {stderr}");
    assert!(stderr.ends_with('\n'), "{what}: {stderr}");
    stderr
}

/// A fresh temporary folder, removed when dropped.
struct Temp(PathBuf);

impl Temp {
    fn new(name: &str) -> Temp {
        let dir = std::env::temp_dir().join(format!(
            "seawall-library-import-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Temp(dir)
    }

    fn file(&self, content: &[u8]) -> String {
        let path = self.0.join("xccdf.xml");
        fs::write(&path, content).unwrap();
        path.to_str().unwrap().to_string()
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_whole_output() {
    let output = import(&fixture());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
    assert_eq!(String::from_utf8(output.stdout).unwrap(), EXPECTED);
}

#[test]
fn no_text_of_the_file_is_copied() {
    for n in 1..=3 {
        for text in ["rule title", "description", "check", "fix"] {
            assert!(
                XML.contains(&format!("NOT-COPIED {text} {n}")),
                "{text} {n}"
            );
        }
    }
    let long_title = "Security Technical Implementation Guide";
    assert!(XML.contains(long_title));
    let output = String::from_utf8(import(&fixture()).stdout).unwrap();
    assert!(output.contains("[[item]]"), "{output}");
    assert!(!output.contains("NOT-COPIED"), "{output}");
    assert!(!output.contains(long_title), "{output}");
}

#[test]
fn the_output_has_the_form_of_a_mapping() {
    let output = String::from_utf8(import(&fixture()).stdout).unwrap();
    let mapping = Mapping::parse("stig-ubuntu-24.04-v99r9.toml", &output).unwrap();
    assert_eq!(mapping.version, VERSION);
    assert_eq!(mapping.distribution, "ubuntu 24.04");
    assert_eq!(
        mapping.publisher,
        Publisher::Stig {
            source_url: URL.to_string(),
            source_sha256: SHA256.to_string(),
        }
    );
    assert_eq!(mapping.items.len(), 3);
    for item in mapping.items {
        assert_eq!(item.status, Status::Unreviewed, "{}", item.id);
        assert!(item.checks.is_empty(), "{}", item.id);
        assert_eq!(item.note, None, "{}", item.id);
    }
}

/// The part of the text from the first `start` to the end of the next `end`.
fn part<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let from = text.find(start).unwrap_or_else(|| panic!("no {start}"));
    let length = text[from..].find(end).unwrap_or_else(|| panic!("no {end}"));
    &text[from..from + length + end.len()]
}

#[test]
fn a_file_that_is_not_fully_understood_is_refused() {
    let temp = Temp::new("files");
    // One change of the first place that holds the text.
    let change = |from: &str, to: &str| {
        assert!(XML.contains(from), "the fixture has no {from}");
        XML.replacen(from, to, 1)
    };
    let before = |end: &str| XML[..XML.find(end).unwrap()].to_string();
    let group = part(XML, "<Group id=\"V-900002\">", "</Group>");
    let rule = part(group, "<Rule ", "</Rule>");
    let profile = part(XML, "<Profile ", "</Profile>");
    let no_profile = XML.replacen(profile, "", 1).replacen(
        &profile.replace("MAC-1_Classified", "MAC-2_Public"),
        "",
        1,
    );
    assert!(!no_profile.contains("<Profile"));
    let mut no_rules = XML.to_string();
    for n in 1..=3 {
        let id = format!("V-90000{n}");
        let group = part(XML, &format!("<Group id=\"{id}\">"), "</Group>");
        no_rules = no_rules
            .replace(group, "")
            .replace(&format!("<select idref=\"{id}\" selected=\"true\" />"), "");
    }
    let version = "<version>TEST-99-000001</version>";
    let ident = "<ident system=\"http://cyber.mil/cci\">CCI-900003</ident>";
    let title = "Canonical Ubuntu 24.04 LTS Security Technical Implementation Guide";
    let info =
        "<plain-text id=\"release-info\">Release: 9 Benchmark Date: 01 Jan 2026</plain-text>";
    let rows = [
        // A file that is cut, or that is not XML.
        (
            "cut inside a rule",
            before("<fixtext "),
            "ends inside \"Rule\"",
        ),
        (
            "cut after the last group",
            before("</Benchmark>"),
            "ends inside \"Benchmark\"",
        ),
        (
            "cut inside a tag",
            before("severity="),
            "syntax error: tag not closed",
        ),
        (
            "a wrong end tag",
            change("</Rule>", "</Ru\nle>"),
            "ill-formed XML: expected `</Rule>`",
        ),
        ("an empty file", String::new(), "no Benchmark"),
        (
            "text after the root",
            format!("{XML}more"),
            "text outside Benchmark",
        ),
        // The root and the document type.
        (
            "another root",
            XML.replace("Benchmark", "Other"),
            "root element is not Benchmark",
        ),
        (
            "a second root",
            format!("{XML}<Benchmark/>"),
            "a second root",
        ),
        (
            "a document type",
            change(
                "<Benchmark ",
                "<!DOCTYPE Benchmark [<!ENTITY g \"x\">]><Benchmark ",
            ),
            "document type",
        ),
        // Rules at a place where the command does not read them, and rules that are missing.
        (
            "a group without a rule",
            change(rule, ""),
            "V-900002: the Group has no Rule",
        ),
        (
            "an empty group",
            change(group, "<Group id=\"V-900002\"/>"),
            "V-900002: the Group has no Rule",
        ),
        (
            "a group with two rules",
            change(rule, &format!("{rule}{rule}")),
            "a second Rule",
        ),
        (
            "a rule outside a group",
            change(group, &format!("{group}{rule}")),
            "Rule at an unknown place",
        ),
        (
            "a nested group",
            change(group, &format!("<Group id=\"V-900004\">{group}</Group>")),
            "Group at an unknown place",
        ),
        (
            "a rule with a prefix",
            change(rule, &rule.replace("Rule", "x:Rule")),
            "Rule at an unknown place",
        ),
        (
            "a group that is gone",
            change(group, ""),
            "\"V-900002\" is not both",
        ),
        (
            "a select that is gone",
            change("<select idref=\"V-900003\" selected=\"true\" />", ""),
            "\"V-900003\" is not both",
        ),
        (
            "a select that is false",
            change(
                "<select idref=\"V-900003\" selected=\"true\" />",
                "<select idref=\"V-900003\" selected=\"false\" />",
            ),
            "selected of a select",
        ),
        ("no profile", no_profile, "no Profile"),
        ("no rule at all", no_rules, "one or more items"),
        // The fields of a rule.
        (
            "no version in a rule",
            change(version, ""),
            "V-900002: the Rule has no version",
        ),
        (
            "two versions in a rule",
            change(version, &format!("{version}{version}")),
            "a second version",
        ),
        (
            "no control number",
            change(ident, ""),
            "V-900002: the Rule has no CCI",
        ),
        (
            "an ident of another system",
            change(
                ident,
                &format!("{ident}<ident system=\"http://other.example\">1</ident>"),
            ),
            "system of an ident",
        ),
        (
            "an ident with a prefix",
            change(ident, &format!("{ident}<x:ident>1</x:ident>")),
            "ident at an unknown place",
        ),
        (
            "an unknown severity",
            change("severity=\"low\"", "severity=\"info\""),
            "severity of a Rule",
        ),
        (
            "no severity",
            change("severity=\"low\"", ""),
            "Rule without severity",
        ),
        // Values that are not plain text.
        (
            "an entity in a value",
            change(version, "<version>TEST&amp;</version>"),
            "an entity or a CDATA",
        ),
        (
            "CDATA in a value",
            change(version, "<version><![CDATA[TEST-99-000001]]></version>"),
            "an entity or a CDATA",
        ),
        (
            "an element in a value",
            change(version, "<version><b/>TEST-99-000001</version>"),
            "an element, where",
        ),
        (
            "a quote in a value",
            change(version, "<version>TEST\"\nnote = \"x</version>"),
            "the version of a Rule is not",
        ),
        (
            "a character reference in an id",
            change("<Group id=\"V-900002\"", "<Group id=\"V-90000&#50;\""),
            "attribute id holds an entity",
        ),
        (
            "an attribute twice",
            change(
                "<Group id=\"V-900002\"",
                "<Group id=\"V-900002\" id=\"V-900009\"",
            ),
            "duplicated attribute",
        ),
        // The form of the mapping: one row shows that its reader checks the output.
        (
            "a STIG id twice",
            change("TEST-99-000001", "TEST-99-000003"),
            "is repeated in the file",
        ),
        // The benchmark and its release.
        (
            "another title",
            change(title, "Made Up Security Technical Implementation Guide"),
            "title is not that of a STIG",
        ),
        (
            "no title",
            change(&format!("<title>{title}</title>"), ""),
            "no title",
        ),
        (
            "two titles",
            change(
                &format!("<title>{title}</title>"),
                &format!("<title>{title}</title><title>{title}</title>"),
            ),
            "a second title",
        ),
        ("no release", change(info, ""), "no plain-text release-info"),
    ];
    for (what, text, reason) in rows {
        let stderr = refused(&import(&temp.file(text.as_bytes())), 1, what);
        assert!(stderr.starts_with("seawall-library: "), "{what}: {stderr}");
        assert!(stderr.contains(reason), "{what}: {stderr}");
    }
    // The position of a refused part is the byte where it starts.
    let output = import(&temp.file(change("severity=\"low\"", "").as_bytes()));
    let at = XML.find(rule).unwrap();
    let stderr = refused(&output, 1, "position");
    assert!(stderr.contains(&format!(": byte {at}: ")), "{stderr}");

    refused(
        &import(&temp.file(b"<Benchmark>\xff</Benchmark>")),
        1,
        "not UTF-8",
    );
    let missing = temp.0.join("missing.xml");
    refused(&import(missing.to_str().unwrap()), 1, "a missing file");
}

#[test]
fn refused_options() {
    let file = fixture();
    let all = [
        file.as_str(),
        "--version",
        VERSION,
        "--source-url",
        URL,
        "--source-sha256",
        SHA256,
    ];
    for (at, value, reason) in [
        (2, "V99R8", "the file is V99R9"),
        (
            4,
            "https://stig.example/\"\nnote = \"x",
            "seawall-library: --source-url is not",
        ),
        (6, "0123", "seawall-library: --source-sha256 is not"),
    ] {
        let mut args = all;
        args[at] = value;
        let stderr = refused(&run(&args), 1, value);
        assert!(stderr.contains(reason), "{stderr}");
    }
    let mut unknown = all;
    unknown[1] = "--release";
    let twice = [&all[..], &["--version", VERSION]].concat();
    for (what, args) in [
        ("nothing", &[][..]),
        ("no file", &all[1..]),
        ("a missing option", &all[..5]),
        ("an option without a value", &all[..6]),
        ("an unknown option", &unknown),
        ("an option twice", &twice),
    ] {
        let stderr = refused(&run(args), 2, what);
        assert!(stderr.starts_with("usage: "), "{what}: {stderr}");
    }
}
