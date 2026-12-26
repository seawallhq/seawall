//! The draft check files: which are stored, which are approved, and the rules of the operations
//! `draft_add`, `check_approve` and `check_withdraw`.
//!
//! [`Approvals`] is the state. The record is its only source: the gateway builds it from the lines
//! of the record at start, and changes it only after the line of the change is in the record. This
//! module reads no file and writes no line, so `main.rs` holds the order of the steps.
//!
//! See docs/designs/models_local_operation.md, "Validation" and "Approval and withdrawal".

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use checks::{Check, Class, FormatError, Library, ReadKey, valid_id};
use serde_json::Value;

/// The longest text of a draft, in bytes.
pub const MAX_TEXT: usize = 24 * 1024;
/// The most approved files at one time.
pub const MAX_APPROVED: usize = 16;
/// The most reads that the approved files add to the reads of the built-in checks.
pub const MAX_ADDED_READS: usize = 20;
/// The longest reason of an invalid draft, in bytes. A parser message can be longer than the text.
const MAX_REASON: usize = 512;
/// The keys of a check that a reason in the record can name.
const KEYS: [&str; 25] = [
    "id",
    "title",
    "problem",
    "problem_one",
    "means",
    "why",
    "area",
    "class",
    "exposure",
    "distributions",
    "profiles",
    "read",
    "combine",
    "retest",
    "requires",
    "advice",
    "fix",
    "fix.step",
    "fix.allowed",
    "fix.setting",
    "fix.unit",
    "fix.path",
    "fix.glob",
    "refs",
    "refs_reason",
];
/// The keys of a read that a reason in the record can name.
const READ_KEYS: [&str; 7] = [
    "fact",
    "argument",
    "finding_when",
    "finding_when_by_distribution",
    "unset_is",
    "unset_is_by_distribution",
    "module_line",
];
/// The class of every approved file, as the record names it.
pub const APPROVED_CLASS: &str = "human-only";

/// What the `draft` lines of a digest say: the first one the origin, and the latest one the rest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draft {
    /// The id of the one check, or `None` when the draft has no usable id.
    pub id: Option<String>,
    /// Where the draft came from, such as `person` or `osv`.
    pub origin: String,
    pub valid: bool,
}

/// The drafts, the approved files and the ids that are taken.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Approvals {
    /// The drafts by digest.
    drafts: HashMap<String, Draft>,
    /// The digest of each approved file, by id.
    approved: BTreeMap<String, String>,
    /// Every id that was ever approved, withdrawn or not.
    taken: BTreeSet<String>,
}

/// Why `check_approve` or `check_withdraw` refuses.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused {
    pub reason: &'static str,
    /// The id of the file, when it is known.
    pub id: Option<String>,
}

/// What an `approval` line says besides the digest.
#[derive(Debug, PartialEq, Eq)]
pub struct Approval {
    pub id: String,
    pub origin: String,
}

/// Whether the text can be a digest: 64 lower-case hexadecimal characters.
pub fn valid_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Approvals {
    /// Takes the next line of the record. Only the `draft` lines, the `approval` lines of
    /// `check_approve` and the `withdrawal` lines of the gateway count, so the approval of a fix
    /// never approves a file. A line whose fields cannot be read changes nothing, except that an
    /// approval always takes its id.
    pub fn line(&mut self, line: &Value) {
        let text = |value: &Value| value.as_str().map(str::to_owned);
        let digest = |value: &Value| text(value).filter(|d| valid_digest(d));
        if line["component"] != "gateway" {
            return;
        }
        let (inputs, outputs) = (&line["inputs"], &line["outputs"]);
        match (line["kind"].as_str(), line["action"].as_str()) {
            (Some("draft"), _) => {
                if let (Some(digest), Some(origin), Some(valid)) = (
                    digest(&outputs["digest"]),
                    text(&inputs["origin"]),
                    outputs["valid"].as_bool(),
                ) {
                    let id = text(&inputs["id"]);
                    self.drafted(digest, Draft { id, origin, valid });
                }
            }
            (Some("approval"), Some("check_approve")) => {
                if let Some(id) = text(&outputs["id"]) {
                    self.approved(id, digest(&inputs["digest"]));
                }
            }
            (Some("withdrawal"), Some("check_withdraw")) => {
                if let Some(id) = inputs["id"].as_str() {
                    self.withdrawn(id);
                }
            }
            _ => {}
        }
    }

    /// A `draft` line is in the record. It gives the draft as it now counts. The latest line of a
    /// digest counts, except that the first origin stays: otherwise an operator who adds the same
    /// bytes again changes the origin that the approval records.
    pub fn drafted(&mut self, digest: String, draft: Draft) -> &Draft {
        match self.drafts.entry(digest) {
            Entry::Vacant(free) => free.insert(draft),
            Entry::Occupied(held) => {
                let held = held.into_mut();
                held.id = draft.id;
                held.valid = draft.valid;
                held
            }
        }
    }

    /// An `approval` line is in the record. An id is approved once, so a second line of the same id
    /// approves nothing.
    pub fn approved(&mut self, id: String, digest: Option<String>) {
        if self.taken.insert(id.clone())
            && let Some(digest) = digest
        {
            self.approved.insert(id, digest);
        }
    }

    /// A `withdrawal` line is in the record. The id stays taken.
    pub fn withdrawn(&mut self, id: &str) {
        self.approved.remove(id);
    }

    /// Whether no new file can have this id: a built-in check has it, or it was approved before.
    pub fn is_taken(&self, id: &str, library: &Library) -> bool {
        library.check(id).is_some() || self.taken.contains(id)
    }

    /// Whether the file with this digest is approved now.
    pub fn is_approved(&self, digest: &str) -> bool {
        self.approved.values().any(|approved| approved == digest)
    }

    /// Decides `check_approve` of this digest. `content` gives the stored bytes of a digest.
    pub fn approve(
        &self,
        digest: &str,
        library: &Library,
        content: impl Fn(&str) -> Option<Vec<u8>>,
    ) -> Result<Approval, Refused> {
        let refuse = |reason, id: Option<&str>| Refused {
            reason,
            id: id.map(str::to_owned),
        };
        let draft = self
            .drafts
            .get(digest)
            .ok_or_else(|| refuse("draft_unknown", None))?;
        let id = draft.id.as_deref();
        let bytes = content(digest).ok_or_else(|| refuse("draft_unknown", id))?;
        if !draft.valid {
            return Err(refuse("draft_invalid", id));
        }
        // The parser can have changed since the line was written.
        let check = parse(&bytes).ok_or_else(|| refuse("draft_invalid", id))?;
        let id = Some(check.id());
        if self.is_taken(check.id(), library) {
            return Err(refuse("id_taken", id));
        }
        if self.approved.len() >= MAX_APPROVED {
            return Err(refuse("too_many_checks", id));
        }
        // An approved file that cannot be read now adds no read.
        let approved = self.approved.values().filter_map(|d| parse(&content(d)?));
        if added_reads(library, approved.chain([check.clone()])) > MAX_ADDED_READS {
            return Err(refuse("too_many_reads", id));
        }
        Ok(Approval {
            id: check.id().to_owned(),
            origin: draft.origin.clone(),
        })
    }

    /// Decides `check_withdraw` of this id, and gives the digest of its file.
    pub fn withdraw(&self, id: &str) -> Result<String, Refused> {
        self.approved.get(id).cloned().ok_or_else(|| Refused {
            reason: "not_approved",
            id: Some(id.to_owned()),
        })
    }
}

/// The check of the stored bytes, or `None` when they are no valid draft.
fn parse(bytes: &[u8]) -> Option<Check> {
    read_draft(std::str::from_utf8(bytes).ok()?).check.ok()
}

/// How many reads the checks make that no built-in check makes. Two checks that share a read count
/// it once.
fn added_reads(library: &Library, checks: impl Iterator<Item = Check>) -> usize {
    // The profile `strict` holds every built-in check.
    let built_in: BTreeSet<ReadKey> = library
        .profile("strict")
        .into_iter()
        .flatten()
        .flat_map(Check::needed_reads)
        .collect();
    let added: BTreeSet<ReadKey> = checks
        .flat_map(|check| check.needed_reads())
        .filter(|read| !built_in.contains(read))
        .collect();
    added.len()
}

/// Whether a draft can have this text: no control character but tab, line feed and carriage
/// return.
pub fn is_text(text: &str) -> bool {
    !text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
}

/// What a draft holds.
#[derive(Debug, PartialEq, Eq)]
pub struct DraftFile {
    /// The id of the one check, also of an invalid draft. `None` when there is no one check, or its
    /// id is not a check id.
    pub id: Option<String>,
    /// The check, or why the draft is invalid.
    pub check: Result<Check, Invalid>,
}

/// Why a draft is invalid, as one line.
#[derive(Debug, PartialEq, Eq)]
pub struct Invalid {
    /// The whole reason, which can quote the draft. Only the answer to the caller has it.
    pub message: String,
    /// The reason in the record: the key and the position, and never text of the draft, because
    /// the text can hold a secret and nobody can take it out of the record.
    pub recorded: String,
}

impl Invalid {
    /// A reason that quotes nothing of the draft.
    fn fixed(reason: impl Into<String>) -> Invalid {
        let reason = reason.into();
        Invalid {
            message: reason.clone(),
            recorded: reason,
        }
    }

    /// A draft without exactly one check.
    fn count(checks: usize) -> Invalid {
        Invalid::fixed(format!(
            "check: a draft holds exactly one check, not {checks}"
        ))
    }
}

/// Validates the text of a draft: the same parser as for the area files of the library, exactly one
/// check, the class `human-only`, no `refs` or `refs_reason`, and no explanation.
pub fn read_draft(text: &str) -> DraftFile {
    let table: toml::Table = match toml::from_str(text) {
        Ok(table) => table,
        Err(e) => {
            return DraftFile {
                id: None,
                check: Err(Invalid {
                    message: one_line(&e.to_string()),
                    recorded: at_position("not TOML", &e.to_string()),
                }),
            };
        }
    };
    let checks = table.get("check").and_then(toml::Value::as_array);
    let checks = checks.map_or(&[][..], Vec::as_slice);
    let [check] = checks else {
        return DraftFile {
            id: None,
            check: Err(Invalid::count(checks.len())),
        };
    };
    let id = check
        .get("id")
        .and_then(toml::Value::as_str)
        .filter(|id| valid_id(id));
    let area = check
        .get("area")
        .or_else(|| table.get("defaults")?.get("area"))
        .and_then(toml::Value::as_str);
    DraftFile {
        id: id.map(str::to_owned),
        check: validate(area, text),
    }
}

/// The one check of a text that is TOML.
fn validate(area: Option<&str>, text: &str) -> Result<Check, Invalid> {
    let area =
        area.ok_or_else(|| Invalid::fixed("area: needs a string in the check or in [defaults]"))?;
    let library = Library::parse_area(area, text).map_err(|e| Invalid {
        message: one_line(&e.to_string()),
        recorded: recorded(&e),
    })?;
    // The profile `strict` holds every check of a file.
    let checks = library.profile("strict").unwrap_or_default();
    let [check] = checks[..] else {
        return Err(Invalid::count(checks.len()));
    };
    match check.class() {
        // No test compares the mark of a draft with the mappings. The parser takes a `refs_reason`
        // only beside `refs`.
        Class::HumanOnly if check.refs().is_some() => Err(Invalid::fixed(
            "refs: a draft cannot have refs or refs_reason",
        )),
        // Nobody reviewed the plain words of a draft, and a reader takes an explanation as Seawall's.
        Class::HumanOnly if check.explanation().is_some() => Err(Invalid::fixed(
            "problem: a draft cannot have problem, problem_one, means or why",
        )),
        Class::HumanOnly => Ok(check.clone()),
        Class::Reversible => Err(Invalid::fixed(
            "class: only human-only files can be approved in this design",
        )),
    }
}

/// The reason of a refused area file for the record. It holds only fixed words, keys of [`KEYS`] and
/// [`READ_KEYS`], and numbers.
fn recorded(error: &FormatError) -> String {
    let message = error.to_string();
    // The area comes first in each message. It has no colon when the area is known, and an unknown
    // area is a `BadArea`.
    let detail = message.split_once(": ").map_or("", |(_, detail)| detail);
    let key = match error {
        FormatError::Toml(_) => {
            let what = "a key is unknown, missing or of the wrong type";
            return at_position(what, detail);
        }
        FormatError::BadId(_) => Some("id".to_owned()),
        FormatError::BadArea(_) => Some("area".to_owned()),
        // The id is valid here, or `[defaults]` stands in its place. Neither has a colon, and the key
        // comes after it.
        _ => detail.split(": ").nth(1).and_then(known_key),
    };
    match key {
        Some(key) => format!("{key}: missing or not valid"),
        None => "the check is not valid".to_owned(),
    }
}

/// The key when the format has it: one of [`KEYS`], or `read[<n>]` with one of [`READ_KEYS`]. A key
/// below one of those, which can be text of the draft, is left out.
fn known_key(key: &str) -> Option<String> {
    let Some(read) = key.strip_prefix("read[") else {
        return KEYS.contains(&key).then(|| key.to_owned());
    };
    let (n, field) = read.split_once("].")?;
    let n: usize = n.parse().ok()?;
    let field = field.split('.').next()?;
    READ_KEYS
        .contains(&field)
        .then(|| format!("read[{n}].{field}"))
}

/// The fixed text, with the line and the column that a message of the TOML parser starts with.
fn at_position(what: &str, message: &str) -> String {
    let position = || {
        let rest = message.strip_prefix("TOML parse error at line ")?;
        let (line, column) = rest.lines().next()?.split_once(", column ")?;
        Some((line.parse::<usize>().ok()?, column.parse::<usize>().ok()?))
    };
    match position() {
        Some((line, column)) => format!("{what}: line {line}, column {column}"),
        None => what.to_owned(),
    }
}

/// A parser message as one line of at most [`MAX_REASON`] bytes: of several lines, the first, which
/// says where, and the last, which says what.
fn one_line(message: &str) -> String {
    let mut lines = message.lines().map(str::trim).filter(|l| !l.is_empty());
    let first = lines.next().unwrap_or("not valid");
    let line = match lines.next_back() {
        Some(last) => format!("{first}: {last}"),
        None => first.to_owned(),
    };
    let mut line = line.replace(char::is_control, " ");
    let mut end = line.len().min(MAX_REASON);
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    line.truncate(end);
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    use serde_json::json;

    fn digest(n: u8) -> String {
        format!("{n:02x}").repeat(32)
    }

    fn library() -> Library {
        Library::built_in().unwrap()
    }

    /// The text of a `human-only` file with this id, which reads the version of each package.
    fn file(id: &str, packages: &[&str]) -> String {
        let reads: String = packages
            .iter()
            .map(|p| {
                format!(
                    r#"{{ fact = "package_version", argument = "{p}", finding_when = {{ version_below = "1.0" }} }}, "#
                )
            })
            .collect();
        format!(
            r#"[[check]]
id = "{id}"
title = "A title"
area = "packages"
class = "human-only"
exposure = "initial-access"
distributions = ["debian 13"]
profiles = ["baseline", "strict"]
retest = "always"
read = [{reads}]
advice = "Upgrade it."
"#
        )
    }

    fn line(kind: &str, action: &str, inputs: Value, outputs: Value) -> Value {
        json!({
            "kind": kind,
            "component": "gateway",
            "action": action,
            "inputs": inputs,
            "outputs": outputs,
        })
    }

    fn draft_line(id: Value, digest: &str, valid: bool) -> Value {
        line(
            "draft",
            "draft_add",
            json!({ "id": id, "origin": "person", "source": null }),
            json!({ "digest": digest, "valid": valid }),
        )
    }

    fn approval_line(id: &str, digest: &str) -> Value {
        line(
            "approval",
            "check_approve",
            json!({ "digest": digest }),
            json!({ "id": id, "class": "human-only", "origin": "person" }),
        )
    }

    fn withdrawal_line(id: &str) -> Value {
        line(
            "withdrawal",
            "check_withdraw",
            json!({ "id": id }),
            json!({ "digest": digest(1) }),
        )
    }

    fn state(lines: &[Value]) -> Approvals {
        let mut approvals = Approvals::default();
        for l in lines {
            approvals.line(l);
        }
        approvals
    }

    #[test]
    fn the_lines_of_check_files_give_the_state() {
        let approvals = state(&[
            draft_line(json!("a"), &digest(1), true),
            draft_line(json!("b"), &digest(2), true),
            draft_line(Value::Null, &digest(3), false),
            approval_line("a", &digest(1)),
            approval_line("b", &digest(2)),
            withdrawal_line("a"),
        ]);
        assert_eq!(approvals.drafts.len(), 3);
        assert_eq!(approvals.drafts[&digest(3)].id, None);
        assert_eq!(
            approvals.approved,
            BTreeMap::from([("b".to_string(), digest(2))])
        );
        assert_eq!(
            approvals.taken,
            BTreeSet::from(["a".to_string(), "b".to_string()])
        );
    }

    #[test]
    fn the_latest_draft_line_of_a_digest_counts() {
        let mut lines = vec![
            draft_line(json!("a"), &digest(1), false),
            draft_line(json!("a"), &digest(1), true),
        ];
        assert!(state(&lines).drafts[&digest(1)].valid);
        lines.reverse();
        assert!(!state(&lines).drafts[&digest(1)].valid);
    }

    #[test]
    fn the_first_origin_of_a_digest_stays() {
        let mut import = draft_line(json!("a"), &digest(1), false);
        import["inputs"]["origin"] = json!("osv");
        let person = draft_line(json!("a"), &digest(1), true);
        for (lines, origin) in [
            ([import.clone(), person.clone()], "osv"),
            ([person, import], "person"),
        ] {
            let approvals = state(&lines);
            let draft = &approvals.drafts[&digest(1)];
            assert_eq!(draft.origin, origin);
            // The rest is that of the latest line.
            assert_eq!(draft.valid, lines[1]["outputs"]["valid"]);
        }
    }

    #[test]
    fn only_a_file_that_is_approved_now_is_approved() {
        let mut lines = vec![draft_line(json!("a"), &digest(1), true)];
        assert!(!state(&lines).is_approved(&digest(1)));
        lines.push(approval_line("a", &digest(1)));
        assert!(state(&lines).is_approved(&digest(1)));
        assert!(!state(&lines).is_approved(&digest(2)));
        lines.push(withdrawal_line("a"));
        assert!(!state(&lines).is_approved(&digest(1)));
    }

    #[test]
    fn other_lines_change_nothing() {
        let mut executor = approval_line("a", &digest(1));
        executor["component"] = json!("executor");
        let mut fix = approval_line("a", &digest(1));
        fix["action"] = json!("fix_approve");
        let mut refused = approval_line("a", &digest(1));
        refused["kind"] = json!("refusal");
        let lines = [
            executor,
            fix,
            refused,
            line("control", "stop", json!({}), json!({})),
            // Fields that cannot be read.
            draft_line(json!("a"), "../../etc/passwd", true),
            draft_line(json!("a"), &"A".repeat(64), true),
            line(
                "draft",
                "draft_add",
                json!({}),
                json!({ "digest": digest(1) }),
            ),
            line("approval", "check_approve", json!({}), json!({ "id": 5 })),
            line("withdrawal", "check_withdraw", json!({}), json!({})),
            json!({}),
        ];
        assert_eq!(state(&lines), Approvals::default());
    }

    #[test]
    fn an_approval_line_always_takes_its_id_and_approves_it_once() {
        let approvals = state(&[approval_line("a", "no digest")]);
        assert!(approvals.approved.is_empty());
        assert!(approvals.is_taken("a", &library()));
        let approvals = state(&[
            approval_line("a", &digest(1)),
            withdrawal_line("a"),
            approval_line("a", &digest(1)),
        ]);
        assert!(approvals.approved.is_empty());
    }

    #[test]
    fn a_valid_draft_gives_its_check() {
        let draft = read_draft(&file("a", &["curl"]));
        assert_eq!(draft.id.as_deref(), Some("a"));
        assert_eq!(draft.check.unwrap().id(), "a");
        // The area can come from the defaults.
        let text = file("a", &["curl"]).replace("area = \"packages\"\n", "");
        let text = format!("[defaults]\narea = \"packages\"\n{text}");
        assert!(read_draft(&text).check.is_ok());
        // Comments and the line ends of another system change nothing.
        assert!(
            read_draft(&format!("# a comment\r\n{}", file("a", &["curl"])))
                .check
                .is_ok()
        );
    }

    #[test]
    fn an_invalid_draft_gives_a_reason_of_one_line() {
        let good = file("a", &["curl"]);
        let one = "check: a draft holds exactly one check, not ";
        let long_key = "k".repeat(24_000);
        let cases = [
            (
                "not toml [[".to_string(),
                None,
                "TOML parse error at line 1",
            ),
            (String::new(), None, &*format!("{one}0")),
            (
                "[check]\nid = \"a\"\n".to_string(),
                None,
                &*format!("{one}0"),
            ),
            (
                format!("{good}{}", file("b", &["curl"])),
                None,
                &*format!("{one}2"),
            ),
            (
                good.replace("area = \"packages\"\n", ""),
                Some("a"),
                "area: needs a string",
            ),
            (
                good.replace("area = \"packages\"", "area = 5"),
                Some("a"),
                "area: needs a string",
            ),
            (
                good.replace("area = \"packages\"", "area = \"nowhere\""),
                Some("a"),
                "nowhere: not one of the 17 areas",
            ),
            (
                format!("{good}extra = true\n"),
                Some("a"),
                "packages: TOML parse error at line",
            ),
            (
                format!("{good}{long_key} = true\n"),
                Some("a"),
                "packages: TOML parse error at line",
            ),
            (
                format!("{good}requires = [\"ssh-password-login\"]\n"),
                Some("a"),
                "packages: a: requires: ",
            ),
            (
                good.replace("id = \"a\"", "id = \"A b\""),
                None,
                "packages: A b: id: ",
            ),
        ];
        for (text, id, reason) in &cases {
            let draft = read_draft(text);
            let head: String = text.chars().take(200).collect();
            assert_eq!(draft.id.as_deref(), *id, "{head}");
            let error = draft.check.unwrap_err().message;
            assert!(error.starts_with(reason), "{head}: {error}");
            assert!(error.len() <= MAX_REASON, "{head}: {}", error.len());
            assert!(!error.contains(char::is_control), "{head}: {error}");
        }
    }

    #[test]
    fn a_reversible_check_is_an_invalid_draft() {
        let text = include_str!("../../../checks-library/ssh.toml");
        let table: toml::Table = toml::from_str(text).unwrap();
        let checks = table["check"].as_array().unwrap();
        let check = checks
            .iter()
            .find(|c| c.get("class").and_then(toml::Value::as_str) == Some("reversible"))
            .unwrap();
        // The parser takes the file, so only the class makes the draft invalid.
        let library = library();
        let id = check["id"].as_str().unwrap();
        assert_eq!(library.check(id).unwrap().class(), Class::Reversible);
        let start = text.find(&format!("id = \"{id}\"")).unwrap();
        let end = text[start..]
            .find("[[check]]")
            .map_or(text.len(), |e| start + e);
        let defaults = &text[..text.find("[[check]]").unwrap()];
        let draft = read_draft(&format!("{defaults}[[check]]\n{}", &text[start..end]));
        assert_eq!(draft.id.as_deref(), Some(id));
        let reason = "class: only human-only files can be approved in this design";
        assert_eq!(draft.check.unwrap_err(), Invalid::fixed(reason));
    }

    #[test]
    fn a_draft_with_a_mark_for_the_mappings_is_invalid() {
        let good = file("a", &["curl"]);
        assert!(read_draft(&good).check.is_ok());
        for mark in [
            "refs = \"cis-pending\"\n",
            "refs = \"none\"\nrefs_reason = \"No benchmark has it.\"\n",
        ] {
            let text = format!("{good}{mark}");
            // The parser takes the file, so only the mark makes the draft invalid.
            assert!(Library::parse_area("packages", &text).is_ok(), "{mark}");
            let draft = read_draft(&text);
            assert_eq!(draft.id.as_deref(), Some("a"), "{mark}");
            let reason = "refs: a draft cannot have refs or refs_reason";
            assert_eq!(draft.check.unwrap_err(), Invalid::fixed(reason), "{mark}");
        }
    }

    #[test]
    fn a_draft_with_an_explanation_is_invalid() {
        let good = file("a", &["curl"]);
        let three = "problem = \"P\"\nmeans = \"M\"\nwhy = \"W\"\n";
        for keys in [
            three.to_string(),
            format!("{three}problem_one = \"P {{item}}\"\n"),
        ] {
            let text = format!("{good}{keys}");
            // The parser takes the file, so only the explanation makes the draft invalid.
            assert!(Library::parse_area("packages", &text).is_ok(), "{keys}");
            let draft = read_draft(&text);
            assert_eq!(draft.id.as_deref(), Some("a"), "{keys}");
            let reason = "problem: a draft cannot have problem, problem_one, means or why";
            assert_eq!(draft.check.unwrap_err(), Invalid::fixed(reason), "{keys}");
        }
    }

    #[test]
    fn a_reason_in_the_record_names_the_key_and_the_position_and_quotes_nothing() {
        const MARK: &str = "SECRET-token";
        let good = file("a", &["curl"]);
        let comment = format!("# {MARK}\n{good}");
        let with = |from: &str, to: &str| {
            assert!(comment.contains(from), "{from}");
            comment.replace(from, &to.replace("MARK", MARK))
        };
        let read = r#"finding_when = { version_below = "1.0" }"#;
        let wrong = "a key is unknown, missing or of the wrong type";
        let cases = [
            // Text that is not TOML, at a value, at a key and in a comment.
            (
                format!("{comment}x = {MARK}\n"),
                "not TOML: line 13, column 5",
            ),
            (format!("{comment}{MARK}\n"), "not TOML: line 13, column "),
            (
                format!("{good}x = # {MARK}\n"),
                "not TOML: line 12, column ",
            ),
            // An unknown key, a missing key and a value of the wrong type.
            (
                format!("{comment}{MARK} = true\n"),
                &*format!("{wrong}: line 13, column 1"),
            ),
            (
                with("title = \"A title\"\n", ""),
                &*format!("{wrong}: line 2, column 1"),
            ),
            (
                with("title = \"A title\"", "title = [\"MARK\"]"),
                &*format!("{wrong}: line 4, column 9"),
            ),
            // Values that the format refuses.
            (
                with("id = \"a\"", "id = \"MARK: title: x\""),
                "id: missing or not valid",
            ),
            (
                with("\"packages\"", "\"MARK\""),
                "area: missing or not valid",
            ),
            (
                with("\"human-only\"", "\"MARK\""),
                "class: missing or not valid",
            ),
            (
                with("A title", &"MARK".repeat(26)),
                "title: missing or not valid",
            ),
            (
                with("Upgrade it.", &"MARK".repeat(151)),
                "advice: missing or not valid",
            ),
            (
                with("\"initial-access\"", "\"MARK\""),
                "exposure: missing or not valid",
            ),
            (
                with("\"debian 13\"", "\"MARK\""),
                "distributions: missing or not valid",
            ),
            (
                with("\"baseline\"", "\"MARK\""),
                "profiles: missing or not valid",
            ),
            (
                with("\"always\"", "\"MARK\""),
                "retest: missing or not valid",
            ),
            (
                with("\"package_version\"", "\"MARK\""),
                "read[0].fact: missing or not valid",
            ),
            (
                with("\"curl\"", "\"MARK MARK\""),
                "read[0].argument: missing or not valid",
            ),
            (
                with("version_below", "MARK"),
                "read[0].finding_when: missing or not valid",
            ),
            (
                with(
                    read,
                    &format!(
                        "{read}, finding_when_by_distribution = {{ \"MARK\" = {{ version_below = \"1.0\" }} }}"
                    ),
                ),
                "read[0].finding_when_by_distribution: missing or not valid",
            ),
            (
                format!("{comment}requires = [\"{MARK}\"]\n"),
                "requires: missing or not valid",
            ),
            (
                format!("{comment}fix = {{ step = \"{MARK}\" }}\n"),
                "fix: missing or not valid",
            ),
            (
                format!("{comment}refs = \"{MARK}\"\n"),
                "refs: missing or not valid",
            ),
            (
                format!("{comment}refs = \"none\"\nrefs_reason = \"{MARK}\\n\"\n"),
                "refs_reason: missing or not valid",
            ),
            (
                format!("{comment}problem = \"{MARK} \"\nmeans = \"M\"\nwhy = \"W\"\n"),
                "problem: missing or not valid",
            ),
            (
                format!(
                    "{comment}problem = \"P\"\nproblem_one = \"{MARK}\"\nmeans = \"M\"\nwhy = \"W\"\n"
                ),
                "problem_one: missing or not valid",
            ),
            (
                format!("{comment}problem = \"P\"\nmeans = \"{MARK} \"\nwhy = \"W\"\n"),
                "means: missing or not valid",
            ),
            (
                format!("{comment}problem = \"P\"\nmeans = \"M\"\nwhy = \"{MARK} \"\n"),
                "why: missing or not valid",
            ),
        ];
        for (text, reason) in &cases {
            let invalid = read_draft(text).check.unwrap_err();
            assert!(invalid.recorded.starts_with(reason), "{text}: {invalid:?}");
            assert!(!invalid.recorded.contains(MARK), "{text}: {invalid:?}");
        }
        // The answer says more.
        let refused = read_draft(&with("\"always\"", "\"MARK\""))
            .check
            .unwrap_err();
        assert!(refused.message.contains(MARK), "{refused:?}");
    }

    #[test]
    fn a_message_of_another_form_gives_a_fixed_reason() {
        assert_eq!(at_position("not TOML", "odd SECRET"), "not TOML");
        let odd = "TOML parse error at line SECRET, column 1";
        assert_eq!(at_position("not TOML", odd), "not TOML");
        for message in [
            "",
            "packages: a: SECRET: x",
            "packages: a: read[SECRET].fact: x",
        ] {
            assert_eq!(
                recorded(&FormatError::BadReads(message.into())),
                "the check is not valid",
                "{message}"
            );
        }
    }

    #[test]
    fn a_reason_keeps_the_first_and_the_last_line() {
        assert_eq!(one_line("one"), "one");
        assert_eq!(one_line("one\n  |\n\u{1b}[2m two\n"), "one:  [2m two");
        assert_eq!(one_line("a\u{85}b\u{7f}c"), "a b c");
        assert_eq!(one_line(""), "not valid");
        // The cut is at a character.
        let cut = one_line(&"é".repeat(400));
        assert_eq!(cut, "é".repeat(MAX_REASON / 2));
        assert_eq!(
            one_line(&format!("a{}", "é".repeat(400))).len(),
            MAX_REASON - 1
        );
    }

    #[test]
    fn only_tab_line_feed_and_carriage_return_pass() {
        assert!(is_text("a\tb\r\nc é\u{202e}"));
        for c in ['\0', '\u{1b}', '\u{7f}', '\u{85}'] {
            assert!(!is_text(&format!("a{c}b")), "{c:?}");
        }
    }

    /// Approves the draft of the last file after the others are approved. The content holds the
    /// files that `stored` names.
    fn approve_after(
        files: &[String],
        stored: impl Fn(usize) -> bool,
    ) -> Result<Approval, &'static str> {
        let mut approvals = Approvals::default();
        let last = files.len() - 1;
        for (n, _) in files.iter().enumerate() {
            let id = format!("a{n}");
            approvals.line(&draft_line(json!(id), &digest(n as u8), true));
            if n < last {
                approvals.line(&approval_line(&id, &digest(n as u8)));
            }
        }
        let content = |d: &str| {
            let n = (0..files.len()).find(|n| digest(*n as u8) == d)?;
            stored(n).then(|| files[n].clone().into_bytes())
        };
        approvals
            .approve(&digest(last as u8), &library(), content)
            .map_err(|refused| refused.reason)
    }

    /// Two files that add 16 reads, and a third that adds `n` more.
    fn files_of_reads(n: usize) -> Vec<String> {
        [8, 8, n]
            .iter()
            .enumerate()
            .map(|(i, count)| {
                let packages: Vec<String> = (0..*count).map(|p| format!("pkg-{i}-{p}")).collect();
                let packages: Vec<&str> = packages.iter().map(String::as_str).collect();
                file(&format!("a{i}"), &packages)
            })
            .collect()
    }

    #[test]
    fn the_added_reads_have_a_limit() {
        assert!(approve_after(&files_of_reads(4), |_| true).is_ok());
        assert_eq!(
            approve_after(&files_of_reads(5), |_| true),
            Err("too_many_reads")
        );
    }

    #[test]
    fn an_approved_file_that_cannot_be_used_adds_no_read() {
        // The file is missing.
        assert!(approve_after(&files_of_reads(5), |n| n != 0).is_ok());
        // The parser of today refuses it.
        let mut files = files_of_reads(5);
        files[0].push_str("extra = true\n");
        assert!(approve_after(&files, |_| true).is_ok());
    }

    #[test]
    fn a_draft_that_was_valid_and_does_not_parse_now_is_invalid() {
        let files = [format!("{}extra = true\n", file("a0", &["curl"]))];
        assert_eq!(approve_after(&files, |_| true), Err("draft_invalid"));
        assert_eq!(approve_after(&files, |_| false), Err("draft_unknown"));
    }
}
