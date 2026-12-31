//! One sentence for each line of the record.
//!
//! The page shows this text and never the fields of a line. So a kind that has no sentence does not
//! compile, and a kind that this version does not know says so. Each part that comes from the
//! record goes through [`safe`].
//!
//! Four rules keep a sentence from saying more than its line:
//!
//! * A person stands only at a line that is their act, and never at a result.
//! * Only the line of one check has a state.
//! * The branch of a fix comes from the effect of its line in `plans.rs`.
//! * In a broken record, a sentence tells what was done and not how a server or a domain is, how a fix ended
//!   or whether a value was read. A title is a state too, so the id of the check stands in its place.

use std::collections::BTreeSet;

use checks::outside::OutsideLibrary;
use checks::{LeftOut, Library, State};
use evidence::Kind;
use protocol::plan_block::parse_utc;
use serde_json::{Value, json};

use crate::lane::name;
use crate::list::word_of;
use crate::plans::PlanStep;
use crate::text::safe;

/// The titles of all checks.
#[derive(Debug)]
pub(crate) struct Titles<'a> {
    inside: &'a Library,
    outside: OutsideLibrary,
}

impl<'a> Titles<'a> {
    pub(crate) fn new(inside: &'a Library) -> Titles<'a> {
        let ids: BTreeSet<&str> = inside.ids().collect();
        let outside = OutsideLibrary::built_in(&ids);
        Titles {
            inside,
            outside: outside.expect("the tests check the library of this program"),
        }
    }

    /// The title of the check as the problem, when `outputs` or `inputs` names a check.
    fn problem(&self, outputs: &Value) -> Option<String> {
        Some(self.result(outputs["check"].as_str()?, State::Finding, outputs))
    }

    /// What this state of a check means. The title of an inside check names the good state, and the
    /// title of an outside check names the problem.
    fn result(&self, id: &str, state: State, outputs: &Value) -> String {
        let (title, good) = if let Some(check) = self.inside.check(id) {
            if state == State::Finding
                && let Some(explanation) = check.explanation()
            {
                let items = outputs["items"].as_array().map_or(&[][..], Vec::as_slice);
                return match (&explanation.problem_one, items) {
                    (Some(one), [item]) if item["key"].is_string() => {
                        one.replace("{item}", &text(&item["key"]))
                    }
                    _ => explanation.problem.clone(),
                };
            }
            (check.title().to_string(), true)
        } else if let Some(check) = self.outside.check(id) {
            (check.guidance().title.clone(), false)
        } else {
            let id = safe(id);
            return match state {
                State::Finding => format!("The check {id} found a problem"),
                State::Clean => format!("The check {id} passed"),
                State::CheckFailed => format!("Could not check: {id}"),
                State::NotChecked | State::Skipped => format!("Not checked: {id}"),
            };
        };
        match state {
            State::Finding if good => format!("Not as expected: {title}"),
            State::Clean if !good => format!("Not found: {title}"),
            State::Finding | State::Clean => title,
            State::CheckFailed => format!("Could not check: {title}"),
            State::NotChecked | State::Skipped => format!("Not checked: {title}"),
        }
    }
}

/// The text of a string of the record, or nothing for another value.
fn text(value: &Value) -> String {
    value.as_str().map(safe).unwrap_or_default()
}

/// What a line says without its sentence: who did it, and what.
struct Said {
    who: Option<String>,
    what: String,
}

impl Said {
    /// A line that is not an act of a person.
    fn nobody(what: impl Into<String>) -> Said {
        Said {
            who: None,
            what: what.into(),
        }
    }
}

/// The line as the page shows it, without its fingerprint. `states` is false for a broken record, whose
/// lines say nothing about a server.
pub(crate) fn sentence(line: &Value, titles: &Titles, states: bool) -> Value {
    let said = said(line, titles, states);
    let state = state(line).filter(|_| states);
    let mark = PlanStep::of(line).filter(|_| states);
    json!({
        "seq": line["seq"],
        "time": line["time"].as_str().and_then(|time| parse_utc(time).ok()),
        "who": said.who,
        "text": said.what,
        "server": line["target"].as_str().map(safe),
        "state": state.map(|state| name(word_of(state))),
        "mark": mark.as_ref().and_then(PlanStep::mark),
        // The fix that the line is about, when the record can have its plan.
        "fix": mark.as_ref().and_then(PlanStep::fix),
    })
}

/// The state of the one check that a line is about. The line of a gate or of a whole server names no
/// check, so its state is not the one of a check.
fn state(line: &Value) -> Option<State> {
    if line["kind"] != Kind::Check.name() || !line["outputs"]["check"].is_string() {
        return None;
    }
    check_state(line)
}

fn check_state(line: &Value) -> Option<State> {
    Some(match line["state"].as_str()? {
        "finding" => State::Finding,
        "clean" => State::Clean,
        "check_failed" => State::CheckFailed,
        "not_checked" => State::NotChecked,
        _ => return None,
    })
}

fn said(line: &Value, titles: &Titles, states: bool) -> Said {
    let kind = line["kind"].as_str().unwrap_or_default();
    let Some(kind) = Kind::from_name(kind) else {
        let kind = safe(kind);
        return Said::nobody(format!(
            "A line of a kind that this page does not know: {kind}"
        ));
    };
    let (inputs, outputs) = (&line["inputs"], &line["outputs"]);
    let action = line["action"].as_str().unwrap_or_default();
    let state = line["state"].as_str().unwrap_or_default();
    let by_itself = matches!(inputs["op"].as_str(), Some("recover" | "import"));
    let person = by_itself
        .then(|| "Seawall".to_string())
        .or_else(|| person(kind, line));
    // The words after a name, and the whole sentence when the line names nobody.
    let act = |after: String, alone: String| Said {
        what: if person.is_some() { after } else { alone },
        who: person.clone(),
    };
    // A title after a colon, or nothing for a line that names no check.
    let of = |title: Option<String>| title.map(|title| format!(": {title}")).unwrap_or_default();
    let problem_of = |names: &Value| {
        of(if states {
            titles.problem(names)
        } else {
            names["check"].as_str().map(safe)
        })
    };
    let problem = || problem_of(outputs);
    match kind {
        Kind::Check if action == "fix_plan" && outputs["plan"].is_object() => {
            let problem = problem();
            act(
                format!("asked for a fix{problem}"),
                format!("A fix was planned{problem}"),
            )
        }
        Kind::Check if !states => Said::nobody(format!("A check was recorded{}", problem())),
        Kind::Check => Said::nobody(check(line, titles)),
        Kind::Approval if action == "check_approve" => {
            let id = of(outputs["id"].as_str().map(safe));
            act(
                format!("approved a check file{id}"),
                format!("A check file was approved{id}"),
            )
        }
        Kind::Approval => {
            let problem = problem();
            act(
                format!("approved a fix{problem}"),
                format!("A fix was approved{problem}"),
            )
        }
        Kind::Decline => {
            let problem = problem();
            act(
                format!("declined a fix{problem}"),
                format!("A fix was declined{problem}"),
            )
        }
        Kind::Intent => Said::nobody(match action {
            "apply" => format!("The fix started{}", problem()),
            "reverse" => "The undo of the fix started".to_string(),
            "model_call" => "A call to a model started".to_string(),
            "run" => "A look at the domains started".to_string(),
            _ => "A change started".to_string(),
        }),
        Kind::Outcome if !states && by_itself => {
            act("looked for the end of the fix".into(), String::new())
        }
        Kind::Outcome if !states => Said::nobody(match action {
            "apply" => "A result of the fix was recorded",
            "reverse" => "A result of the undo was recorded",
            "run" => "A result of the look at the domains was recorded",
            _ => "A result of a change was recorded",
        }),
        Kind::Outcome if by_itself => act(recovered(action, state).to_string(), String::new()),
        Kind::Outcome => Said::nobody(outcome(action, state, outputs)),
        Kind::Refusal => refusal(line, act),
        Kind::Placed => Said::nobody("The helper placed files or a timer on the server"),
        Kind::Removed => Said::nobody("The helper removed files or a timer from the server"),
        Kind::Control => match action {
            "stop" => act("stopped Seawall".into(), "Seawall was stopped".into()),
            "resume" => act("let Seawall go on".into(), "Seawall can go on".into()),
            _ => act(
                "changed whether Seawall runs".into(),
                "A stop or a start of Seawall was recorded".into(),
            ),
        },
        Kind::Run => {
            let what = if action == "retest" {
                "a new check of known problems"
            } else {
                "a check"
            };
            let on = match outputs["targets"].as_array().map(Vec::len) {
                Some(1) => " of 1 server".to_string(),
                Some(servers) => format!(" of {servers} servers"),
                None => String::new(),
            };
            match outputs["phase"].as_str() {
                Some("started") => act(
                    format!("started {what}{on}"),
                    format!("Start of {what}{on}"),
                ),
                Some("complete") => Said::nobody(format!("End of {what}{on}")),
                Some("stopped") => Said::nobody(format!("Stop of {what}{on}, before its end")),
                _ => Said::nobody("A run of checks was recorded"),
            }
        }
        Kind::Read => {
            let fact = [&outputs["fact"], &outputs["argument"]];
            let fact: Vec<String> = fact
                .into_iter()
                .filter_map(|part| part.as_str().map(safe))
                .collect();
            let fact = of(Some(fact.join(", ")).filter(|fact| !fact.is_empty()));
            Said::nobody(match outputs["status"].as_str().filter(|_| states) {
                // The records of the first versions have `ok`.
                Some("complete" | "ok") => format!("A value was read{fact}"),
                Some(_) => format!("A value could not be read{fact}"),
                None => format!("The read of a value was recorded{fact}"),
            })
        }
        Kind::Exception => {
            let problem = problem_of(inputs);
            match action {
                "add" => {
                    let until = match &inputs["expires"] {
                        Value::String(day) => format!(" until {}", safe(day)),
                        _ => String::new(),
                    };
                    act(
                        format!("accepted a problem{until}{problem}"),
                        format!("A problem was accepted{until}{problem}"),
                    )
                }
                "remove" => {
                    let which = match inputs["exception"].as_u64() {
                        Some(seq) => format!(" of line {seq}"),
                        None => String::new(),
                    };
                    act(
                        format!("ended the exception{which}"),
                        format!("The exception{which} was ended"),
                    )
                }
                _ => act(
                    "changed an exception".into(),
                    "An exception was changed".into(),
                ),
            }
        }
        Kind::DataImport => act(
            "imported security data".to_string(),
            "Security data was imported".to_string(),
        ),
        Kind::Proof if !states => Said::nobody("A proof for the domain was recorded"),
        Kind::Proof => Said::nobody(match state {
            "proved" => "The proof for the domain is there",
            "not_proved" => "The proof for the domain is not there",
            _ => "A new proof was made for the domain",
        }),
        Kind::Discovery if !states => Said::nobody("A look at the host of the domain was recorded"),
        Kind::Discovery => Said::nobody(if outputs["gone"] == true {
            "The host of the domain is gone"
        } else if outputs["new"] == true {
            "A new host of the domain was found"
        } else {
            "Something about the host of the domain changed"
        }),
        Kind::ModelCall => Said::nobody(match state {
            "answered" => "The model answered",
            "failed" => "The model gave no answer that can be used",
            "refused" => "The model service refused the call",
            _ => "A call to a model was recorded",
        }),
        Kind::Draft => {
            let id = of(inputs["id"].as_str().map(safe));
            act(
                format!("stored a draft of a check file{id}"),
                format!("A draft of a check file was stored{id}"),
            )
        }
        Kind::Withdrawal => {
            let id = of(inputs["id"].as_str().map(safe));
            act(
                format!("withdrew a check file{id}"),
                format!("A check file was withdrawn{id}"),
            )
        }
        Kind::Evaluation => Said::nobody("The test of a model ended"),
    }
}

/// The person whose act the line is, or `None` for a line that is no act or names nobody.
fn person(kind: Kind, line: &Value) -> Option<String> {
    let (inputs, outputs) = (&line["inputs"], &line["outputs"]);
    let act = match kind {
        Kind::Approval
        | Kind::Decline
        | Kind::Exception
        | Kind::Control
        | Kind::Withdrawal
        | Kind::Draft => true,
        // The import at the start of a check has the caller of the check, who asked for no import.
        Kind::Refusal => {
            line["action"] != "import" || inputs["request"]["op"] == "advisories_import"
        }
        Kind::Run => outputs["phase"] == "started",
        Kind::Check => line["action"] == "fix_plan" && outputs["plan"].is_object(),
        _ => false,
    };
    if !act {
        return None;
    }
    let named = |value: &Value| value.as_str().map(safe);
    caller(inputs).or_else(|| match kind {
        Kind::Approval => named(&outputs["approver"]),
        Kind::Exception => named(&inputs["by"]),
        _ => None,
    })
}

/// The person who made the request of a line.
pub(crate) fn caller(inputs: &Value) -> Option<String> {
    let caller = &inputs["caller"];
    let name = caller["user"].as_str().map(safe);
    name.or_else(|| Some(format!("user {}", caller["uid"].as_u64()?)))
}

/// A `check` line that is no act of a person.
fn check(line: &Value, titles: &Titles) -> String {
    let outputs = &line["outputs"];
    let reason = outputs["reason"].as_str();
    let state = check_state(line);
    if let (Some(id), Some(state)) = (outputs["check"].as_str(), state) {
        let result = titles.result(id, state, outputs);
        // The title says the good state, and it does not hold for a folder that nobody looked into.
        let left_out = LeftOut::of(&outputs["results"]);
        return match left_out.words().filter(|_| state == State::Clean) {
            Some(words) => format!("{result} (clean, {words})"),
            None => result,
        };
    }
    let compared = state == Some(State::Clean) && outputs["helper_checksum"].is_string();
    match (outputs["helper_version"].as_str(), reason) {
        (Some("current"), _) if compared => "The helper on the server is the expected one".into(),
        (Some("previous"), _) if compared => {
            "The helper on the server is the one of the release before".into()
        }
        _ if outputs["targets"] == 0 => "There was no server to check".into(),
        (_, Some(reason)) if matches!(state, Some(State::NotChecked | State::CheckFailed)) => {
            because(reason)
        }
        _ => "A check was recorded".into(),
    }
}

/// Why a check did not finish. The page has the same words for the list of servers in `words.ts`.
fn because(reason: &str) -> String {
    match reason {
        "unreachable" => "Seawall could not connect",
        "auth_refused" => "The server refused the sign-in",
        "host_key_mismatch" => "The server has another host key",
        "helper_checksum_mismatch" => "The helper on the server is another one",
        "helper_too_old" => "The helper on the server is too old",
        "read_failed" => "Seawall could not read what the check needs",
        "no_distribution" => "Seawall could not read which system the server has",
        "deadline" => "The server did not answer in time",
        "no_checks_for_distribution" => "Seawall has no checks for this distribution",
        other => return format!("The check did not finish: {}", safe(other)),
    }
    .to_string()
}

/// The end of an action. A state that is not listed for its action is no end that this version knows.
fn outcome(action: &str, state: &str, outputs: &Value) -> String {
    match (action, state) {
        ("apply", "applied") => "The fix was kept",
        ("apply", "failed") if outputs["apply"]["ok"] == true => {
            "The fix did not pass its test, so its undo comes next"
        }
        ("apply", "failed") => "The fix failed",
        ("apply", "not_started") => "The fix did not start",
        ("apply", "watch_passed") => "The time to watch the fix ended well",
        ("apply", "watch_failed") => "The time to watch the fix ended with a problem",
        ("apply", _) => "Nobody knows how the fix ended",
        ("reverse", "reversed") => "The fix was undone",
        ("reverse", "failed") => "The undo of the fix failed",
        ("reverse", _) => "Nobody knows how the undo of the fix ended",
        ("run", "completed") => "The look at the domains ended",
        ("run", "stopped") => "The look at the domains was stopped",
        ("run", "failed") => "The look at the domains failed",
        ("run", _) => "Nobody knows how the look at the domains ended",
        (_, "applied") => "A change was made",
        (_, "reversed") => "A change was undone",
        (_, "failed") => "A change failed",
        _ => "Nobody knows how a change ended",
    }
    .to_string()
}

/// What Seawall found at its start about an action that had no end in the record.
fn recovered(action: &str, state: &str) -> &'static str {
    match (action, state) {
        ("apply", "failed") => "found that the fix is not on the server",
        ("reverse", "reversed") => "found that the fix is undone",
        _ => "could not find out how the fix ended",
    }
}

/// A request that Seawall refused.
fn refusal(line: &Value, act: impl Fn(String, String) -> Said) -> Said {
    let outputs = &line["outputs"];
    let reason = match outputs["reason"].as_str() {
        Some(reason) => format!(" ({})", safe(reason)),
        None => String::new(),
    };
    if let Some(count) = outputs["counted"].as_u64() {
        return act(
            format!("asked {count} more times without a role, and Seawall refused{reason}"),
            format!("Seawall refused {count} more requests without a role{reason}"),
        );
    }
    let what = match line["action"].as_str() {
        None => "something".to_string(),
        Some("check") => "a check".to_string(),
        Some("retest") => "a new check of known problems".to_string(),
        Some("scope_check") => "a test of the connection".to_string(),
        Some("fix_plan") => "a fix".to_string(),
        Some("fix_approve") => "the start of a fix".to_string(),
        Some("fix_decline") => "the decline of a fix".to_string(),
        Some("fix_reverse") => "the undo of a fix".to_string(),
        Some("fix_settle") => "the end of an open fix".to_string(),
        Some("import" | "advisories_import") => "new security data".to_string(),
        Some("draft_add" | "draft_new") => "a draft of a check file".to_string(),
        Some("check_approve") => "the approval of a check file".to_string(),
        Some("check_withdraw") => "the end of a check file".to_string(),
        Some("domain_add") => "a new domain".to_string(),
        Some("domain_prove") => "the proof for a domain".to_string(),
        Some("discover" | "domain_daily") => "a look at the domains".to_string(),
        Some(other) => format!("\"{}\"", safe(other)),
    };
    let alone = if line["action"] == "import" {
        format!("New security data was refused{reason}")
    } else {
        format!("A request for {what} was refused{reason}")
    };
    act(
        format!("asked for {what}, and it was refused{reason}"),
        alone,
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn root() -> &'static Path {
        Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
    }

    /// The kinds with their states, from the table of the document.
    fn kinds() -> Vec<(String, Option<String>)> {
        let text = std::fs::read_to_string(root().join("docs/evidence-schema.md")).unwrap();
        let table = text.split_once("\n## Kinds and states\n").unwrap().1;
        let rows = table
            .lines()
            .skip_while(|line| !line.starts_with("| ---"))
            .skip(1);
        let mut kinds = Vec::new();
        // Each name stands in backquotes, so it is every second part.
        let names = |cell: &str| -> Vec<String> {
            let parts = cell.split('`').skip(1).step_by(2);
            parts.map(str::to_string).collect()
        };
        for row in rows.take_while(|line| line.starts_with('|')) {
            let cells: Vec<&str> = row.split('|').collect();
            let mut states = names(cells[3]);
            // The later rows of `outcome` name only the states that they add.
            if cells[1].contains("outcome") {
                states.extend(kinds.iter().filter_map(
                    |(kind, state): &(String, Option<String>)| {
                        state.clone().filter(|_| kind == "outcome")
                    },
                ));
            }
            for kind in names(cells[1]) {
                for state in &states {
                    let state = Some(state.clone()).filter(|state| state != "null");
                    if !kinds.contains(&(kind.clone(), state.clone())) {
                        kinds.push((kind.clone(), state));
                    }
                }
            }
        }
        kinds
    }

    /// The parts that the page shows: who, the text, the state and the mark.
    fn parts(line: &Value, titles: &Titles) -> String {
        let shown = sentence(line, titles, true);
        let part = |key: &str| shown[key].as_str().unwrap_or("-").to_string();
        [part("who"), part("text"), part("state"), part("mark")].join(" | ")
    }

    /// A kind has no sentence or the one of another kind, an old line breaks the page, or a sentence
    /// says more than its line: a person at a result, a state without a check, or a kept fix that was
    /// not kept.
    #[test]
    fn each_line_has_its_own_sentence() {
        let library = Library::built_in().unwrap();
        let titles = Titles::new(&library);
        let kinds = kinds();
        let names: BTreeSet<&str> = kinds.iter().map(|(kind, _)| kind.as_str()).collect();
        assert_eq!(names.len(), 19, "{names:?}");
        let mut texts: Vec<(&str, String)> = Vec::new();
        for (kind, state) in &kinds {
            // Nothing in the line but its kind and state, as an old or a strange line can be.
            for outputs in [json!({}), json!(null), json!(["timer"])] {
                let line =
                    json!({"kind": kind, "state": state, "inputs": null, "outputs": outputs});
                let shown = sentence(&line, &titles, true);
                let text = shown["text"].as_str().unwrap().to_string();
                assert!(
                    !text.contains("does not know") && !text.is_empty(),
                    "{line}"
                );
                assert!(
                    shown["who"].is_null() && shown["state"].is_null() && shown["mark"].is_null(),
                    "{shown}"
                );
                let other = texts.iter().find(|(k, t)| k != kind && *t == text);
                assert_eq!(other, None, "{kind}");
                texts.push((kind, text));
            }
        }

        let caller = json!({"caller": {"uid": 1001, "user": "alice"}});
        let nameless = json!({"caller": {"uid": 1001, "user": null}});
        let gate = json!({"helper_checksum": "ab", "helper_version": "current"});
        let old_gate = json!({"helper_checksum": "ab", "helper_version": "previous"});
        let plan = json!({"check": "ssh-password-login", "plan": {"plan_id": "p1", "check": "ssh-password-login"}});
        let check = |id: &str| json!({"check": id});
        let ran = json!({"apply": {"ok": true}});
        let none = json!({});
        // An import has the same action for a person who asked for it and at the start of a check.
        let import_for =
            |op: &str| json!({"caller": {"uid": 1001, "user": "alice"}, "request": {"op": op}});
        let refused = json!({"reason": "advisory_parse_failed"});
        #[rustfmt::skip]
        let rows = [
            ("blorp", "", "clean", &caller, &json!({"check": "ssh-password-login"}),
             "- | A line of a kind that this page does not know: blorp | - | -"),
            ("check", "check", "clean", &caller, &gate, "- | The helper on the server is the expected one | - | -"),
            ("check", "check", "clean", &caller, &old_gate, "- | The helper on the server is the one of the release before | - | -"),
            ("check", "retest", "clean", &caller, &json!({"targets": 0}), "- | There was no server to check | - | -"),
            ("check", "check", "not_checked", &caller, &json!({"check": null, "reason": "no_checks_for_distribution"}),
             "- | Seawall has no checks for this distribution | - | -"),
            ("check", "check", "check_failed", &caller, &json!({"reason": "new\u{202E}reason"}),
             "- | The check did not finish: new‹U+202E›reason | - | -"),
            ("check", "check", "clean", &caller, &check("x-new"), "- | The check x-new passed | clean | -"),
            ("check", "retest", "clean", &caller, &json!({"check": "x-new",
                "results": [{"fact": "scan", "argument": "/srv/data", "scan": {}}]}),
             "- | The check x-new passed (clean, without /srv/data) | clean | -"),
            ("check", "check", "clean", &caller, &check("ssh-password-login"),
             "- | SSH does not accept password logins | clean | -"),
            ("check", "check", "check_failed", &caller, &check("ssh-password-login"),
             "- | Could not check: SSH does not accept password logins | check_failed | -"),
            ("check", "outside_check", "finding", &none, &check("dmarc-missing"),
             "- | The domain does not have exactly one DMARC record | problem | -"),
            ("check", "outside_check", "clean", &none, &check("dmarc-missing"),
             "- | Not found: The domain does not have exactly one DMARC record | clean | -"),
            ("check", "fix_plan", "finding", &nameless, &plan,
             "user 1001 | asked for a fix: SSH accepts passwords | problem | -"),
            ("approval", "fix_approve", "", &caller, &none, "alice | approved a fix | - | open"),
            ("intent", "apply", "", &caller, &none, "- | The fix started | - | on"),
            ("outcome", "apply", "applied", &caller, &ran, "- | The fix was kept | - | kept"),
            ("outcome", "apply", "failed", &caller, &ran,
             "- | The fix did not pass its test, so its undo comes next | - | -"),
            ("outcome", "apply", "failed", &caller, &none, "- | The fix failed | - | -"),
            ("outcome", "apply", "unknown", &caller, &none, "- | Nobody knows how the fix ended | - | -"),
            ("intent", "reverse", "", &caller, &none, "- | The undo of the fix started | - | on"),
            ("outcome", "reverse", "reversed", &caller, &none, "- | The fix was undone | - | undone"),
            ("outcome", "reverse", "failed", &caller, &none, "- | The undo of the fix failed | - | -"),
            ("outcome", "reverse", "unknown", &caller, &none, "- | Nobody knows how the undo of the fix ended | - | -"),
            ("outcome", "apply", "failed", &json!({"op": "recover"}), &json!({"recovered": true}),
             "Seawall | found that the fix is not on the server | - | -"),
            ("read", "check", "", &caller, &json!({"fact": "file_state", "argument": "/etc/cron.d", "status": "complete"}),
             "- | A value was read: file_state, /etc/cron.d | - | -"),
            ("read", "check", "", &caller, &json!({"fact": "sshd_config", "argument": null, "status": "deadline"}),
             "- | A value could not be read: sshd_config | - | -"),
            ("run", "check", "", &caller, &json!({"phase": "started", "targets": ["a", "b"]}),
             "alice | started a check of 2 servers | - | -"),
            ("run", "check", "", &caller, &json!({"phase": "complete", "targets": ["a"]}),
             "- | End of a check of 1 server | - | -"),
            ("refusal", "", "", &json!({"caller": {"uid": null, "user": null}}), &json!({"counted": 499, "reason": "no_role"}),
             "- | Seawall refused 499 more requests without a role (no_role) | - | -"),
            ("refusal", "import", "", &import_for("check"), &refused,
             "- | New security data was refused (advisory_parse_failed) | - | -"),
            ("refusal", "import", "", &import_for("advisories_import"), &refused,
             "alice | asked for new security data, and it was refused (advisory_parse_failed) | - | -"),
        ];
        for (kind, action, state, inputs, outputs, wanted) in rows {
            let line = json!({"kind": kind, "action": action, "state": state, "corr": "p1", "target": "web-1", "inputs": inputs, "outputs": outputs});
            assert_eq!(parts(&line, &titles), wanted);
            // In a broken record, a line that was changed from one result to another says the same.
            let hidden = sentence(&line, &titles, false);
            assert!(
                hidden["state"].is_null() && hidden["mark"].is_null(),
                "{hidden}"
            );
            let text = hidden["text"].as_str().unwrap();
            match (kind, action) {
                ("check", "fix_plan") => assert_eq!(text, "asked for a fix: ssh-password-login"),
                ("check", _) => {
                    let id = outputs["check"].as_str();
                    let id = id.map(|id| format!(": {id}")).unwrap_or_default();
                    assert_eq!(text, format!("A check was recorded{id}"));
                }
                ("outcome", _) if inputs["op"] == "recover" => {
                    assert_eq!(text, "looked for the end of the fix");
                }
                ("outcome", "apply") => assert_eq!(text, "A result of the fix was recorded"),
                ("outcome", _) => assert_eq!(text, "A result of the undo was recorded"),
                ("read", _) => {
                    assert!(
                        text.starts_with("The read of a value was recorded: "),
                        "{text}"
                    );
                }
                _ => {}
            }
        }

        // Every version of the samples, with the lines whose names stand in other fields.
        let sample = root().join("crates/evidence/tests/sample/v5/record");
        let mut lines = Vec::new();
        evidence::read_chain(sample, |line| lines.push(line)).unwrap();
        for line in &lines {
            assert!(!parts(line, &titles).contains("does not know"), "{line}");
        }
        for (seq, wanted) in [
            (1, "- | A check was recorded | - | -"),
            (2, "operator | approved a fix | - | -"),
            (10, "- | A check was recorded | - | -"),
            (
                11,
                "alice | accepted a problem until 2027-03-31: SSH accepts passwords | - | -",
            ),
            (13, "alice | approved a fix | - | -"),
            (32, "alice | declined a fix: SSH accepts passwords | - | -"),
        ] {
            assert_eq!(parts(&lines[seq - 1], &titles), wanted, "line {seq}");
        }
    }
}
