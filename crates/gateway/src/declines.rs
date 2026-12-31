//! What the record says about declined plans: which finding of which target a person declined, and
//! whether a later check saw it gone.
//!
//! This memory serves texts only. A declined plan can never run because the plan table holds it as
//! `declined` (`fix_flow.rs`), and after a restart because no plan comes back from its line. Two texts
//! need the memory: the answers of `fix_plan` and `plan_show` say that a finding was declined before
//! ([`Declines::before`]), and a check line says that a declined finding is gone and that Seawall did not
//! change it ([`Declines::add_marks`]).
//!
//! The start folds the lines of the record, and `Gateway::append` folds each line after it was written,
//! with the record lock held. So the order here is that of the record, and a line that was not written
//! changes nothing. The lock of the memory is taken inside the record lock, and nobody takes another
//! lock, writes or reads a target while holding it.
//!
//! See docs/evidence-schema.md, "Kinds and states", and docs/designs/seawall.md, "Record".

use std::collections::BTreeMap;

use checks::Library;
use evidence::{Event, State};
use protocol::facts::{Fact, HOME_FILE};
use protocol::plan_block::PlanBlock;
use serde_json::{Value, json};

use crate::check_flow;

/// The most entries of `not_changed_by_seawall` in one check line.
const MAX_MARKS: usize = 20;

/// A finding: its target, its check id and the argument of its plan.
type Finding = (String, String, Option<String>);

/// The last decline of a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Declined {
    /// The fingerprint of the host key in the declined block. Another machine under the same name says
    /// nothing about this finding.
    host_key: String,
    plan_id: String,
    /// The time of the line.
    at: String,
    /// The user of the line, when the gateway knew the name.
    by: Option<String>,
    reason: Option<String>,
    step: String,
    /// The first word of the step, such as the account or the port.
    word: Option<String>,
    /// The keys that an item of the finding can have. `None` when no line gets a mark: for a check that
    /// the library does not know, because nothing can tell whether the finding is gone, and after an
    /// `intent` line for the same setting.
    items: Option<Vec<String>>,
    /// The time of the first check line that showed the finding gone, until a line has it again.
    since: Option<String>,
}

/// The declined findings of the record.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Declines(BTreeMap<Finding, Declined>);

/// The fields of a record line that the memory uses.
struct Line<'a> {
    kind: &'a str,
    action: Option<&'a str>,
    target: Option<&'a str>,
    time: &'a str,
    inputs: &'a Value,
    outputs: &'a Value,
}

/// The step of a plan and its first word, from the plan in the `outputs` of a line.
fn step_of(outputs: &Value) -> Option<(&str, Option<&str>)> {
    let step = outputs.get("step")?.as_str()?;
    let word = outputs.pointer("/params/0").and_then(Value::as_str);
    Some((step, word))
}

/// Whether the finding line with these `outputs` has an item with one of the keys.
fn has_item(outputs: &Value, keys: &[String]) -> bool {
    let items = outputs.get("items").and_then(Value::as_array);
    items.into_iter().flatten().any(|item| {
        let key = item.get("key").and_then(Value::as_str);
        key.is_some_and(|key| keys.iter().any(|k| k == key))
    })
}

/// Whether the scan of the line with these `outputs` left out the file with this key, so that nobody
/// looked at it. That holds for a path that the target excludes, for a mount that the scan did not look
/// into, and for each path below one. When the line does not name every such mount, no missing file is
/// known to be gone.
///
/// An excluded path can also be the link to a home folder in another place. The scan does not follow it,
/// so it does not know that folder as a home folder, and the line does not name the folder. After a scan
/// of [`HOME_FILE`] with an excluded path, no missing file is known to be gone.
fn left_out(outputs: &Value, key: &str) -> bool {
    let reads = outputs.get("results").and_then(Value::as_array);
    reads.into_iter().flatten().any(|read| {
        if read["fact"] != Fact::Scan.name() || !key.starts_with('/') {
            return false;
        }
        let excluded = read["argument"].as_str();
        let scan = &read["scan"];
        let of_homes = excluded.is_some() && scan["class"] == HOME_FILE;
        let within = |folder: &str| {
            let rest = key.strip_prefix(folder);
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        let mounts = scan["left_out"].as_array().into_iter().flatten();
        of_homes
            || scan["left_out_more"].as_u64().is_some_and(|more| more > 0)
            || excluded.is_some_and(|paths| paths.split(' ').any(within))
            || mounts.filter_map(Value::as_str).any(within)
    })
}

impl Declines {
    /// Takes the next line of the record as the reader gives it.
    pub fn line(&mut self, line: &Value, library: &Library) {
        let text = |key: &str| line.get(key).and_then(Value::as_str);
        self.fold(
            &Line {
                kind: text("kind").unwrap_or_default(),
                action: text("action"),
                target: text("target"),
                time: text("time").unwrap_or_default(),
                inputs: &line["inputs"],
                outputs: &line["outputs"],
            },
            library,
        );
    }

    /// Takes a line that the gateway wrote just now.
    pub fn event(&mut self, event: &Event, library: &Library) {
        self.fold(
            &Line {
                kind: event.kind.name(),
                action: event.action.as_deref(),
                target: event.target.as_deref(),
                time: &event.time,
                inputs: &event.inputs,
                outputs: &event.outputs,
            },
            library,
        );
    }

    fn fold(&mut self, line: &Line<'_>, library: &Library) {
        let Some(target) = line.target else {
            return;
        };
        match (line.kind, line.action) {
            ("decline", _) => {
                if let Some((finding, declined)) = declined_of(target, line, library) {
                    self.0.insert(finding, declined);
                }
            }
            // From here on, Seawall can have changed the setting, so no line says that it did not. The
            // decline stays for `before`: the line comes before the step, which can still fail.
            ("intent", Some("apply" | "reverse")) => {
                if let Some((step, word)) = step_of(line.outputs) {
                    for (finding, declined) in &mut self.0 {
                        if finding.0 == target
                            && declined.step == step
                            && declined.word.as_deref() == word
                        {
                            declined.items = None;
                        }
                    }
                }
            }
            ("check", _) => self.check(target, line.outputs),
            _ => {}
        }
    }

    /// Takes the marks of a check line, and forgets the time of a finding that is there again.
    fn check(&mut self, target: &str, outputs: &Value) {
        let Some(check) = outputs.get("check").and_then(Value::as_str) else {
            return;
        };
        let marks = outputs
            .get("not_changed_by_seawall")
            .and_then(Value::as_array);
        for (finding, declined) in &mut self.0 {
            if finding.0 != target || finding.1 != check {
                continue;
            }
            let own = |mark: &&Value| {
                mark.get("plan_id").and_then(Value::as_str) == Some(declined.plan_id.as_str())
            };
            if let Some(mark) = marks.into_iter().flatten().find(own) {
                declined.since = mark.get("since").and_then(Value::as_str).map(str::to_owned);
            } else if declined
                .items
                .as_deref()
                .is_some_and(|keys| has_item(outputs, keys))
            {
                declined.since = None;
            }
        }
    }

    /// Adds `not_changed_by_seawall` to a check line of the machine with this host key, when the line
    /// shows that a declined finding is gone: `plan_id`, `item`, which is the argument of the plan, and
    /// `since`. `event` has its time.
    ///
    /// A `clean` line shows it. A finding line shows it for an item that is missing, but not with
    /// `read_failed`, because a value that broke off or that the check cannot use can hide an item. The
    /// line itself does not say this of each value ([`check_flow::Line::read_failed`]). Any other state
    /// shows nothing. No line shows it for a file that the scan left out ([`left_out`]). After
    /// `MAX_MARKS` entries, `not_changed_by_seawall_more` has the number of the others.
    pub fn add_marks(&self, event: &mut Event, host_key: &str, read_failed: bool) {
        let outputs = &event.outputs;
        let (Some(target), Some(check)) = (
            event.target.as_deref(),
            outputs.get("check").and_then(Value::as_str),
        ) else {
            return;
        };
        let whole = match event.state {
            Some(State::Clean) => true,
            Some(State::Finding) => !read_failed,
            _ => false,
        };
        if !whole {
            return;
        }
        let gone = |(finding, declined): &(&Finding, &Declined)| {
            finding.0 == target
                && finding.1 == check
                && declined.host_key == host_key
                && declined.items.as_deref().is_some_and(|keys| {
                    !has_item(outputs, keys) && !keys.iter().any(|key| left_out(outputs, key))
                })
        };
        let mut marks: Vec<Value> = self
            .0
            .iter()
            .filter(gone)
            .map(|(finding, declined)| {
                json!({
                    "plan_id": declined.plan_id,
                    "item": finding.2,
                    "since": declined.since.as_ref().unwrap_or(&event.time),
                })
            })
            .collect();
        if marks.is_empty() {
            return;
        }
        let more = marks.len().saturating_sub(MAX_MARKS);
        marks.truncate(MAX_MARKS);
        event.outputs["not_changed_by_seawall"] = Value::Array(marks);
        if more > 0 {
            event.outputs["not_changed_by_seawall_more"] = json!(more);
        }
    }

    /// The last decline of the finding of a plan on the same machine, as the answers of `fix_plan` and
    /// `plan_show` give it: `plan_id`, `at`, `by` and `reason`. Null when there is none, and for the
    /// declined plan itself.
    pub fn before(&self, block: &PlanBlock) -> Value {
        let finding = (
            block.target.clone(),
            block.finding.check.clone(),
            block.finding.item.clone(),
        );
        self.0
            .get(&finding)
            .filter(|declined| {
                declined.host_key == block.host_key && declined.plan_id != block.plan_id
            })
            .map_or(Value::Null, |declined| {
                json!({
                    "plan_id": declined.plan_id,
                    "at": declined.at,
                    "by": declined.by,
                    "reason": declined.reason,
                })
            })
    }
}

/// The finding of a `decline` line. `None` when a field is missing: the line then gives no text, and it
/// is no error, because nothing but texts depends on it.
fn declined_of(target: &str, line: &Line<'_>, library: &Library) -> Option<(Finding, Declined)> {
    let text = |key: &str| line.outputs.get(key).and_then(Value::as_str);
    let check = text("check")?;
    let argument = match line.outputs.get("argument")? {
        Value::Null => None,
        argument => Some(argument.as_str()?),
    };
    let block = PlanBlock::parse(text("block")?.as_bytes()).ok()?;
    let (step, word) = step_of(line.outputs)?;
    let input = |path: &str| line.inputs.pointer(path).and_then(Value::as_str);
    Some((
        (
            target.to_owned(),
            check.to_owned(),
            argument.map(str::to_owned),
        ),
        Declined {
            host_key: block.host_key,
            plan_id: text("plan_id")?.to_owned(),
            at: line.time.to_owned(),
            by: input("/caller/user").map(str::to_owned),
            reason: input("/request/reason").map(str::to_owned),
            step: step.to_owned(),
            word: word.map(str::to_owned),
            items: library
                .check(check)
                .map(|check| check_flow::item_keys(check, argument)),
            since: None,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    use evidence::{Kind, VERSION};
    use protocol::plan_block::Finding as Item;
    use protocol::recipe::checksum_of;
    use protocol::release::Family;
    use protocol::steps::StepType;

    const LOGIN: &str = "ssh-password-login";
    const ACCOUNT: &str = "default-account-unlocked";
    const T0: &str = "2026-12-26T09:00:00Z";
    const T1: &str = "2026-12-26T10:00:00Z";
    const T2: &str = "2026-12-26T11:00:00Z";

    fn host(letter: &str) -> String {
        format!("SHA256:{}", letter.repeat(43))
    }

    /// The block of a plan of `web-1`: of password login, or of the lock of this account.
    fn block(id: &str, account: Option<&str>) -> PlanBlock {
        let (check, step) = match account {
            None => (LOGIN, StepType::SshDisablePasswordLogin),
            Some(_) => (ACCOUNT, StepType::AccountLock),
        };
        let args: Vec<String> = account.iter().map(|a| a.to_string()).collect();
        let guard = account.is_none().then_some(300);
        PlanBlock {
            target: "web-1".into(),
            host_key: host("A"),
            plan_id: id.into(),
            finding: Item {
                check: check.into(),
                item: account.map(str::to_owned),
            },
            step,
            recipe: checksum_of(step, &args, id, guard, Family::Debian).unwrap(),
            args,
            guard,
            not_after: 1_798_000_000,
            nonce: "0".repeat(32),
        }
    }

    fn event(kind: Kind, action: &str, time: &str, outputs: Value) -> Event {
        Event {
            version: VERSION,
            installation: "test".into(),
            time: time.into(),
            corr: None,
            kind,
            component: Some("gateway".into()),
            target: Some("web-1".into()),
            action: Some(action.into()),
            inputs: json!({
                "caller": { "user": "alice" },
                "request": { "reason": "ours" },
            }),
            outputs,
            state: None,
        }
    }

    /// The line of the kind `decline` or `intent` with the plan of this block.
    fn plan_line(kind: Kind, action: &str, block: &PlanBlock) -> Event {
        let outputs = json!({
            "plan_id": block.plan_id,
            "check": block.finding.check,
            "argument": block.finding.item,
            "step": block.step.name(),
            "params": block.args,
            "block": String::from_utf8(block.to_bytes().unwrap()).unwrap(),
        });
        event(kind, action, T0, outputs)
    }

    fn check_line(check: &str, state: State, time: &str, items: &[&str]) -> Event {
        let items: Vec<Value> = items
            .iter()
            .map(|key| json!({ "key": key, "fields": [] }))
            .collect();
        let outputs = json!({ "check": check, "items": items });
        let mut line = event(Kind::Check, "check", time, outputs);
        line.state = Some(state);
        line
    }

    /// The same line of a check that reads this class of the scan, which left out these paths.
    fn scanned(mut line: Event, class: &str, excluded: &str) -> Event {
        line.outputs["results"] = json!([{
            "fact": "scan",
            "argument": Some(excluded).filter(|paths| !paths.is_empty()),
            "value": "",
            "scan": { "class": class, "end": "complete", "lines": 0, "count": 0, "left_out": [] },
        }]);
        line
    }

    /// The same line, whose scan also left out this mount and `more` others.
    fn beside(line: &(Event, bool), mount: &str, more: u64) -> (Event, bool) {
        let (mut line, failed) = line.clone();
        let scan = &mut line.outputs["results"][0]["scan"];
        scan["left_out"] = json!([mount]);
        if more > 0 {
            scan["left_out_more"] = json!(more);
        }
        (line, failed)
    }

    /// What the gateway does with a check line of the machine and its `read_failed`: the marks, then the
    /// fold. Gives the `plan_id`, the `item` and the `since` of each mark.
    fn checked(
        memory: &mut Declines,
        host: &str,
        (mut line, read_failed): (Event, bool),
    ) -> Vec<(String, Value, String)> {
        memory.add_marks(&mut line, host, read_failed);
        memory.event(&line, &Library::built_in().unwrap());
        let marks = line.outputs.get("not_changed_by_seawall").cloned();
        let text = |v: &Value| v.as_str().unwrap().to_owned();
        marks
            .iter()
            .flat_map(|marks| marks.as_array().unwrap())
            .map(|m| (text(&m["plan_id"]), m["item"].clone(), text(&m["since"])))
            .collect()
    }

    /// A memory with these lines, taken once as events and once as the lines of a record.
    fn memory(lines: &[Event]) -> Declines {
        let library = Library::built_in().unwrap();
        let (mut live, mut read) = (Declines::default(), Declines::default());
        for line in lines {
            live.event(line, &library);
            let text = line.to_line(1, "p");
            read.line(&serde_json::from_str(&text).unwrap(), &library);
        }
        assert_eq!(live, read);
        live
    }

    /// One row for each check line that must give no mark, or the marks that it gives.
    #[test]
    fn a_mark_needs_a_line_that_shows_the_finding_gone() {
        let login = block("p0000000000000001", None);
        let guest = block("p0000000000000002", Some("guest"));
        let declined = [
            plan_line(Kind::Decline, "fix_decline", &login),
            plan_line(Kind::Decline, "fix_decline", &guest),
        ];
        let other = block("p0000000000000003", Some("pi"));
        let applied = |block| {
            let mut lines = declined.to_vec();
            lines.push(plan_line(Kind::Intent, "apply", block));
            lines
        };
        const FILE: &str = "/srv/data/a/f";
        let mut file = plan_line(Kind::Decline, "fix_decline", &guest);
        file.outputs["argument"] = json!(FILE);
        let file = vec![file];
        let scan = |state, items: &[&str], class, excluded| {
            let line = check_line(ACCOUNT, state, T1, items);
            (scanned(line, class, excluded), false)
        };
        let whole = scan(Clean, &[], "log_file", "");
        // A decline line of a shorter form gives no text and no error.
        let mut short = declined.to_vec();
        short[0].outputs.as_object_mut().unwrap().remove("block");
        let line =
            |check, state, items: &[&str], failed| (check_line(check, state, T1, items), failed);
        use State::{CheckFailed, Clean, Finding, NotChecked};
        let host_a = host("A");
        let gone = [LOGIN];
        for (name, lines, host_key, line, marked) in [
            (
                "clean",
                declined.to_vec(),
                &host_a,
                line(LOGIN, Clean, &[], false),
                &gone[..],
            ),
            (
                "a failed check",
                declined.to_vec(),
                &host_a,
                line(LOGIN, CheckFailed, &[], false),
                &[],
            ),
            (
                "no check",
                declined.to_vec(),
                &host_a,
                line(LOGIN, NotChecked, &[], false),
                &[],
            ),
            (
                "another machine",
                declined.to_vec(),
                &host("B"),
                line(LOGIN, Clean, &[], false),
                &[],
            ),
            // The argument of the plan is null, and the item has the name of the fact.
            (
                "the item without words",
                declined.to_vec(),
                &host_a,
                line(LOGIN, Finding, &["ssh_password_login"], false),
                &[],
            ),
            (
                "the item is there",
                declined.to_vec(),
                &host_a,
                line(ACCOUNT, Finding, &["guest"], false),
                &[],
            ),
            (
                "another item is there",
                declined.to_vec(),
                &host_a,
                line(ACCOUNT, Finding, &["pi"], false),
                &["guest"],
            ),
            (
                "a broken read",
                declined.to_vec(),
                &host_a,
                line(ACCOUNT, Finding, &["pi"], true),
                &[],
            ),
            (
                "applied later",
                applied(&login),
                &host_a,
                line(LOGIN, Clean, &[], false),
                &[],
            ),
            (
                "another account applied",
                applied(&other),
                &host_a,
                line(ACCOUNT, Clean, &[], false),
                &["guest"],
            ),
            (
                "a short line",
                short,
                &host_a,
                line(LOGIN, Clean, &[], false),
                &[],
            ),
            (
                "a scan that left out the folder of the file",
                file.clone(),
                &host_a,
                scan(Clean, &[], "log_file", "/mnt/b /srv/data"),
                &[],
            ),
            (
                "a scan that left out the file itself",
                file.clone(),
                &host_a,
                scan(Finding, &["/srv/g"], "log_file", FILE),
                &[],
            ),
            (
                "a scan that left out another folder with the same start",
                file.clone(),
                &host_a,
                scan(Clean, &[], "log_file", "/srv/dat /srv/data/a/f/g"),
                &[FILE],
            ),
            (
                "a scan that did not look into the mount of the file",
                file.clone(),
                &host_a,
                beside(&whole, "/srv/data", 0),
                &[],
            ),
            (
                "a scan that did not look into another mount",
                file.clone(),
                &host_a,
                beside(&whole, "/srv/dat", 0),
                &[FILE],
            ),
            (
                "a scan that does not name every mount",
                file.clone(),
                &host_a,
                beside(&whole, "/srv/dat", 1),
                &[],
            ),
            (
                "a scan of the home folders that left out nothing",
                file.clone(),
                &host_a,
                scan(Clean, &[], "home_file", ""),
                &[FILE],
            ),
            // The path can be the link to the home folder that holds the file.
            (
                "a scan of the home folders that left out a path",
                file,
                &host_a,
                scan(Clean, &[], "home_file", "/home/x"),
                &[],
            ),
        ] {
            let mut memory = memory(&lines);
            let marks = checked(&mut memory, host_key, line);
            assert_eq!(marks.len(), marked.len(), "{name}: {marks:?}");
            for ((id, item, since), marked) in marks.iter().zip(marked) {
                let (block, want) = if *marked == LOGIN {
                    (&login, Value::Null)
                } else {
                    (&guest, json!(marked))
                };
                assert_eq!((id, item), (&block.plan_id, &want), "{name}");
                assert_eq!(since, T1, "{name}");
            }
        }
    }

    #[test]
    fn the_time_stays_that_of_the_first_line_until_the_finding_is_back() {
        let login = block("p0000000000000001", None);
        let mut memory = memory(&[plan_line(Kind::Decline, "fix_decline", &login)]);
        let clean = |time| (check_line(LOGIN, State::Clean, time, &[]), false);
        let since = |marks: Vec<(String, Value, String)>| marks[0].2.clone();
        assert_eq!(since(checked(&mut memory, &host("A"), clean(T1))), T1);
        // A check that failed shows nothing and changes nothing.
        let failed = check_line(LOGIN, State::CheckFailed, T1, &[]);
        checked(&mut memory, &host("A"), (failed, false));
        assert_eq!(since(checked(&mut memory, &host("A"), clean(T2))), T1);
        let back = check_line(LOGIN, State::Finding, T2, &["ssh_password_login"]);
        checked(&mut memory, &host("A"), (back, false));
        assert_eq!(since(checked(&mut memory, &host("A"), clean(T2))), T2);
    }

    #[test]
    fn a_line_has_at_most_20_marks_and_the_number_of_the_others() {
        let guest = block("p0000000000000002", Some("guest"));
        let accounts: Vec<Event> = (0..MAX_MARKS + 3)
            .map(|n| {
                let mut line = plan_line(Kind::Decline, "fix_decline", &guest);
                line.outputs["argument"] = json!(format!("user{n}"));
                line
            })
            .collect();
        let mut line = check_line(ACCOUNT, State::Clean, T1, &[]);
        memory(&accounts).add_marks(&mut line, &host("A"), false);
        let marks = line.outputs["not_changed_by_seawall"].as_array().unwrap();
        assert_eq!(marks.len(), MAX_MARKS);
        assert_eq!(line.outputs["not_changed_by_seawall_more"], 3);
    }

    #[test]
    fn a_finding_was_declined_before_by_another_plan_of_the_same_machine() {
        let login = block("p0000000000000001", None);
        let later = block("p0000000000000009", None);
        let mut lines = vec![plan_line(Kind::Decline, "fix_decline", &login)];
        let declined = memory(&lines);
        // An apply that began can have changed nothing.
        let applied = block("p0000000000000005", None);
        lines.push(plan_line(Kind::Intent, "apply", &applied));
        for memory in [&declined, &memory(&lines)] {
            assert_eq!(
                memory.before(&later),
                json!({ "plan_id": login.plan_id, "at": T0, "by": "alice", "reason": "ours" })
            );
        }
        let mut moved = later;
        moved.host_key = host("B");
        for block in [login, moved] {
            assert_eq!(declined.before(&block), Value::Null);
        }
    }
}
