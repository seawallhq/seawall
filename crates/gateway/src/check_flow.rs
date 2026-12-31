//! The gateway operation `check`: it runs the checks of the built-in library against a target
//! that passed the gate, through `read.rs`, and gives one record line for each check that the
//! target's distribution has. A target on which none of the checks that name exact releases runs
//! also gets the target line, before its check lines, so a check that runs on every release never
//! makes it look checked.
//!
//! The library is built into the gateway, as the helper is: `main.rs` loads
//! `checks::Library::built_in()` once at start. A run of `check` gives the reads of a target
//! to one batch (`batch_reads`, then `read::inspect_batch` in `main.rs`) and evaluates the
//! checks of the target's profile from the batch's results (`run_batch`). Each check line then
//! carries the profile, or `requirement` for a required check outside it. A run of `retest` takes
//! the same way for the checks that `retest_checks` picks for a target, whatever its profile, and
//! its lines carry no profile. `fix_plan` reads one fact per call through `run`: it reads
//! `os_release` first, then each read of the checks once, in check-id order and read order. Both
//! evaluate the checks with `Check::evaluate`, a required check before the checks that require it.
//! `run` takes the read as a function, so the unit tests give it a fake read with no SSH. After a
//! read ends as `unreachable`, `auth_refused` or `host_key_mismatch`, `run` connects to the target
//! no more: each remaining read fails with the cut-off reason. So an unreachable target costs one
//! timeout, and a refused sign-in is not repeated. When `os_release` gives no distribution, `run`
//! tries no read of a check either, because no check can be evaluated.

use std::collections::{BTreeMap, BTreeSet};

use checks::{
    Check, Class, Context, Fact, FindingItem, Library, ReadKey, ReadOutcome, RequirementState,
    State,
};
use serde_json::{Value, json};

use gateway::read::ReadError;
use gateway::run_line::REQUIREMENT_PROFILE;
use protocol::facts::ScanClass;
use protocol::release::release_of;

use crate::fix_flow::sha256_hex;

/// A read that gave no value: the reason of `read.rs` and its text.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Failure {
    reason: &'static str,
    detail: String,
}

impl Failure {
    /// The outcome that the library evaluates: `deadline` for a read whose deadline passed,
    /// `helper_too_old` for a fact or an id that the helper does not know, `cannot_tell` for a line
    /// that the helper cannot read a value from, and `read_failed` for every other failure.
    fn outcome(&self) -> ReadOutcome {
        let reason = match self.reason {
            "deadline" | "helper_too_old" | "cannot_tell" => self.reason,
            _ => "read_failed",
        };
        ReadOutcome::Failed {
            reason: reason.to_string(),
            detail: self.detail.clone(),
        }
    }
}

/// The reason of the target line: no check of the run that names exact releases lists the target's
/// distribution, so the target is `not_checked`.
pub const NO_CHECKS_FOR_DISTRIBUTION: &str = "no_checks_for_distribution";

/// One record line of a target: the line of one check, or the target line
/// ([`gets_target_line`]).
#[derive(Debug, PartialEq)]
pub struct Line {
    /// The id of the check, or `None` for the target line.
    pub check: Option<String>,
    /// `finding`, `clean`, `check_failed` or `not_checked`.
    pub state: &'static str,
    /// The reason of `check_failed` and `not_checked`, or `None`.
    pub reason: Option<String>,
    /// The items of a finding, empty for any other state.
    pub items: Vec<FindingItem>,
    /// Whether the finding can lack an item, because a value could not be used
    /// ([`checks::library::Evaluation::read_failed`]).
    pub read_failed: bool,
    /// The `outputs` of the record line.
    pub outputs: Value,
    /// The reads that the line used: `os_release` first, then the check's own reads. The
    /// caller of a batch run puts the `seq` of their read lines in `outputs.reads`.
    pub reads: Vec<ReadKey>,
}

impl Line {
    /// The value of `os_release` that the line used, `None` when the read failed.
    pub fn os_release(&self) -> Option<&str> {
        self.outputs.get("os_release")?.as_str()
    }

    /// The entry of the response's `lines` for this line on the target, with the fingerprint
    /// of its record line. The target line has no items and no results.
    pub fn entry(&self, target: &str, fingerprint: &str) -> Value {
        let list = |key: &str| self.outputs.get(key).cloned().unwrap_or_else(|| json!([]));
        json!({
            "target": target,
            "check": self.check,
            "state": self.state,
            "reason": self.reason,
            "items": list("items"),
            "results": list("results"),
            "fingerprint": fingerprint,
        })
    }
}

/// The name of a class, as an area file writes it.
fn class_name(class: Class) -> &'static str {
    match class {
        Class::Reversible => "reversible",
        Class::HumanOnly => "human-only",
    }
}

/// The argument of a read as the helper takes it: its words joined by one space, or `None`.
fn argument(key: &ReadKey) -> Option<String> {
    (!key.words.is_empty()).then(|| key.words.join(" "))
}

/// The reads of one target, each once, with the cut-off after a read that cut the target off.
struct Reader<R> {
    read: R,
    /// The failure that every further read gives, after a read that cut the target off.
    cut: Option<Failure>,
    values: BTreeMap<ReadKey, Result<String, Failure>>,
}

impl<R> Reader<R>
where
    R: FnMut(&str, Option<&str>) -> Result<String, ReadError>,
{
    /// Reads the key, unless it was read before, or gives the cut-off failure when an earlier
    /// read cut the target off.
    fn read(&mut self, key: &ReadKey) {
        if self.values.contains_key(key) {
            return;
        }
        let value = match &self.cut {
            Some(cut) => Err(cut.clone()),
            None => {
                let argument = argument(key);
                (self.read)(key.fact.name(), argument.as_deref()).map_err(|e| {
                    let cut = match e {
                        ReadError::Unreachable(_) | ReadError::NoAnswer(_) => {
                            Some("not tried after an unreachable read")
                        }
                        ReadError::AuthRefused(_) => Some("not tried after a refused sign-in"),
                        ReadError::HostKeyMismatch { .. } => {
                            Some("not tried after a host key mismatch")
                        }
                        _ => None,
                    };
                    if let Some(detail) = cut {
                        self.cut = Some(Failure {
                            reason: e.reason(),
                            detail: detail.into(),
                        });
                    }
                    Failure {
                        reason: e.reason(),
                        detail: e.detail(),
                    }
                })
            }
        };
        self.values.insert(key.clone(), value);
    }
}

/// The given checks and every check that they require, a required check before the checks that
/// require it, and in id order otherwise.
fn requirement_order<'a>(library: &'a Library, checks: &[&'a Check]) -> Vec<&'a Check> {
    fn visit<'a>(
        library: &'a Library,
        check: &'a Check,
        seen: &mut BTreeSet<String>,
        order: &mut Vec<&'a Check>,
    ) {
        if !seen.insert(check.id().to_string()) {
            return;
        }
        let mut required: Vec<&String> = check.requires().iter().collect();
        required.sort();
        for id in required {
            // The library refuses a `requires` that names no check, and a cycle.
            if let Some(required) = library.check(id) {
                visit(library, required, seen, order);
            }
        }
        order.push(check);
    }
    let mut given: Vec<&'a Check> = checks.to_vec();
    given.sort_by(|a, b| a.id().cmp(b.id()));
    let mut seen = BTreeSet::new();
    let mut order = Vec::new();
    for check in given {
        visit(library, check, &mut seen, &mut order);
    }
    order
}

/// The checks that `retest` runs on one target, in id order: every check with
/// `retest = "always"`, and each check whose id is in `ids`, the target's pairs that
/// `retest.rs` picks from the record.
pub fn retest_checks<'a>(library: &'a Library, ids: &BTreeSet<String>) -> Vec<&'a Check> {
    // The library refuses a check outside `strict`, so this profile holds every check.
    library
        .profile("strict")
        .unwrap_or_default()
        .into_iter()
        .filter(|check| check.retest() == "always" || ids.contains(check.id()))
        .collect()
}

/// The key of the read of `os_release`, which every run reads first.
fn os_release_key() -> ReadKey {
    ReadKey {
        fact: Fact::OsRelease,
        words: Vec::new(),
    }
}

/// The distinct reads of these checks, in check-id order and read order, with the `scan` last. A slow
/// scan then costs no other read its time.
fn reads_in_order<'a>(checks: impl IntoIterator<Item = &'a Check>) -> Vec<ReadKey> {
    let mut by_id: Vec<&Check> = checks.into_iter().collect();
    by_id.sort_by(|a, b| a.id().cmp(b.id()));
    let mut reads: Vec<ReadKey> = Vec::new();
    for key in by_id.iter().flat_map(|check| check.needed_reads()) {
        if !reads.contains(&key) {
            reads.push(key);
        }
    }
    reads.sort_by_key(|key| key.fact == Fact::Scan);
    reads
}

/// The read of a target for the read of a check: a `scan` gets the excluded paths of the target. A
/// check cannot name such a path, so a run has one scan of a target at most.
fn with_excluded(key: &ReadKey, exclude: &[String]) -> ReadKey {
    let words = match key.fact {
        Fact::Scan => exclude.to_vec(),
        _ => key.words.clone(),
    };
    ReadKey { words, ..*key }
}

/// The reads of one batch for these checks and every check that they require: `os_release`
/// first, then each distinct read in the order of [`reads_in_order`], each once. `exclude` holds the
/// paths that the `scan` of the target leaves out. The batch reads
/// them all before the distribution is known, so it also holds the reads of the checks of another
/// distribution.
pub fn batch_reads(library: &Library, checks: &[&Check], exclude: &[String]) -> Vec<ReadKey> {
    let order = requirement_order(library, checks);
    let mut reads = vec![os_release_key()];
    for key in reads_in_order(order) {
        if key != reads[0] {
            reads.push(with_excluded(&key, exclude));
        }
    }
    reads
}

/// Runs the checks on one target that passed the gate, with every check that they require. It
/// reads `os_release` first, then each read of the checks that the target's distribution has,
/// once, with the `scan` last and without the paths of `exclude`. When `os_release` gives no
/// distribution, it makes no further read. It gives the target
/// line when the target gets one ([`gets_target_line`]), then one line for each check that is not
/// `skipped`, in evaluation order. The lines have no `profile`. `today` is the day of the run in
/// UTC, `YYYY-MM-DD`.
pub fn run<R>(
    library: &Library,
    checks: &[&Check],
    exclude: &[String],
    read: R,
    today: &str,
) -> Vec<Line>
where
    R: FnMut(&str, Option<&str>) -> Result<String, ReadError>,
{
    let order = requirement_order(library, checks);
    let mut reader = Reader {
        read,
        cut: None,
        values: BTreeMap::new(),
    };
    let os_release_key = os_release_key();
    reader.read(&os_release_key);
    let os_release = &reader.values[&os_release_key];
    let distribution = distribution(os_release);
    if distribution.is_none() && reader.cut.is_none() {
        reader.cut = Some(Failure {
            // A value of the wrong form is a failure of the helper.
            reason: os_release
                .as_ref()
                .err()
                .map_or("helper_failed", |f| f.reason),
            detail: "not tried without a distribution".into(),
        });
    }
    // A check of another distribution writes no line, so its reads are not needed.
    let runs = |check: &&Check| distribution.as_ref().is_none_or(|d| check.runs_on(d));
    for key in reads_in_order(order.iter().copied().filter(runs)) {
        reader.read(&with_excluded(&key, exclude));
    }
    evaluate(library, order, &reader.values, None, today)
}

/// Runs the checks on one target from the results of one batch: `reads` as [`batch_reads`] gives
/// them, and one result per read, in the same order. With a profile, each line's `outputs` holds
/// `profile`: the given profile, or `requirement` for a check that is outside `checks` and runs
/// because a check of `checks` requires it. Without one, as in a re-test, the lines have none.
/// `today` is the day of the run in UTC, `YYYY-MM-DD`.
pub fn run_batch(
    library: &Library,
    checks: &[&Check],
    profile: Option<&str>,
    reads: &[ReadKey],
    results: Vec<Result<String, ReadError>>,
    today: &str,
) -> Vec<Line> {
    let order = requirement_order(library, checks);
    let values: BTreeMap<ReadKey, Result<String, Failure>> = reads
        .iter()
        .cloned()
        .zip(results.into_iter().map(|result| {
            result.map_err(|e| Failure {
                reason: e.reason(),
                detail: e.detail(),
            })
        }))
        .collect();
    let given: BTreeSet<&str> = checks.iter().map(|c| c.id()).collect();
    evaluate(
        library,
        order,
        &values,
        profile.map(|name| (name, &given)),
        today,
    )
}

/// Whether a run of these checks gives the target line on this distribution: no check of the run
/// that names exact releases runs there. A run with no such check gives it only when no check has a
/// line. Without a known distribution, every check has a `check_failed` line and the target gets no
/// target line.
fn gets_target_line(order: &[&Check], distribution: Option<&str>) -> bool {
    let Some(distribution) = distribution else {
        return order.is_empty();
    };
    let any_exact = order.iter().any(|c| c.names_exact_releases());
    !order
        .iter()
        .any(|c| c.names_exact_releases() == any_exact && c.runs_on(distribution))
}

/// Whether the lines of one target of a run are those that [`run_batch`] gives for these checks on
/// this distribution, or on a target with no known distribution: `written` holds the ids of its
/// check lines, and `target_line` is whether it has the target line. An id that the library does
/// not expect gives false too: another version of the library wrote the lines, so nothing shows
/// that they are all there.
pub fn has_every_line(
    library: &Library,
    checks: &[&Check],
    distribution: Option<&str>,
    written: &BTreeSet<&str>,
    target_line: bool,
) -> bool {
    let order = requirement_order(library, checks);
    let expected: BTreeSet<&str> = order
        .iter()
        // Without a distribution, every check has a `check_failed` line.
        .filter(|c| distribution.is_none_or(|d| c.runs_on(d)))
        .map(|c| c.id())
        .collect();
    expected == *written && target_line == gets_target_line(&order, distribution)
}

/// The distribution of a target from its `os_release` read, as the checks name it
/// ([`release_of`]): `None` for a failed read and for a value that `os_release` cannot print.
fn distribution(os_release: &Result<String, Failure>) -> Option<String> {
    os_release
        .as_ref()
        .ok()
        .filter(|v| Fact::OsRelease.can_print(v))
        .map(|v| release_of(v).to_string())
}

/// The largest value that a record line holds whole.
pub const WHOLE_VALUE_BYTES: usize = 16 * 1024;

/// Adds the value of a read to its entry in a record line: `value`, or for a value over 16 KiB
/// `value_head` (its first 16 KiB, cut at a character boundary), `bytes` and `sha256`.
pub fn add_value(entry: &mut Value, value: &str) {
    if value.len() <= WHOLE_VALUE_BYTES {
        entry["value"] = json!(value);
    } else {
        entry["value_head"] = json!(value[..value.floor_char_boundary(WHOLE_VALUE_BYTES)]);
        entry["bytes"] = json!(value.len());
        entry["sha256"] = json!(sha256_hex(value.as_bytes()));
    }
}

/// What a value of `scan` says of the class of a check: `class`, `end` (`complete`, or the reason why
/// the scan ended early), the printed `lines` and the `count` of all lines, and for `setuid` the
/// `unknown` lines or for `unowned` the `unresolved` ones. `left_out` has the mounts that the scan did not
/// look into, and `left_out_more` the number of those that it does not name. A line of the record holds
/// only the start of a long value, so the value alone does not show them.
fn scan_summary(value: &str, class: &str) -> Option<Value> {
    let scan = ScanClass::read(value, class)?;
    let mut summary = json!({
        "class": class,
        "end": scan.end,
        "lines": scan.lines.len(),
        "count": scan.count,
        "left_out": scan.left_out,
    });
    for (name, number) in [
        ("unknown", scan.not_compared),
        ("unresolved", scan.unresolved),
        (
            "left_out_more",
            Some(scan.left_out_more).filter(|more| *more > 0),
        ),
    ] {
        if let Some(number) = number {
            summary[name] = json!(number);
        }
    }
    Some(summary)
}

/// Evaluates the checks in this order from the read values, whose keys are the reads as the target
/// got them ([`with_excluded`]). `profile` is the profile of the run
/// and the ids of its checks, or `None` for lines with no `profile`. The target line comes first, so
/// a run that ends between two lines never leaves a `clean` line alone on a target that was not
/// checked. When checks of the whole library do not run on the distribution, each line has their
/// number as `checks_without_rule`, whatever the profile is.
fn evaluate(
    library: &Library,
    order: Vec<&Check>,
    values: &BTreeMap<ReadKey, Result<String, Failure>>,
    profile: Option<(&str, &BTreeSet<&str>)>,
    today: &str,
) -> Vec<Line> {
    let os_release_key = os_release_key();
    let os_release = values.get(&os_release_key).cloned().unwrap_or_else(|| {
        Err(Failure {
            reason: "read_failed",
            detail: "os_release was not read".into(),
        })
    });
    // A value that os_release cannot print is no distribution: every check is check_failed.
    let distribution = distribution(&os_release);
    let without_rule = distribution
        .as_deref()
        .map_or(0, |d| library.without_rule(d));
    // The reads of the checks name no excluded path.
    let scan = values.keys().find(|key| key.fact == Fact::Scan);
    let exclude = scan.map_or(&[][..], |key| &key.words);
    let outcomes: BTreeMap<ReadKey, ReadOutcome> = values
        .iter()
        .map(|(key, value)| {
            let outcome = match value {
                Ok(v) => ReadOutcome::Complete(v.clone()),
                Err(failure) => failure.outcome(),
            };
            (with_excluded(key, &[]), outcome)
        })
        .collect();

    let mut requirements: BTreeMap<String, RequirementState> = BTreeMap::new();
    let mut lines = Vec::new();
    if gets_target_line(&order, distribution.as_deref()) {
        // The target must not count as clean, also when a check line of it is clean.
        let mut outputs = json!({
            "check": null,
            "checks": 0,
            "reason": NO_CHECKS_FOR_DISTRIBUTION,
            "os_release": os_release.as_ref().ok(),
        });
        if let Some((name, _)) = profile {
            outputs["profile"] = json!(name);
        }
        add_without_rule(&mut outputs, without_rule);
        lines.push(Line {
            check: None,
            state: State::NotChecked.as_str(),
            reason: Some(NO_CHECKS_FOR_DISTRIBUTION.to_string()),
            items: Vec::new(),
            read_failed: false,
            outputs,
            reads: vec![os_release_key.clone()],
        });
    }
    for check in order {
        let evaluation = check.evaluate(&Context {
            distribution: distribution.as_deref(),
            reads: &outcomes,
            requirements: &requirements,
            today,
            advisories: None,
        });
        let requirement = match evaluation.state {
            State::Clean => RequirementState::Clean,
            state => RequirementState::NotClean {
                state,
                reason: evaluation.reason.clone(),
            },
        };
        requirements.insert(check.id().to_string(), requirement);
        let state = match evaluation.state {
            State::Skipped => continue,
            state => state.as_str(),
        };
        let needed = check.needed_reads();
        let needed: Vec<ReadKey> = needed.iter().map(|k| with_excluded(k, exclude)).collect();
        let results: Vec<Value> = needed
            .iter()
            .map(|key| {
                let mut result = json!({ "fact": key.fact.name(), "argument": argument(key) });
                match values.get(key) {
                    Some(Ok(value)) => {
                        add_value(&mut result, value);
                        if key.fact == Fact::Scan
                            && let Some(class) = check.scan_class()
                            && let Some(summary) = scan_summary(value, class)
                        {
                            result["scan"] = summary;
                        }
                    }
                    Some(Err(failure)) => {
                        result["value"] = Value::Null;
                        result["read_reason"] = json!(failure.reason);
                        result["detail"] = json!(failure.detail);
                    }
                    None => result["value"] = Value::Null,
                }
                result
            })
            .collect();
        let items: Vec<Value> = evaluation
            .items
            .iter()
            .map(|i| json!({ "key": i.key, "fields": i.fields }))
            .collect();
        let mut outputs = json!({
            "check": check.id(),
            "class": class_name(check.class()),
            "reason": evaluation.reason,
            "items": items,
            "results": results,
        });
        if let Some(requirement) = &evaluation.requirement {
            outputs["requirement"] = json!(requirement);
        }
        if let Some((name, given)) = profile {
            let mark = if given.contains(check.id()) {
                name
            } else {
                REQUIREMENT_PROFILE
            };
            outputs["profile"] = json!(mark);
        }
        add_os_release(&mut outputs, &os_release);
        add_without_rule(&mut outputs, without_rule);
        let mut reads = vec![os_release_key.clone()];
        reads.extend(needed.into_iter().filter(|key| *key != os_release_key));
        lines.push(Line {
            check: Some(check.id().to_string()),
            state,
            reason: evaluation.reason,
            items: evaluation.items,
            read_failed: evaluation.read_failed,
            outputs,
            reads,
        });
    }
    lines
}

/// A new run id: `r` and 16 lower-case hex digits from 8 bytes of `/dev/urandom`.
pub fn new_run_id() -> std::io::Result<String> {
    use std::io::Read;
    let mut bytes = [0u8; 8];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(run_id_from(bytes))
}

fn run_id_from(bytes: [u8; 8]) -> String {
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("r{hex}")
}

/// Adds the value of `os_release` to the outputs of a line, or `null` with the reason and the text
/// of its failed read.
fn add_os_release(outputs: &mut Value, os_release: &Result<String, Failure>) {
    match os_release {
        Ok(value) => outputs["os_release"] = json!(value),
        Err(failure) => {
            outputs["os_release"] = Value::Null;
            outputs["os_release_reason"] = json!(failure.reason);
            outputs["os_release_detail"] = json!(failure.detail);
        }
    }
}

/// Adds the number of checks of the library that have no rule for the release of the target, when
/// there is one. The record keeps the number, because a later library would give another one.
fn add_without_rule(outputs: &mut Value, number: usize) {
    if number > 0 {
        outputs["checks_without_rule"] = json!(number);
    }
}

/// Whether the argument of a `fix_plan` fits the check: the key that an item of its finding can
/// have, such as the words of one of its reads, a keyword of `sshd_match_keywords` or a service of
/// `active_units`, or `None` for the item of a read that takes no argument.
pub fn fits(check: &Check, argument: Option<&str>) -> bool {
    check.can_have_item(argument)
}

/// The keys that the items of an argument of a `fix_plan` can have: the argument itself, or for `None`
/// the fact names of the reads of the check that take no argument.
pub fn item_keys(check: &Check, argument: Option<&str>) -> Vec<String> {
    match argument {
        Some(argument) => vec![argument.to_owned()],
        None => check
            .needed_reads()
            .iter()
            .filter(|key| key.words.is_empty())
            .map(|key| key.fact.name().to_owned())
            .collect(),
    }
}

/// The items of a finding line for the argument of a `fix_plan`: every item with one of its
/// [`item_keys`]. Two services on one port give two items with one key. Empty when the line is
/// not a finding or has no such item.
pub fn finding_items<'a>(
    check: &Check,
    line: &'a Line,
    argument: Option<&str>,
) -> Vec<&'a FindingItem> {
    if line.state != State::Finding.as_str() {
        return Vec::new();
    }
    let keys = item_keys(check, argument);
    line.items
        .iter()
        .filter(|item| keys.contains(&item.key))
        .collect()
}

/// The most items that an advice names.
const ADVICE_ITEMS: usize = 20;

/// The advice of a finding that gets no plan: `<item key> <item fields>: <advice of the check>`,
/// with `; ` between two items. After `ADVICE_ITEMS` items it says `and <n> more`.
pub fn advice(check: &Check, items: &[&FindingItem]) -> String {
    let mut heads: Vec<String> = items
        .iter()
        .take(ADVICE_ITEMS)
        .map(|item| {
            let mut head = item.key.clone();
            for field in &item.fields {
                head.push(' ');
                head.push_str(field);
            }
            head
        })
        .collect();
    if items.len() > ADVICE_ITEMS {
        heads.push(format!("and {} more", items.len() - ADVICE_ITEMS));
    }
    format!("{}: {}", heads.join("; "), check.advice())
}

#[cfg(test)]
pub(crate) mod tests {
    use protocol::facts::{MAX_CLASS_LINES, MAX_LEFT_OUT, MAX_LEFT_OUT_BYTES, SCAN_CLASSES};

    use super::*;

    use std::collections::HashMap;

    fn library() -> Library {
        Library::built_in().unwrap()
    }

    /// A fake read from a table of commands, which keeps the commands it was given. A command
    /// that the table does not hold gives `cannot_read`.
    struct Fake {
        replies: HashMap<String, Result<String, ReadError>>,
        calls: Vec<String>,
    }

    impl Fake {
        fn new(replies: &[(&str, Result<&str, ReadError>)]) -> Fake {
            Fake {
                replies: replies
                    .iter()
                    .map(|(c, r)| ((*c).to_string(), r.clone().map(str::to_owned)))
                    .collect(),
                calls: Vec::new(),
            }
        }

        fn read(&mut self, fact: &str, argument: Option<&str>) -> Result<String, ReadError> {
            let command = match argument {
                Some(a) => format!("{fact} {a}"),
                None => fact.to_string(),
            };
            self.calls.push(command.clone());
            self.replies
                .get(&command)
                .cloned()
                .unwrap_or_else(|| Err(ReadError::CannotRead("no such fact".into())))
        }
    }

    const TODAY: &str = "2026-12-22";

    /// Runs the checks of these ids of the library with the fake read.
    fn run_ids(library: &Library, ids: &[&str], fake: &mut Fake) -> Vec<Line> {
        run_ids_on(library, ids, fake, TODAY)
    }

    /// As [`run_ids`], on this day.
    fn run_ids_on(library: &Library, ids: &[&str], fake: &mut Fake, today: &str) -> Vec<Line> {
        let checks: Vec<&Check> = ids.iter().map(|id| library.check(id).unwrap()).collect();
        let read = |f: &str, a: Option<&str>| fake.read(f, a);
        run(library, &checks, &[], read, today)
    }

    /// The checks that name exact releases and read no `sshd` fact, no fact of the account and login
    /// files and no key of a configuration file, in id order.
    const ALL: [&str; 11] = [
        "default-account-unlocked",
        "firewall-default-drop",
        "firewall-loopback-only-local",
        "firewall-one-manager",
        "firewall-open-ports-ruled",
        "firewall-seawall-tables-loaded",
        "firewall-ufw-rate-limit",
        "firewall-unexpected-listener",
        "management-port-public",
        "package-below-fixed",
        "ssh-password-login",
    ];

    /// The place of a check in the lines of [`ALL`].
    fn at(id: &str) -> usize {
        ALL.iter().position(|i| *i == id).unwrap()
    }

    #[test]
    fn a_line_holds_each_read() {
        let library = library();
        let mut fake = Fake::new(&[
            ("ssh_password_login", Ok("enabled")),
            ("os_release", Ok("debian 13")),
            ("package_version libde265-0", Ok("1.1.3-0+deb13u1")),
        ]);
        let lines = run_ids(
            &library,
            &["ssh-password-login", "package-below-fixed"],
            &mut fake,
        );
        assert_eq!(lines.len(), 2);
        let package = &lines[0];
        assert_eq!(package.check.as_deref(), Some("package-below-fixed"));
        assert_eq!(package.state, "clean");
        assert_eq!(package.outputs["class"], "human-only");
        assert_eq!(package.outputs["os_release"], "debian 13");
        assert!(package.outputs.get("os_release_reason").is_none());
        assert_eq!(
            package.outputs["results"],
            json!([{"fact": "package_version", "argument": "libde265-0", "value": "1.1.3-0+deb13u1"}])
        );
        let ssh = &lines[1];
        assert_eq!(ssh.state, "finding");
        assert_eq!(ssh.reason, None);
        assert_eq!(
            ssh.items,
            [FindingItem {
                key: "ssh_password_login".into(),
                fields: vec!["enabled".into()],
            }]
        );
        assert_eq!(
            ssh.outputs,
            json!({
                "check": "ssh-password-login",
                "class": "reversible",
                "reason": null,
                "items": [{"key": "ssh_password_login", "fields": ["enabled"]}],
                "results": [
                    {"fact": "ssh_password_login", "argument": null, "value": "enabled"}
                ],
                "os_release": "debian 13",
            })
        );
        assert_eq!(
            ssh.entry("web-1", "fp"),
            json!({
                "target": "web-1",
                "check": "ssh-password-login",
                "state": "finding",
                "reason": null,
                "items": [{"key": "ssh_password_login", "fields": ["enabled"]}],
                "results": [
                    {"fact": "ssh_password_login", "argument": null, "value": "enabled"}
                ],
                "fingerprint": "fp",
            })
        );
        drop(lines);
        assert_eq!(
            fake.calls,
            [
                "os_release",
                "package_version libde265-0",
                "ssh_password_login"
            ]
        );
    }

    #[test]
    fn os_release_is_read_once_and_first() {
        let library = library();
        let mut fake = Fake::new(&[("os_release", Ok("ubuntu 24.04"))]);
        let lines = run_ids(&library, &ALL, &mut fake);
        assert_eq!(lines.len(), ALL.len());
        let mut expected = vec!["os_release".to_string()];
        for account in checks::ACCOUNTS {
            expected.push(format!("account_state {account}"));
        }
        expected.extend(
            [
                "firewall_input",
                "listening_ports",
                "seawall_tables",
                "listening 8080",
                "package_version libde265-0",
                "ssh_password_login",
            ]
            .map(String::from),
        );
        assert_eq!(fake.calls, expected);
    }

    #[test]
    fn a_failed_read_gives_read_failed_with_its_reason_and_detail() {
        let library = library();
        let mut fake = Fake::new(&[
            ("os_release", Ok("debian 13")),
            ("account_state guest", Ok("unlocked")),
        ]);
        let lines = run_ids(
            &library,
            &["default-account-unlocked", "ssh-password-login"],
            &mut fake,
        );
        // guest is a finding, and the other accounts are unread: a finding wins.
        let accounts = &lines[0];
        assert_eq!(accounts.state, "finding");
        assert_eq!(accounts.reason, None);
        assert_eq!(
            accounts.outputs["items"],
            json!([{"key": "guest", "fields": ["unlocked"]}])
        );
        let admin = &accounts.outputs["results"][0];
        assert_eq!(
            *admin,
            json!({
                "fact": "account_state",
                "argument": "admin",
                "value": null,
                "read_reason": "cannot_read",
                "detail": "no such fact",
            })
        );
        let guest = &accounts.outputs["results"][2];
        assert_eq!(guest["value"], "unlocked");
        assert!(guest.get("read_reason").is_none());
        let ssh = &lines[1];
        assert_eq!(ssh.state, "check_failed");
        assert_eq!(ssh.reason.as_deref(), Some("read_failed"));
        assert_eq!(ssh.outputs["reason"], "read_failed");
        assert_eq!(ssh.outputs["results"][0]["read_reason"], "cannot_read");
        assert_eq!(ssh.outputs["results"][0]["detail"], "no such fact");
    }

    #[test]
    fn a_read_with_a_reason_of_its_own_gives_it() {
        let library = library();
        for (error, reason) in [
            (
                ReadError::Deadline("the deadline passed".into()),
                "deadline",
            ),
            (
                ReadError::CannotTell("cannot tell: /root/.bashrc line 12".into()),
                "cannot_tell",
            ),
        ] {
            let detail = error.detail();
            let mut fake = Fake::new(&[
                ("os_release", Ok("debian 13")),
                ("ssh_password_login", Err(error)),
            ]);
            let lines = run_ids(&library, &["ssh-password-login"], &mut fake);
            assert_eq!(lines[0].state, "check_failed");
            assert_eq!(lines[0].reason.as_deref(), Some(reason));
            let result = &lines[0].outputs["results"][0];
            assert_eq!(result["read_reason"], reason);
            assert_eq!(result["detail"], detail);
        }
    }

    #[test]
    fn a_failed_os_release_read_gives_no_distribution() {
        let library = library();
        for os_release in [
            Err(ReadError::CannotRead("no os-release".into())),
            Ok("not a distribution"),
        ] {
            let mut fake = Fake::new(&[
                ("os_release", os_release.clone()),
                ("ssh_password_login", Ok("enabled")),
            ]);
            let lines = run_ids(&library, &ALL, &mut fake);
            assert_eq!(lines.len(), ALL.len());
            for line in &lines {
                assert_eq!(line.state, "check_failed", "{}", line.outputs);
                assert_eq!(line.reason.as_deref(), Some("no_distribution"));
                assert!(line.items.is_empty());
            }
            // No read of a check is tried, and each one says why.
            assert_eq!(fake.calls, ["os_release"]);
            let reason = match &os_release {
                Err(e) => e.reason(),
                Ok(_) => "helper_failed",
            };
            for line in &lines {
                let results = line.outputs["results"].as_array().unwrap();
                assert!(!results.is_empty());
                for result in results {
                    assert_eq!(result["value"], Value::Null);
                    assert_eq!(result["read_reason"], reason);
                    assert_eq!(result["detail"], "not tried without a distribution");
                }
            }
            let ssh = &lines[at("ssh-password-login")].outputs;
            match os_release {
                Err(_) => {
                    assert_eq!(ssh["os_release"], Value::Null);
                    assert_eq!(ssh["os_release_reason"], "cannot_read");
                    assert_eq!(ssh["os_release_detail"], "no os-release");
                }
                Ok(value) => {
                    assert_eq!(ssh["os_release"], value);
                    assert!(ssh.get("os_release_reason").is_none());
                }
            }
        }
    }

    /// The checks of the library that do not list this release, counted from their lists.
    fn not_listed(library: &Library, release: &str) -> usize {
        let every = format!("{} *", release.split_once(' ').unwrap().0);
        let checks = library.profile("strict").unwrap().into_iter();
        checks
            .filter(|c| {
                !c.distributions()
                    .iter()
                    .any(|d| *d == release || *d == every)
            })
            .count()
    }

    #[test]
    fn another_distribution_gives_the_target_line() {
        let library = library();
        let mut fake = Fake::new(&[("os_release", Ok("debian 10"))]);
        let lines = run_ids(&library, &ALL, &mut fake);
        assert_eq!(
            lines,
            [Line {
                check: None,
                state: "not_checked",
                reason: Some("no_checks_for_distribution".to_string()),
                items: Vec::new(),
                read_failed: false,
                outputs: json!({
                    "check": null,
                    "checks": 0,
                    "reason": "no_checks_for_distribution",
                    "os_release": "debian 10",
                    "checks_without_rule": not_listed(&library, "debian 10"),
                }),
                reads: vec![os_release_key()],
            }]
        );
        assert_eq!(
            lines[0].entry("web-1", "fp"),
            json!({
                "target": "web-1",
                "check": null,
                "state": "not_checked",
                "reason": "no_checks_for_distribution",
                "items": [],
                "results": [],
                "fingerprint": "fp",
            })
        );
        drop(lines);
        // The checks of another distribution read nothing.
        assert_eq!(fake.calls, ["os_release"]);
    }

    /// An area file of `ssh` with a check `base` and a check `needs-base` that requires it.
    const REQUIRES: &str = r#"
[defaults]
area = "ssh"
class = "human-only"
distributions = ["debian 13"]
profiles = ["strict"]
exposure = "hardening"

[[check]]
id = "base"
title = "Password login is off"
advice = "Some advice."
read = [{ fact = "ssh_password_login", finding_when = { equals = "enabled" } }]

[[check]]
id = "needs-base"
title = "The port is closed"
advice = "Some advice."
requires = ["base"]
read = [{ fact = "listening", argument = "8080", finding_when = { equals = "non-local firewall=allowed" } }]
"#;

    #[test]
    fn a_required_check_that_is_not_clean_gives_requirement_not_met() {
        let library = Library::parse_area("ssh", REQUIRES).unwrap();
        let mut fake = Fake::new(&[
            ("os_release", Ok("debian 13")),
            ("ssh_password_login", Ok("enabled")),
            ("listening 8080", Ok("non-local firewall=allowed")),
        ]);
        // The required check is outside the given checks: it is read and gets its line too.
        let lines = run_ids(&library, &["needs-base"], &mut fake);
        let checks: Vec<Option<&str>> = lines.iter().map(|l| l.check.as_deref()).collect();
        assert_eq!(checks, [Some("base"), Some("needs-base")]);
        assert_eq!(lines[0].state, "finding");
        assert_eq!(lines[1].state, "not_checked");
        assert_eq!(lines[1].reason.as_deref(), Some("requirement_not_met"));
        assert_eq!(lines[1].outputs["requirement"], "base");
        assert!(lines[0].outputs.get("requirement").is_none());
        drop(lines);
        assert_eq!(
            fake.calls,
            ["os_release", "ssh_password_login", "listening 8080"]
        );

        // A clean required check lets the check run.
        let mut fake = Fake::new(&[
            ("os_release", Ok("debian 13")),
            ("ssh_password_login", Ok("disabled")),
            ("listening 8080", Ok("non-local firewall=allowed")),
        ]);
        let lines = run_ids(&library, &["needs-base", "base"], &mut fake);
        assert_eq!(lines[0].state, "clean");
        assert_eq!(lines[1].state, "finding");
        assert_eq!(lines[1].reason, None);
    }

    /// An area file of `ssh` with an `always` check in `strict` only, between two checks that
    /// keep the default `retest`, `findings`.
    const RETEST: &str = r#"
[defaults]
area = "ssh"
class = "human-only"
distributions = ["debian 13"]
profiles = ["baseline", "strict"]
exposure = "hardening"

[[check]]
id = "z-findings"
title = "Password login is off"
advice = "Some advice."
read = [{ fact = "ssh_password_login", finding_when = { equals = "enabled" } }]

[[check]]
id = "m-always"
title = "The port is closed"
advice = "Some advice."
profiles = ["strict"]
retest = "always"
read = [{ fact = "listening", argument = "8080", finding_when = { equals = "non-local firewall=allowed" } }]

[[check]]
id = "a-findings"
title = "Password login is off"
advice = "Some advice."
read = [{ fact = "ssh_password_login", finding_when = { equals = "enabled" } }]
"#;

    /// The ids of the checks that `retest_checks` gives for these ids of the record.
    fn retest_ids(library: &Library, ids: &[&str]) -> Vec<String> {
        let ids = ids.iter().map(|id| id.to_string()).collect();
        retest_checks(library, &ids)
            .iter()
            .map(|check| check.id().to_string())
            .collect()
    }

    #[test]
    fn retest_runs_the_always_checks_and_the_given_ones() {
        let library = Library::parse_area("ssh", RETEST).unwrap();
        assert_eq!(retest_ids(&library, &[]), ["m-always"]);
        assert_eq!(
            retest_ids(&library, &["z-findings"]),
            ["m-always", "z-findings"]
        );
        assert_eq!(
            retest_ids(&library, &["a-findings"]),
            ["a-findings", "m-always"]
        );
        assert_eq!(retest_ids(&library, &["m-always"]), ["m-always"]);
    }

    #[test]
    fn retest_runs_nothing_without_an_always_check_or_an_id() {
        let library = Library::parse_area("ssh", REQUIRES).unwrap();
        assert!(retest_ids(&library, &[]).is_empty());
    }

    /// Each further read would sign in again, and a refused sign-in can lock the account out.
    #[test]
    fn a_read_with_no_session_cuts_the_target_off() {
        let library = library();
        let unreachable = "not tried after an unreachable read";
        for (error, not_tried) in [
            (ReadError::Unreachable("x".into()), unreachable),
            (ReadError::NoAnswer("x".into()), unreachable),
            (
                ReadError::AuthRefused("x".into()),
                "not tried after a refused sign-in",
            ),
        ] {
            let reason = error.reason();
            let mut fake = Fake::new(&[("os_release", Err(error))]);
            let lines = run_ids(&library, &ALL, &mut fake);
            assert_eq!(lines.len(), ALL.len());
            for line in &lines {
                assert_eq!(line.state, "check_failed", "{}", line.outputs);
                assert_eq!(line.reason.as_deref(), Some("no_distribution"));
                assert_eq!(line.outputs["os_release"], Value::Null);
                assert_eq!(line.outputs["os_release_reason"], reason);
                assert_eq!(line.outputs["os_release_detail"], "x");
                let results = line.outputs["results"].as_array().unwrap();
                assert!(!results.is_empty());
                for result in results {
                    assert_eq!(result["value"], Value::Null);
                    assert_eq!(result["read_reason"], reason);
                    assert_eq!(result["detail"], not_tried);
                }
            }
            drop(lines);
            assert_eq!(fake.calls, ["os_release"]);
        }
    }

    #[test]
    fn a_host_key_mismatch_after_os_release_cuts_the_target_off() {
        let mismatch = ReadError::HostKeyMismatch {
            pinned: "SHA256:pin".into(),
            offered: "SHA256:other".into(),
        };
        let library = library();
        let mut fake = Fake::new(&[
            ("os_release", Ok("debian 13")),
            ("account_state admin", Ok("absent")),
            ("account_state debian", Err(mismatch)),
        ]);
        let lines = run_ids(&library, &ALL, &mut fake);
        assert_eq!(
            fake.calls,
            ["os_release", "account_state admin", "account_state debian"]
        );
        let accounts = lines[0].outputs["results"].as_array().unwrap();
        assert_eq!(accounts[0]["value"], "absent");
        assert_eq!(accounts[1]["read_reason"], "host_key_mismatch");
        assert_eq!(
            accounts[1]["detail"],
            "the target offered SHA256:other, the pin is SHA256:pin"
        );
        let after = accounts[2..].iter().chain(
            lines[1..]
                .iter()
                .flat_map(|l| l.outputs["results"].as_array().unwrap()),
        );
        let mut count = 0;
        for result in after {
            assert_eq!(result["read_reason"], "host_key_mismatch");
            assert_eq!(result["detail"], "not tried after a host key mismatch");
            count += 1;
        }
        // Five accounts, firewall_input in four checks, listening_ports in two, seawall_tables,
        // listening 8080, package_version and ssh_password_login.
        assert_eq!(count, 15);
        for line in &lines {
            assert_eq!(line.state, "check_failed");
            assert_eq!(line.reason.as_deref(), Some("read_failed"));
            assert_eq!(line.outputs["os_release"], "debian 13");
        }
    }

    /// The batch input of the built-in checks of `baseline`, without `helper_checksum`: the
    /// facts of the account files and of the firewall come in the order of the first check that reads
    /// each.
    fn all_reads() -> Vec<String> {
        let mut expected = vec!["os_release".to_string()];
        expected.extend(
            [
                "accounts",
                "config_value login_defs ENCRYPT_METHOD",
                "config_value login_defs PASS_WARN_AGE",
                "root_path",
                "groups",
                "glob_meta at_files",
                "kernel_cmdline apparmor",
                "kernel_cmdline security",
                "apparmor",
                "apt_setting APT::Get::AllowUnauthenticated",
                "apt_setting Acquire::AllowInsecureRepositories",
                "apt_sources_unsigned",
                "apt_setting APT::Periodic::Unattended-Upgrade",
                "apt_setting APT::Periodic::Enable",
                "package_version unattended-upgrades",
                "banner issue",
                "banner issue_net",
                "banner motd",
                "limits core",
                "file_meta grub_cfg",
                "unit cron.service",
                "file_meta cron_allow",
                "file_meta crontab",
                "file_meta cron_d",
                "file_meta cron_daily",
                "file_meta cron_hourly",
                "file_meta cron_monthly",
                "file_meta cron_weekly",
            ]
            .map(String::from),
        );
        for account in checks::ACCOUNTS {
            expected.push(format!("account_state {account}"));
        }
        expected.extend(
            [
                "file_meta auth_log",
                "glob_meta bin_dirs",
                "file_meta cloud_init_log",
                "file_meta group",
                "file_meta group_backup",
                "file_meta gshadow",
                "file_meta gshadow_backup",
                "file_meta hosts_equiv",
                "file_meta shosts_equiv",
                "file_meta issue",
                "file_meta issue_net",
                "glob_meta journal_dirs",
                "glob_meta journal_files",
                "file_meta journalctl",
                "glob_meta lib_dirs",
                "file_meta motd",
                "file_meta opasswd",
                "file_meta passwd",
                "file_meta passwd_backup",
                "file_meta shadow",
                "file_meta shadow_backup",
                "file_meta shells",
                "file_meta syslog_file",
                "glob_meta ssl_private",
                "file_meta var_log",
                "glob_meta login_records",
            ]
            .map(String::from),
        );
        expected.extend(["firewall_input", "seawall_tables", "listening_ports"].map(String::from));
        for module in [
            "cramfs",
            "dccp",
            "freevxfs",
            "hfs",
            "hfsplus",
            "jffs2",
            "rds",
            "sctp",
            "tipc",
            "usb-storage",
        ] {
            expected.push(format!("kmod {module}"));
        }
        expected.extend(
            [
                "config_value journald ForwardToSyslog",
                "unit rsyslog.service",
                "unit systemd-journal-remote.socket",
                "unit systemd-journald.service",
                "config_value journald Compress",
                "config_value journald Storage",
                "unit logrotate.timer",
                "config_value rsyslog $FileCreateMode",
                "config_value rsyslog input_imtcp",
                "config_value rsyslog input_imudp",
                "config_value rsyslog input_imptcp",
                "config_value rsyslog input_imrelp",
                "config_value rsyslog input_imgssapi",
                "config_value rsyslog input_imdtls",
                "config_value rsyslog input_imczmq",
            ]
            .map(String::from),
        );
        expected.push("listening 8080".into());
        for id in [
            "dev_shm",
            "home",
            "tmp",
            "var_log_audit",
            "var_log",
            "var",
            "var_tmp",
        ] {
            expected.push(format!("mount {id}"));
            expected.push(format!("mount_persisted {id}"));
        }
        expected.push("package_version libde265-0".into());
        expected.extend(
            [
                "package_version ftp",
                "package_version tnftp",
                "package_version nis",
                "package_version ypbind-mt",
                "package_version prelink",
                "package_version rsh-client",
                "package_version rsh-redone-client",
                "package_version talk",
                "package_version ntalk",
                "package_version telnet",
                "package_version inetutils-telnet",
                "config_value faillock deny",
                "pam_stack common-auth",
                "config_value faillock unlock_time",
                "config_value pwquality dictcheck",
                "config_value pwquality enforcing",
                "config_value pwquality minlen",
                "pam_stack common-password",
                "unit apport.service",
                "unit avahi-daemon.service",
                "unit avahi-daemon.socket",
                "unit bluetooth.service",
                "unit ctrl-alt-del.target",
                "unit cups.service",
                "unit cups.socket",
                "unit isc-dhcp-server.service",
                "unit isc-dhcp-server6.service",
                "unit kea-dhcp4-server.service",
                "unit kea-dhcp6-server.service",
                "unit named.service",
                "unit dnsmasq.service",
                "active_units",
                "unit proftpd.service",
                "unit proftpd.socket",
                "unit pure-ftpd.service",
                "unit vsftpd.service",
                "unit inetd.service",
                "unit inetutils-inetd.service",
                "unit xinetd.service",
                "unit slapd.service",
                "unit dovecot.service",
                "unit dovecot.socket",
                "unit nfs-server.service",
                "unit ypserv.service",
                "unit rpcbind.service",
                "unit rpcbind.socket",
                "unit rsync.service",
                "unit smbd.service",
                "unit nmbd.service",
                "unit samba-ad-dc.service",
                "unit snmpd.service",
                "unit ssh.service",
                "unit inetutils-telnetd.socket",
                "unit tftpd-hpa.service",
                "unit squid.service",
                "unit gdm.service",
                "unit gdm3.service",
                "unit lightdm.service",
                "unit sddm.service",
                "sshd_option allowusers",
                "sshd_option allowgroups",
                "sshd_option denyusers",
                "sshd_option denygroups",
                "sshd_option banner",
                "sshd_option ciphers",
                "sshd_option clientaliveinterval",
                "file_meta sshd_config",
                "glob_meta sshd_dropins",
                "sshd_option permitemptypasswords",
                "glob_meta ssh_host_private_keys",
                "sshd_host_keys",
                "glob_meta ssh_host_public_keys",
                "sshd_option hostbasedauthentication",
                "sshd_option ignorerhosts",
                "sshd_option kexalgorithms",
                "sshd_option loglevel",
                "sshd_option logingracetime",
                "sshd_option macs",
                "sshd_option maxauthtries",
                "sshd_option maxsessions",
                "sshd_option maxstartups",
                "ssh_password_login",
                "sshd_option pubkeyauthentication",
                "sshd_option permitrootlogin",
                "sshd_option usepam",
                "sshd_option permituserenvironment",
                "sshd_option x11forwarding",
                "sshd_option disableforwarding",
                "package_version openssh-server",
                "sshd_match_keywords",
                "package_version sudo",
                "sudo_defaults",
                "sudo_rules",
                "glob_meta sudoers_d",
                "file_meta sudoers",
            ]
            .map(String::from),
        );
        for key in [
            "kernel.randomize_va_space",
            "kernel.dmesg_restrict",
            "net.ipv4.icmp_ignore_bogus_error_responses",
            "net.ipv4.icmp_echo_ignore_broadcasts",
            "net.ipv4.conf.all.accept_redirects",
            "net.ipv4.conf.all.log_martians",
            "net.ipv4.conf.all.rp_filter",
            "net.ipv4.conf.all.secure_redirects",
            "net.ipv4.conf.all.send_redirects",
            "net.ipv4.conf.all.accept_source_route",
            "net.ipv4.conf.default.accept_redirects",
            "net.ipv4.conf.default.log_martians",
            "net.ipv4.conf.default.rp_filter",
            "net.ipv4.conf.default.secure_redirects",
            "net.ipv4.conf.default.send_redirects",
            "net.ipv4.conf.default.accept_source_route",
            "net.ipv6.conf.all.accept_redirects",
            "net.ipv6.conf.all.accept_source_route",
            "net.ipv6.conf.default.accept_redirects",
            "net.ipv6.conf.default.accept_source_route",
            "kernel.kptr_restrict",
            "fs.protected_hardlinks",
            "fs.protected_symlinks",
            "kernel.yama.ptrace_scope",
            "fs.suid_dumpable",
            "kernel.sysrq",
            "net.ipv4.tcp_syncookies",
            "kernel.unprivileged_bpf_disabled",
        ] {
            expected.push(format!("sysctl {key}"));
            expected.push(format!("sysctl_persisted {key}"));
        }
        expected.extend(
            [
                "config_value chrony user",
                "unit chrony.service",
                "unit systemd-timesyncd.service",
                "time_sync",
            ]
            .map(String::from),
        );
        expected
    }

    fn words(reads: &[ReadKey]) -> Vec<String> {
        reads
            .iter()
            .map(|key| match argument(key) {
                Some(a) => format!("{} {a}", key.fact.name()),
                None => key.fact.name().to_string(),
            })
            .collect()
    }

    #[test]
    fn the_batch_holds_os_release_first_and_each_read_once() {
        let library = library();
        let mut checks = library.profile("baseline").unwrap();
        // The order of the given checks does not matter, and a check given twice reads once.
        checks.reverse();
        checks.push(library.check("ssh-password-login").unwrap());
        assert_eq!(words(&batch_reads(&library, &checks, &[])), all_reads());
        let one = [library.check("ssh-password-login").unwrap()];
        assert_eq!(
            words(&batch_reads(&library, &one, &[])),
            ["os_release", "ssh_password_login"]
        );
        // A required check outside the given checks adds its reads, and a read that two checks
        // share is read once.
        let library = Library::parse_area("ssh", REQUIRES).unwrap();
        let needs = [library.check("needs-base").unwrap()];
        assert_eq!(
            words(&batch_reads(&library, &needs, &[])),
            ["os_release", "ssh_password_login", "listening 8080"]
        );
    }

    /// The results of a batch of `reads` from a table of replies; a read the table does not
    /// hold gives `cannot_read`.
    fn batch_results(
        reads: &[ReadKey],
        replies: &[(&str, Result<&str, ReadError>)],
    ) -> Vec<Result<String, ReadError>> {
        words(reads)
            .iter()
            .map(|w| {
                replies
                    .iter()
                    .find(|(c, _)| c == w)
                    .map(|(_, r)| r.clone().map(str::to_owned))
                    .unwrap_or_else(|| Err(ReadError::CannotRead("no such fact".into())))
            })
            .collect()
    }

    #[test]
    fn a_batch_run_gives_the_lines_of_its_results() {
        let library = library();
        let mut checks = library.profile("baseline").unwrap();
        checks.retain(|check| ALL.contains(&check.id()));
        let reads = batch_reads(&library, &checks, &[]);
        let results = batch_results(
            &reads,
            &[
                ("os_release", Ok("debian 13")),
                ("ssh_password_login", Ok("enabled")),
                ("account_state admin", Ok("absent")),
                (
                    "listening 8080",
                    Err(ReadError::Deadline("the deadline passed".into())),
                ),
                ("package_version libde265-0", Ok("1.1.3-0+deb13u1")),
                ("firewall_input", Ok("ufw drop yes yes")),
                ("seawall_tables", Ok("none")),
                // A refused entry with another text than that of an unknown fact.
                (
                    "listening_ports",
                    Err(ReadError::HelperRefused("refused".into())),
                ),
            ],
        );
        let lines = run_batch(&library, &checks, Some("baseline"), &reads, results, TODAY);
        let states: Vec<(&str, &str, Option<&str>)> = lines
            .iter()
            .map(|l| (l.check.as_deref().unwrap(), l.state, l.reason.as_deref()))
            .collect();
        assert_eq!(
            states,
            [
                (
                    "default-account-unlocked",
                    "check_failed",
                    Some("read_failed")
                ),
                ("firewall-default-drop", "clean", None),
                ("firewall-loopback-only-local", "clean", None),
                ("firewall-one-manager", "clean", None),
                ("firewall-seawall-tables-loaded", "clean", None),
                (
                    "firewall-unexpected-listener",
                    "check_failed",
                    Some("read_failed")
                ),
                ("management-port-public", "check_failed", Some("deadline")),
                ("package-below-fixed", "clean", None),
                ("ssh-password-login", "finding", None),
            ]
        );
        for line in &lines {
            assert_eq!(line.outputs["profile"], "baseline", "{}", line.outputs);
            assert_eq!(line.outputs["os_release"], "debian 13");
            assert_eq!(line.reads[0], os_release_key());
        }
        let accounts = &lines[0].outputs["results"];
        assert_eq!(accounts[0]["value"], "absent");
        assert_eq!(accounts[1]["read_reason"], "cannot_read");
        assert_eq!(accounts[1]["detail"], "no such fact");
        // The two reads of listening_ports are one result.
        let sockets = lines[5].outputs["results"].as_array().unwrap();
        assert_eq!(sockets.len(), 1);
        assert_eq!(sockets[0]["read_reason"], "helper_refused");
        let port = &lines[6].outputs["results"][0];
        assert_eq!(port["read_reason"], "deadline");
        assert_eq!(port["detail"], "the deadline passed");
        assert_eq!(words(&lines[8].reads), ["os_release", "ssh_password_login"]);
        assert_eq!(words(&lines[0].reads).len(), 1 + checks::ACCOUNTS.len());
    }

    #[test]
    fn a_batch_run_of_another_distribution_gives_the_target_line_with_its_profile() {
        let library = library();
        let checks = library.profile("strict").unwrap();
        let reads = batch_reads(&library, &checks, &[]);
        let results = batch_results(&reads, &[("os_release", Ok("debian 10"))]);
        let lines = run_batch(&library, &checks, Some("strict"), &reads, results, TODAY);
        assert_eq!(
            states(&lines),
            [(None, "not_checked"), (Some(RELEASE), "finding")]
        );
        assert_eq!(lines[0].reason.as_deref(), Some(NO_CHECKS_FOR_DISTRIBUTION));
        for line in &lines {
            assert_eq!(line.outputs["profile"], "strict");
            assert_eq!(line.outputs["os_release"], "debian 10");
            assert_eq!(line.reads, [os_release_key()]);
        }
    }

    const RELEASE: &str = "boot-os-supported";

    fn states(lines: &[Line]) -> Vec<(Option<&str>, &str)> {
        lines
            .iter()
            .map(|l| (l.check.as_deref(), l.state))
            .collect()
    }

    /// The target line of a release with no other check stays beside the line of the release check,
    /// and comes first.
    #[test]
    fn the_release_check_does_not_replace_the_target_line() {
        let library = library();
        let both = [RELEASE, "ssh-password-login"];
        let on = |release: &str, ids: &[&str]| {
            let mut fake = Fake::new(&[
                ("os_release", Ok(release)),
                ("ssh_password_login", Ok("disabled")),
            ]);
            let lines = run_ids(&library, ids, &mut fake);
            // The release check needs no read of its own.
            assert!(fake.calls.iter().filter(|c| *c == "os_release").count() == 1);
            lines
        };
        let target = (None, "not_checked");
        assert_eq!(
            states(&on("ubuntu 20.04", &both)),
            [target, (Some(RELEASE), "finding")]
        );
        assert_eq!(
            states(&on("ubuntu 26.04", &both)),
            [target, (Some(RELEASE), "clean")]
        );
        let lines = on("debian 99", &both);
        assert_eq!(states(&lines), [target, (Some(RELEASE), "check_failed")]);
        assert_eq!(lines[1].reason.as_deref(), Some("release_unknown"));
        assert_eq!(states(&on("fedora 40", &both)), [target]);
        assert_eq!(
            states(&on("debian 13", &both)),
            [
                (Some(RELEASE), "clean"),
                (Some("ssh-password-login"), "clean")
            ]
        );
        // A run of one check, as fix_plan makes it.
        assert_eq!(
            states(&on("ubuntu 20.04", &[RELEASE])),
            [(Some(RELEASE), "finding")]
        );
        assert_eq!(
            states(&on("ubuntu 20.04", &["ssh-password-login"])),
            [target]
        );
        assert_eq!(states(&on("fedora 40", &[RELEASE])), [target]);

        // No known distribution: a line for each check, and no target line.
        let mut fake = Fake::new(&[]);
        let lines = run_ids(&library, &both, &mut fake);
        assert_eq!(
            states(&lines),
            [
                (Some(RELEASE), "check_failed"),
                (Some("ssh-password-login"), "check_failed")
            ]
        );
        for line in &lines {
            assert_eq!(line.reason.as_deref(), Some("no_distribution"));
        }
    }

    #[test]
    fn a_retest_gives_the_finding_on_the_day_the_support_ends() {
        let library = library();
        let checks = retest_checks(&library, &BTreeSet::new());
        let ids: Vec<&str> = checks.iter().map(|c| c.id()).collect();
        assert!(ids.contains(&RELEASE), "{ids:?}");
        for (today, state) in [
            ("2031-05-30", "clean"),
            ("2031-05-31", "finding"),
            ("2031-06-01", "finding"),
        ] {
            let mut fake = Fake::new(&[("os_release", Ok("ubuntu 26.04"))]);
            let lines = run_ids_on(&library, &ids, &mut fake, today);
            assert_eq!(
                states(&lines),
                [(None, "not_checked"), (Some(RELEASE), state)],
                "{today}"
            );
        }
        // A clock that is too early is never clean.
        let mut fake = Fake::new(&[("os_release", Ok("ubuntu 26.04"))]);
        let lines = run_ids_on(&library, &[RELEASE], &mut fake, "1970-01-01");
        assert_eq!(lines[0].state, "check_failed");
        assert_eq!(lines[0].reason.as_deref(), Some("clock_too_early"));
    }

    #[test]
    fn a_target_with_a_target_line_has_every_line_only_with_both() {
        let library = library();
        let checks = library.profile("strict").unwrap();
        let every = |distribution, written: &[&str], target_line| {
            let written = written.iter().copied().collect();
            has_every_line(&library, &checks, distribution, &written, target_line)
        };
        for release in ["ubuntu 26.04", "debian 10", "debian 99", "rocky 9"] {
            assert!(every(Some(release), &[RELEASE], true), "{release}");
            assert!(!every(Some(release), &[RELEASE], false), "{release}");
            assert!(!every(Some(release), &[], true), "{release}");
            assert!(!every(Some(release), &[], false), "{release}");
        }
        assert!(every(Some("fedora 40"), &[], true));
        assert!(!every(Some("fedora 40"), &[], false));
        // Without a distribution, a line for every check. On a listed release, a line for exactly
        // the checks that run on it. No target line in both.
        let all: Vec<&str> = checks.iter().map(|c| c.id()).collect();
        let without_timer: Vec<&str> = all
            .iter()
            .copied()
            .filter(|id| *id != "audit-aide-scheduled")
            .collect();
        for (distribution, expected, other) in [
            (None, &all, &without_timer),
            (Some("debian 13"), &all, &without_timer),
            (Some("ubuntu 22.04"), &without_timer, &all),
        ] {
            assert!(every(distribution, expected, false), "{distribution:?}");
            assert!(!every(distribution, expected, true), "{distribution:?}");
            assert!(!every(distribution, other, false), "{distribution:?}");
        }
    }

    #[test]
    fn a_required_check_outside_the_profile_is_marked_requirement() {
        let library = Library::parse_area("ssh", REQUIRES).unwrap();
        let checks = [library.check("needs-base").unwrap()];
        let reads = batch_reads(&library, &checks, &[]);
        let results = batch_results(
            &reads,
            &[
                ("os_release", Ok("debian 13")),
                ("ssh_password_login", Ok("disabled")),
                ("listening 8080", Ok("non-local firewall=allowed")),
            ],
        );
        let lines = run_batch(&library, &checks, Some("baseline"), &reads, results, TODAY);
        assert_eq!(lines[0].check.as_deref(), Some("base"));
        assert_eq!(lines[0].outputs["profile"], REQUIREMENT_PROFILE);
        assert_eq!(lines[1].check.as_deref(), Some("needs-base"));
        assert_eq!(lines[1].outputs["profile"], "baseline");
        assert_eq!(lines[1].state, "finding");
        // The per-fact run of fix_plan and the batch of retest write no profile, and give the same
        // lines.
        let replies = [
            ("os_release", Ok("debian 13")),
            ("ssh_password_login", Ok("disabled")),
        ];
        let lines = run_ids(&library, &["needs-base"], &mut Fake::new(&replies));
        assert!(lines.iter().all(|l| l.outputs.get("profile").is_none()));
        let results = batch_results(&reads, &replies);
        assert_eq!(
            run_batch(&library, &checks, None, &reads, results, TODAY),
            lines
        );
    }

    #[test]
    fn a_check_that_a_custom_profile_leaves_out_is_read_for_its_dependent() {
        let library = Library::parse_area("ssh", REQUIRES).unwrap();
        let text = "base = \"strict\"\nremove = [\"base\"]";
        let profile = checks::parse_profile("custom", text, &library).unwrap();
        let checks = library.resolve(&profile);
        assert_eq!(
            checks.iter().map(|c| c.id()).collect::<Vec<_>>(),
            ["needs-base"]
        );
        let reads = batch_reads(&library, &checks, &[]);
        assert_eq!(
            words(&reads),
            ["os_release", "ssh_password_login", "listening 8080"]
        );
        let results = batch_results(
            &reads,
            &[
                ("os_release", Ok("debian 13")),
                ("ssh_password_login", Ok("disabled")),
                ("listening 8080", Ok("non-local firewall=allowed")),
            ],
        );
        let name = Some(profile.name.as_str());
        let lines = run_batch(&library, &checks, name, &reads, results, TODAY);
        assert_eq!(
            states(&lines),
            [(Some("base"), "clean"), (Some("needs-base"), "finding")]
        );
        assert_eq!(lines[0].outputs["profile"], REQUIREMENT_PROFILE);
        assert_eq!(lines[1].outputs["profile"], "custom");
    }

    /// A custom profile of the name of the mark would make its own lines look like the lines of
    /// required checks.
    #[test]
    fn no_custom_profile_has_the_name_of_the_requirement_mark() {
        let error = checks::parse_profile(REQUIREMENT_PROFILE, "base = \"strict\"", &library())
            .unwrap_err();
        assert_eq!(error.detail(), "form");
        assert!(error.to_string().contains("is reserved"), "{error}");
    }

    /// The number counts the whole library, and the record keeps the whole version of the release.
    #[test]
    fn each_line_has_the_number_of_checks_with_no_rule_for_the_release() {
        // `base` is outside the profile of the run, and `other` has no rule for Ubuntu 24.04.
        let text = REQUIRES.replace(
            "distributions = [\"debian 13\"]",
            "distributions = [\"debian 13\", \"ubuntu 24.04\"]",
        ) + "\n[[check]]\nid = \"other\"\ntitle = \"Password login is off\"\nadvice = \"Some advice.\"\ndistributions = [\"debian 13\"]\nread = [{ fact = \"ssh_password_login\", finding_when = { equals = \"enabled\" } }]\n";
        let made_up = Library::parse_area("ssh", &text).unwrap();
        for (release, number) in [("ubuntu 24.04", Some(1)), ("debian 13", None)] {
            let mut fake = Fake::new(&[("os_release", Ok(release))]);
            let lines = run_ids(&made_up, &["needs-base"], &mut fake);
            assert_eq!(lines.len(), 2, "{release}");
            for line in lines {
                let found = line.outputs.get("checks_without_rule").cloned();
                assert_eq!(found, number.map(|n: u64| json!(n)), "{release}");
            }
        }

        let library = library();
        let checks = library.profile("baseline").unwrap();
        let reads = batch_reads(&library, &checks, &[]);
        let results = batch_results(&reads, &[("os_release", Ok("rocky 9.9"))]);
        let lines = run_batch(&library, &checks, Some("baseline"), &reads, results, TODAY);
        assert_eq!(
            states(&lines),
            [(None, "not_checked"), (Some(RELEASE), "clean")]
        );
        for line in &lines {
            let number = &line.outputs["checks_without_rule"];
            assert_eq!(*number, not_listed(&library, "rocky 9"));
            assert_eq!(line.outputs["os_release"], "rocky 9.9");
        }
        assert_eq!(lines[1].outputs["results"][0]["value"], "rocky 9.9");
    }

    #[test]
    fn a_target_has_every_line_when_each_expected_check_has_one() {
        // `base` is outside `baseline`, and lists a distribution that `needs-base` does not.
        let text = REQUIRES
            .replace(
                "id = \"base\"\n",
                "id = \"base\"\ndistributions = [\"debian 13\", \"ubuntu 24.04\"]\n",
            )
            .replace(
                "id = \"needs-base\"\n",
                "id = \"needs-base\"\nprofiles = [\"baseline\", \"strict\"]\n",
            );
        let library = Library::parse_area("ssh", &text).unwrap();
        for (os_release, distribution) in [
            (Ok("debian 13"), Some("debian 13")),
            (Ok("ubuntu 24.04"), Some("ubuntu 24.04")),
            (Err(ReadError::CannotRead("x".into())), None),
        ] {
            for profile in ["baseline", "strict"] {
                let checks = library.profile(profile).unwrap();
                let reads = batch_reads(&library, &checks, &[]);
                let results = batch_results(&reads, &[("os_release", os_release.clone())]);
                let lines = run_batch(&library, &checks, Some(profile), &reads, results, TODAY);
                let mut written: BTreeSet<&str> =
                    lines.iter().filter_map(|l| l.check.as_deref()).collect();
                let every = |written: &BTreeSet<&str>| {
                    has_every_line(&library, &checks, distribution, written, false)
                };
                assert!(every(&written), "{profile} {distribution:?} {written:?}");
                // A line of a check that the library does not have.
                written.insert("gone");
                assert!(!every(&written));
                written.remove("gone");
                written.pop_last();
                assert!(!every(&written), "{profile} {distribution:?} {written:?}");
            }
        }
        let written = BTreeSet::from(["base", "needs-base"]);
        assert!(!has_every_line(
            &library,
            &[],
            Some("debian 13"),
            &written,
            false
        ));
        // No check line is expected, so the target line is the one that is missing.
        assert!(!has_every_line(
            &library,
            &library.profile("strict").unwrap(),
            Some("debian 10"),
            &BTreeSet::new(),
            false
        ));
        assert!(has_every_line(
            &library,
            &library.profile("strict").unwrap(),
            Some("debian 10"),
            &BTreeSet::new(),
            true
        ));
    }

    #[test]
    fn a_run_id_is_r_and_16_hex_digits() {
        assert_eq!(
            run_id_from([0, 1, 2, 3, 0xab, 0xcd, 0xef, 0xff]),
            "r00010203abcdefff"
        );
        let id = new_run_id().unwrap();
        assert_eq!(id.len(), 17, "{id}");
        assert!(id.starts_with('r'));
        assert!(
            id[1..]
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        );
        assert_ne!(new_run_id().unwrap(), id);
    }

    #[test]
    fn the_argument_fits_a_read_of_the_check() {
        let library = library();
        let check = |id| library.check(id).unwrap();
        assert!(fits(check("package-below-fixed"), Some("libde265-0")));
        assert!(!fits(check("package-below-fixed"), Some("openssl")));
        assert!(!fits(check("package-below-fixed"), None));
        assert!(fits(check("default-account-unlocked"), Some("guest")));
        assert!(!fits(check("default-account-unlocked"), Some("root")));
        assert!(!fits(check("default-account-unlocked"), None));
        assert!(fits(check("management-port-public"), Some("8080")));
        assert!(!fits(check("management-port-public"), Some("22")));
        assert!(fits(check("ssh-password-login"), None));
        assert!(!fits(check("ssh-password-login"), Some("guest")));
        assert!(!fits(
            check("ssh-password-login"),
            Some("ssh_password_login")
        ));
        assert!(fits(check("ssh-root-login-off"), Some("permitrootlogin")));
        assert!(!fits(check("ssh-root-login-off"), Some("usepam")));
        assert!(!fits(check("ssh-root-login-off"), None));
        // A read that names its own items takes the key of one item: one keyword.
        let overrides = check("ssh-match-overrides");
        assert!(fits(overrides, Some("permitrootlogin")));
        for refused in [
            None,
            Some("permitrootlogin\nx11forwarding"),
            Some("sshd_match_keywords"),
            Some("PermitRootLogin"),
            Some(""),
        ] {
            assert!(!fits(overrides, refused), "{refused:?}");
        }
        // The key of a socket is its protocol and its port.
        let listener = check("firewall-unexpected-listener");
        for argument in ["tcp/8081", "udp/53"] {
            assert!(fits(listener, Some(argument)), "{argument}");
        }
        for argument in ["tcp", "8081", "tcp/", "tcp/0x1", "sctp/1", "tcp/1/2"] {
            assert!(!fits(listener, Some(argument)), "{argument}");
        }
        assert!(!fits(listener, None));
        assert!(fits(check("firewall-default-drop"), Some("none")));
        assert!(!fits(check("firewall-default-drop"), None));
    }

    #[test]
    fn the_finding_item_of_each_overridden_keyword() {
        let library = library();
        let mut fake = Fake::new(&[
            ("os_release", Ok("debian 13")),
            ("sshd_match_keywords", Ok("permitrootlogin\nx11forwarding")),
        ]);
        let lines = run_ids(&library, &["ssh-match-overrides"], &mut fake);
        let check = library.check("ssh-match-overrides").unwrap();
        for keyword in ["permitrootlogin", "x11forwarding"] {
            let items = finding_items(check, &lines[0], Some(keyword));
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].key, keyword);
            assert_eq!(
                advice(check, &items),
                format!("{keyword} {keyword}: {}", check.advice())
            );
        }
        assert!(finding_items(check, &lines[0], Some("usepam")).is_empty());
        assert!(finding_items(check, &lines[0], None).is_empty());
    }

    #[test]
    fn the_finding_items_of_an_argument() {
        let library = library();
        let mut fake = Fake::new(&[
            ("os_release", Ok("debian 13")),
            ("ssh_password_login", Ok("enabled")),
            ("account_state guest", Ok("unlocked")),
            ("account_state pi", Ok("locked")),
        ]);
        let lines = run_ids(
            &library,
            &["default-account-unlocked", "ssh-password-login"],
            &mut fake,
        );
        let accounts = library.check("default-account-unlocked").unwrap();
        let ssh = library.check("ssh-password-login").unwrap();
        let keys = |items: Vec<&FindingItem>| -> Vec<String> {
            items.iter().map(|i| i.key.clone()).collect()
        };
        assert_eq!(
            keys(finding_items(accounts, &lines[0], Some("guest"))),
            ["guest"]
        );
        assert!(finding_items(accounts, &lines[0], Some("pi")).is_empty());
        assert!(finding_items(accounts, &lines[0], None).is_empty());
        assert_eq!(
            keys(finding_items(ssh, &lines[1], None)),
            ["ssh_password_login"]
        );

        // The items of a fact with lines have the key of their line. Two services on one port share
        // the key.
        let mut fake = Fake::new(&[
            ("os_release", Ok("debian 13")),
            ("firewall_input", Ok("none accept no no")),
            (
                "listening_ports",
                Ok(
                    "tcp 9998 non-local a.service no\ntcp 9999 non-local - no\ntcp 9999 non-local b.service no",
                ),
            ),
        ]);
        let ids = ["firewall-default-drop", "firewall-unexpected-listener"];
        let lines = run_ids(&library, &ids, &mut fake);
        let of = |i: usize, argument| {
            keys(finding_items(
                library.check(ids[i]).unwrap(),
                &lines[i],
                argument,
            ))
        };
        assert_eq!(of(0, Some("none")), ["none"]);
        assert_eq!(of(1, Some("tcp/9998")), ["tcp/9998"]);
        assert_eq!(of(1, Some("tcp/9999")), ["tcp/9999", "tcp/9999"]);
        assert!(of(0, None).is_empty() && of(1, None).is_empty());
    }

    /// An area file of `ssh` with human-only checks of line comparisons.
    const LINES: &str = r#"
[defaults]
area = "ssh"
class = "human-only"
distributions = ["debian 13"]
profiles = ["strict"]
exposure = "hardening"

[[check]]
id = "any-keyword"
title = "No Match block sets the keywords"
advice = "Some advice."
read = [{ fact = "sshd_match_keywords", finding_when = { any_line = { 1 = { in = ["permitrootlogin", "x11forwarding"] } } }, unset_is = "clean" }]

[[check]]
id = "keyword-or-password"
title = "No Match block sets the keyword, and no password login"
advice = "Some advice."
read = [
  { fact = "sshd_match_keywords", finding_when = { any_line = { 1 = { equals = "permitrootlogin" } } }, unset_is = "clean" },
  { fact = "ssh_password_login", finding_when = { equals = "enabled" } },
]

[[check]]
id = "one-keyword"
title = "No Match block sets the keyword"
advice = "Some advice."
read = [{ fact = "sshd_match_keywords", finding_when = { has_line = "x11forwarding" }, unset_is = "clean" }]

[[check]]
id = "one-port"
title = "The SSH server does not listen on the port"
advice = "Some advice."
read = [{ fact = "sshd_option", argument = "port", finding_when = { has_line = "2222" }, unset_is = "clean" }]
"#;

    #[test]
    fn the_item_of_a_line_comparison_is_named_by_its_key() {
        let library = Library::parse_area("ssh", LINES).unwrap();
        let mut fake = Fake::new(&[
            ("os_release", Ok("debian 13")),
            (
                "sshd_match_keywords",
                Ok("banner\npermitrootlogin\nx11forwarding"),
            ),
            ("ssh_password_login", Ok("enabled")),
            ("sshd_option port", Ok("22\n2222")),
        ]);
        let ids = [
            "any-keyword",
            "keyword-or-password",
            "one-keyword",
            "one-port",
        ];
        let lines = run_ids(&library, &ids, &mut fake);
        // The check and the advice of the item of this argument, or `None` for no item.
        let advised = |id: &str, argument: Option<&str>| {
            let check = library.check(id).unwrap();
            let line = lines
                .iter()
                .find(|l| l.check.as_deref() == Some(id))
                .unwrap();
            assert_eq!(line.state, "finding", "{id}");
            let items = finding_items(check, line, argument);
            (!items.is_empty()).then(|| advice(check, &items))
        };
        let fits = |id: &str, argument: Option<&str>| fits(library.check(id).unwrap(), argument);

        // Each keyword of an `any_line` finding has its own item.
        for keyword in ["permitrootlogin", "x11forwarding"] {
            assert!(fits("any-keyword", Some(keyword)));
            assert_eq!(
                advised("any-keyword", Some(keyword)),
                Some(format!("{keyword} {keyword}: Some advice."))
            );
        }
        // A keyword that is not in the finding fits, and has no item.
        for keyword in ["banner", "ciphers"] {
            assert!(fits("any-keyword", Some(keyword)));
            assert_eq!(advised("any-keyword", Some(keyword)), None);
        }
        for argument in [
            None,
            Some(""),
            Some("permitrootlogin\nx11forwarding"),
            Some("Not A Keyword"),
            Some("sshd_match_keywords"),
        ] {
            assert!(!fits("any-keyword", argument), "{argument:?}");
        }

        // With a second read that takes no argument, no argument is the item of that read.
        assert!(fits("keyword-or-password", None));
        assert_eq!(
            advised("keyword-or-password", None).as_deref(),
            Some("ssh_password_login enabled: Some advice.")
        );
        assert_eq!(
            advised("keyword-or-password", Some("permitrootlogin")).as_deref(),
            Some("permitrootlogin permitrootlogin: Some advice.")
        );

        // The item of `has_line` is the line, also for a read that takes an argument.
        assert!(fits("one-keyword", Some("x11forwarding")));
        assert!(!fits("one-keyword", Some("permitrootlogin")));
        assert!(!fits("one-keyword", None));
        assert_eq!(
            advised("one-keyword", Some("x11forwarding")).as_deref(),
            Some("x11forwarding: Some advice.")
        );
        assert!(fits("one-port", Some("2222")));
        assert!(!fits("one-port", Some("port")));
        assert!(!fits("one-port", None));
        assert_eq!(
            advised("one-port", Some("2222")).as_deref(),
            Some("2222: Some advice.")
        );
    }

    #[test]
    fn a_fact_that_the_helper_does_not_know_gives_helper_too_old() {
        let library = Library::parse_area("ssh", LINES).unwrap();
        let mut fake = Fake::new(&[
            ("os_release", Ok("debian 13")),
            (
                "sshd_match_keywords",
                Err(ReadError::HelperTooOld(
                    "seawall-helper: unknown fact".into(),
                )),
            ),
            ("ssh_password_login", Ok("enabled")),
            ("sshd_option port", Ok("22")),
        ]);
        let ids = ["any-keyword", "keyword-or-password", "one-port"];
        let lines = run_ids(&library, &ids, &mut fake);
        assert_eq!(lines[0].state, "not_checked");
        assert_eq!(lines[0].reason.as_deref(), Some("helper_too_old"));
        let result = &lines[0].outputs["results"][0];
        assert_eq!(result["read_reason"], "helper_too_old");
        assert_eq!(result["detail"], "seawall-helper: unknown fact");
        assert_eq!(lines[1].state, "finding");
        assert_eq!(lines[2].state, "clean");
    }

    /// An area file of `services` with human-only checks of `active_units`.
    const UNITS: &str = r#"
[defaults]
area = "services"
class = "human-only"
distributions = ["debian 13"]
profiles = ["strict"]
exposure = "hardening"

[[check]]
id = "failed-units"
title = "No service is in a failed state"
advice = "Read why it failed."
read = [{ fact = "active_units", finding_when = { any_line = { 3 = { equals = "failed" } } } }]

[[check]]
id = "failed-or-password"
title = "No failed service and no password login"
advice = "Read why it failed."
read = [
    { fact = "active_units", finding_when = { any_line = { 3 = { equals = "failed" } } } },
    { fact = "ssh_password_login", finding_when = { equals = "enabled" } },
]

[[check]]
id = "listed"
title = "The service is not listed as failed"
advice = "Read why it failed."
read = [{ fact = "active_units", finding_when = { has_line = "b.service oneshot failed failed 0" } }]

[[check]]
id = "unit-active"
title = "The unit is off"
advice = "Read why it failed."
read = [{ fact = "unit", argument = "b.service", finding_when = { any_line = { 2 = { equals = "failed" } } }, unset_is = "clean" }]
"#;

    #[test]
    fn the_item_of_a_line_is_named_by_its_key() {
        let library = Library::parse_area("services", UNITS).unwrap();
        let check = |id| library.check(id).unwrap();
        let mut fake = Fake::new(&[
            ("os_release", Ok("debian 13")),
            (
                "active_units",
                Ok("a.service simple active running 0\nb.service oneshot failed failed 0"),
            ),
            ("ssh_password_login", Ok("enabled")),
            ("unit b.service", Ok("static failed")),
        ]);
        let ids = [
            "failed-units",
            "listed",
            "failed-or-password",
            "unit-active",
        ];
        let lines = run_ids(&library, &ids, &mut fake);
        let key = |id: &str, argument: Option<&str>| {
            let line = lines
                .iter()
                .find(|l| l.check.as_deref() == Some(id))
                .unwrap();
            assert_eq!(line.state, "finding", "{id}");
            finding_items(library.check(id).unwrap(), line, argument)
                .first()
                .map(|i| i.key.clone())
        };

        // A service of the list fits, and only the failed one is an item.
        let failed = check("failed-units");
        for (argument, want) in [
            (Some("b.service"), true),
            (Some("a.service"), true),
            (Some("b"), false),
            (Some("b.socket"), false),
            (Some("active_units"), false),
            (None, false),
        ] {
            assert_eq!(fits(failed, argument), want, "{argument:?}");
        }
        assert_eq!(
            key("failed-units", Some("b.service")).as_deref(),
            Some("b.service")
        );
        assert_eq!(key("failed-units", Some("a.service")), None);
        assert_eq!(key("failed-units", None), None);
        let line = lines
            .iter()
            .find(|l| l.check.as_deref() == Some("failed-units"))
            .unwrap();
        let items = finding_items(failed, line, Some("b.service"));
        assert_eq!(
            advice(failed, &items),
            "b.service b.service oneshot failed failed 0: Read why it failed."
        );

        // With a second read that takes no argument, None is the item of that read.
        assert!(fits(check("failed-or-password"), Some("b.service")));
        assert!(fits(check("failed-or-password"), None));
        assert_eq!(
            key("failed-or-password", Some("b.service")).as_deref(),
            Some("b.service")
        );
        assert_eq!(
            key("failed-or-password", None).as_deref(),
            Some("ssh_password_login")
        );

        // The item of has_line is the line.
        let line = "b.service oneshot failed failed 0";
        assert!(fits(check("listed"), Some(line)));
        assert!(!fits(check("listed"), Some("b.service")));
        assert!(!fits(check("listed"), None));
        assert_eq!(key("listed", Some(line)).as_deref(), Some(line));

        // The item of unit is the unit, and its unit file state is no argument.
        assert!(fits(check("unit-active"), Some("b.service")));
        assert!(!fits(check("unit-active"), Some("static")));
        assert_eq!(
            key("unit-active", Some("b.service")).as_deref(),
            Some("b.service")
        );
    }

    /// The advice of a check that reads the lines of a PAM stack is found by the service.
    #[test]
    fn the_finding_item_of_a_pam_service() {
        let library = Library::parse_area(
            "pam",
            r#"[[check]]
id = "nullok"
area = "pam"
title = "PAM refuses empty passwords"
class = "human-only"
exposure = "hardening"
distributions = ["debian 13"]
profiles = ["strict"]
advice = "Some advice."
read = [
{ fact = "pam_stack", argument = "common-auth", finding_when = { any_line = { 4 = { word_present = "nullok" } } }, unset_is = "clean" }
]
"#,
        )
        .unwrap();
        let mut fake = Fake::new(&[
            ("os_release", Ok("debian 13")),
            (
                "pam_stack common-auth",
                Ok("auth required pam_unix.so nullok"),
            ),
        ]);
        let lines = run_ids(&library, &["nullok"], &mut fake);
        let check = library.check("nullok").unwrap();
        assert!(fits(check, Some("common-auth")));
        let items = finding_items(check, &lines[0], Some("common-auth"));
        assert_eq!(
            advice(check, &items),
            "common-auth auth required pam_unix.so nullok: Some advice."
        );
    }

    #[test]
    fn the_advice_of_a_human_only_finding() {
        let library = library();
        let package = library.check("package-below-fixed").unwrap();
        let item = FindingItem {
            key: "libde265-0".into(),
            fields: vec!["1.0.11-1".into()],
        };
        let advice = advice(package, &[&item]);
        assert_eq!(advice, format!("libde265-0 1.0.11-1: {}", package.advice()));
        assert!(advice.contains("1.1.3-0+deb13u1"));
        assert!(advice.contains("1.0.15-1ubuntu0.2"));
    }

    #[test]
    fn the_advice_names_at_most_20_items() {
        let library = library();
        let check = library.check("firewall-unexpected-listener").unwrap();
        let items: Vec<FindingItem> = (1..=22)
            .map(|port| FindingItem {
                key: format!("tcp/{port}"),
                fields: vec!["tcp".into(), port.to_string()],
            })
            .collect();
        let refs: Vec<&FindingItem> = items.iter().collect();
        let two = advice(check, &refs[..2]);
        assert_eq!(two, format!("tcp/1 tcp 1; tcp/2 tcp 2: {}", check.advice()));
        assert!(!advice(check, &refs[..20]).contains(" more"));
        let all = advice(check, &refs);
        assert!(all.contains("; tcp/20 tcp 20; and 2 more: "), "{all}");
        assert!(!all.contains("tcp/21"), "{all}");
    }

    /// Asserts that the bounds of `gateway::limits` hold for every check of the library.
    fn assert_limits(library: &Library) {
        use gateway::limits::*;
        assert_eq!(CALL_SECONDS, gateway::read::CALL_TIMEOUT.as_secs());
        // The room for the keys around the results, the advice and the fingerprint of a line.
        let room = 64 * 1024;
        let size = |check: &Check| {
            let bytes: u64 = check
                .needed_reads()
                .iter()
                .map(|key| key.fact.max_output() as u64 * result_factor(key.fact))
                .sum();
            bytes + room
        };
        for check in library.profile("strict").unwrap() {
            let id = check.id();
            assert!(size(check) <= MAX_LINE_BYTES, "{id}: {}", size(check));
            // `fix_plan` answers with the lines of the check and of all its requirements. The gate
            // is one call, and batch_reads holds os_release.
            let answer: u64 = requirement_order(library, &[check])
                .into_iter()
                .map(size)
                .sum();
            assert!(answer <= MAX_RESPONSE, "{id}: {answer}");
            let calls = 1 + batch_reads(library, &[check], &[]).len() as u64;
            assert!(calls <= FIX_PLAN_CALLS, "{id}: {calls}");
        }
    }

    #[test]
    fn the_lines_of_the_library_stay_within_the_limits() {
        use gateway::limits::*;
        assert_limits(&library());
        const { assert!(PAGE_BYTES < MAX_LINE_BYTES && MAX_LINE_BYTES < MAX_RESPONSE) };
    }

    /// An area of 400 checks with the most reads of the facts with the longest output, and one
    /// check with two requirements, one with a chain of two and one with a chain that reads
    /// `groups`, the fact with the largest factor, in each check. Each of the three has the most
    /// reads that the loader accepts with its requirements.
    fn largest_area() -> String {
        let mut reads: Vec<String> = [
            "\"listening_ports\", finding_when = { any_line = { 3 = { equals = \"non-local\" } } }, unset_is = \"clean\"",
            "\"active_units\", finding_when = { any_line = { 3 = { equals = \"failed\" } } }",
            "\"accounts\", finding_when = { duplicate_field = 1 }",
            "\"groups\", finding_when = { duplicate_field = 1 }",
        ]
        .map(|read| format!("{{ fact = {read} }}"))
        .into();
        reads.extend(protocol::tables::PAM_SERVICES.map(|(service, _)| {
            format!(
                "{{ fact = \"pam_stack\", argument = \"{service}\", finding_when = {{ any_line = {{ 4 = {{ word_present = \"nullok\" }} }} }}, unset_is = \"clean\" }}"
            )
        }));
        assert_eq!(reads.len(), 8);
        let check_of = |id: &str, own: &[String], requires: &[&str]| {
            format!(
                "\n[[check]]\nid = \"{id}\"\ntitle = \"The files are right\"\nadvice = \"Some advice.\"\nrequires = {requires:?}\nread = [{}]\n",
                own.join(", ")
            )
        };
        let check =
            |id: &str, count: usize, requires: &[&str]| check_of(id, &reads[..count], requires);
        let mut text = "[defaults]\narea = \"files\"\nclass = \"human-only\"\ndistributions = [\"debian 13\"]\nprofiles = [\"baseline\", \"strict\"]\nexposure = \"hardening\"\n".to_string();
        for n in 0..400 {
            text.push_str(&check(&format!("check-{n}"), 8, &[]));
        }
        text.push_str(&check("one", 4, &[]));
        text.push_str(&check("two", 4, &[]));
        text.push_str(&check("needs-both", 4, &["one", "two"]));
        text.push_str(&check("chain", 4, &["one"]));
        text.push_str(&check("needs-chain", 4, &["chain"]));
        text.push_str(&check_of("groups-1", &reads[3..4], &[]));
        for n in 2..=checks::MAX_TOTAL_READS {
            let required = format!("groups-{}", n - 1);
            text.push_str(&check_of(
                &format!("groups-{n}"),
                &reads[3..4],
                &[&required],
            ));
        }
        text
    }

    /// A new check raises no limit: a library with hundreds of the largest checks passes with the
    /// constants that the built-in library has.
    #[test]
    fn four_hundred_of_the_largest_checks_stay_within_the_limits() {
        let library = Library::parse_area("files", &largest_area()).unwrap();
        let count = library.profile("strict").unwrap().len();
        assert_eq!(count, 405 + checks::MAX_TOTAL_READS);
        assert_limits(&library);
        for id in ["needs-both", "needs-chain", "groups-12"] {
            let order = requirement_order(&library, &[library.check(id).unwrap()]);
            let reads: usize = order.iter().map(|c| c.needed_reads().len()).sum();
            assert_eq!(reads, checks::MAX_TOTAL_READS, "{id}");
        }
    }

    /// The line of the largest check for a hostile helper: values and texts of control characters,
    /// each of which takes 6 bytes in JSON.
    #[test]
    fn a_line_of_a_hostile_helper_stays_within_the_limit() {
        let library = Library::parse_area("files", &largest_area()).unwrap();
        let checks = [library.check("check-0").unwrap()];
        let longest = checks[0].needed_reads();
        let longest = longest.iter().map(|key| key.fact.max_output());
        assert_eq!(longest.sum::<usize>(), 8 * 256 * 1024);
        let reads = batch_reads(&library, &checks, &[]);
        let max = usize::try_from(gateway::limits::MAX_LINE_BYTES).unwrap();
        let value = "\u{1}".repeat(Fact::ListeningPorts.max_output() - 1);
        let detail = "\u{1}".repeat(gateway::read::MAX_DETAIL);
        for hostile in [Ok(value), Err(ReadError::CannotRead(detail))] {
            for os_release in [Ok("debian 13".to_string()), hostile.clone()] {
                let mut results = vec![hostile.clone(); reads.len()];
                results[0] = os_release;
                let mut lines =
                    run_batch(&library, &checks, Some("strict"), &reads, results, TODAY);
                assert_eq!(lines.len(), 1);
                assert_eq!(lines[0].state, "check_failed");
                // A line of an earlier version holds the whole values.
                if let Ok(value) = &hostile {
                    for result in lines[0].outputs["results"].as_array_mut().unwrap() {
                        let result = result.as_object_mut().unwrap();
                        for key in ["value_head", "bytes", "sha256"] {
                            result.remove(key);
                        }
                        result.insert("value".into(), json!(value));
                    }
                }
                let bytes = lines[0].entry("web-1", "fp").to_string().len();
                assert!(bytes <= max, "{bytes}");
            }
        }
    }

    /// The `n`th of the shortest names, each a different one, that a group and a relative folder can
    /// have. A double quote takes two bytes in JSON, and it is the first of them.
    fn short_name(mut n: usize) -> String {
        let letters: Vec<char> = ('"'..='~').filter(|c| !"\\+-/".contains(*c)).collect();
        let mut name = String::new();
        loop {
            name.push(letters[n % letters.len()]);
            n /= letters.len();
            if n == 0 {
                return name;
            }
            n -= 1;
        }
    }

    /// One result of a fact whose field 1 is a free text takes at most its factor times
    /// `max_output`, with every line an item of a real check: as many of the shortest lines as fit,
    /// or one line whose field 1 fills the value with double quotes. The library gives an item once,
    /// so each line is another one.
    #[test]
    fn a_result_with_free_names_stays_within_its_factor() {
        let library = library();
        // The check, its fact, the `n`th short line, and the fields after the long field 1.
        type Row = (&'static str, Fact, fn(usize) -> String, &'static str);
        let rows: [Row; 5] = [
            (
                "accounts-gid-exists",
                Fact::Accounts,
                |n| format!("a {n} 0 / set 0 0 0 0 0 no no 0700 no no"),
                "0 0 / set 0 0 0 0 0 no no 0700 no no",
            ),
            (
                "accounts-gid-exists",
                Fact::Accounts,
                |n| format!("\" {n} 0 \" set 0 0 0 0 0 no no 0700 no no"),
                "0 0 \" set 0 0 0 0 0 no no 0700 no no",
            ),
            (
                "groups-gid0-only-root",
                Fact::Groups,
                |n| format!("{} 0 -", short_name(n)),
                "0 -",
            ),
            (
                "groups-gid0-only-root",
                Fact::Groups,
                |n| format!("{} 0 \"", short_name(n)),
                "0 \"",
            ),
            (
                "accounts-root-path",
                Fact::RootPath,
                |n| format!("{} relative - - -", short_name(n)),
                "relative - - -",
            ),
        ];
        for (id, fact, short_line, rest) in rows {
            // The helper counts the line feed after the value too.
            let max = fact.max_output() - 1;
            let mut short = short_line(0);
            for line in (1..).map(short_line) {
                if short.len() + 1 + line.len() > max {
                    break;
                }
                short.push('\n');
                short.push_str(&line);
            }
            let long = format!("{} {rest}", "\"".repeat(max - rest.len() - 1));
            assert_eq!(long.len(), max);
            for value in [short, long] {
                let start = &value[..60];
                assert!(fact.can_print(&value), "{id} {start}");
                let mut fake =
                    Fake::new(&[("os_release", Ok("debian 13")), (fact.name(), Ok(&value))]);
                let lines = run_ids(&library, &[id], &mut fake);
                let outputs = &lines[0].outputs;
                let items = outputs["items"].as_array().unwrap();
                assert_eq!(items.len(), value.lines().count(), "{id} {start}");
                // The line holds the start of the value, and the items come from all of it.
                let result = &outputs["results"][0];
                assert!(result.get("value").is_none(), "{id} {start}");
                let head = result["value_head"].as_str().unwrap();
                assert!(head.len() <= WHOLE_VALUE_BYTES && value.starts_with(head));
                assert_eq!(result["bytes"], value.len());
                assert_eq!(result["sha256"], sha256_hex(value.as_bytes()));
                // A line of an earlier version holds the whole value.
                let bytes = json!({"items": items, "results": [{"value": value}]})
                    .to_string()
                    .len();
                let factor = usize::try_from(gateway::limits::result_factor(fact)).unwrap();
                let bound = fact.max_output() * factor;
                // The key names of one result, which the room of the test above holds.
                let names = 128;
                assert!(bytes <= bound + names, "{id} {start}: {bytes} > {bound}");
            }
        }
    }

    /// The bytes of one result whose value repeats the line up to the `max_output` of the fact, with
    /// every line an item of the check. The real check gives the item of one line in the form that is
    /// measured.
    fn largest_result(id: &str, fact: Fact, line: &str, key: &str) -> u64 {
        assert!(fact.can_print(line), "{line}");
        let count = fact.max_output() / (line.len() + 1);
        let value = vec![line; count].join("\n");
        let fields: Vec<&str> = line.split(' ').collect();
        let item = json!({"key": key, "fields": fields});
        let library = library();
        let read = library.check(id).unwrap().needed_reads().remove(0);
        let words = [&[fact.name().to_string()], read.words.as_slice()].concat();
        let mut fake = Fake::new(&[
            ("os_release", Ok("debian 13")),
            (&words.join(" "), Ok(line)),
        ]);
        let lines = run_ids(&library, &[id], &mut fake);
        assert_eq!(lines[0].outputs["items"], json!([item]));
        let result = json!({"items": vec![item; count], "results": [{"value": value}]});
        result.to_string().len() as u64
    }

    /// The longest name of a service, of characters that take 2 bytes in JSON.
    fn longest_service() -> String {
        format!("{}.service", "\\".repeat(255 - ".service".len()))
    }

    /// One result of `listening_ports` takes at most its factor times its value.
    #[test]
    fn a_result_of_listening_ports_stays_within_its_factor() {
        let fact = Fact::ListeningPorts;
        let bound = fact.max_output() as u64 * gateway::limits::result_factor(fact);
        for unit in ["-", &longest_service()] {
            let line = format!("tcp 1 non-local {unit} no");
            let bytes = largest_result("firewall-open-ports-ruled", fact, &line, "tcp/1");
            assert!(bytes <= bound, "{bytes} > {bound}");
        }
    }

    /// One result of `glob_meta` takes at most its factor times its value. The longest file name of
    /// double quotes takes more than the factor of `listening_ports`, so the fact needs a larger one.
    #[test]
    fn a_result_of_glob_meta_stays_within_its_factor() {
        let fact = Fact::GlobMeta;
        let bound = fact.max_output() as u64 * gateway::limits::result_factor(fact);
        let bytes = |name: &str| {
            let path = format!("/etc/ssl/private/{name}");
            let line = format!("{path} file 0644 root root");
            largest_result("files-tls-private-keys", fact, &line, &path)
        };
        for name in ["a", "\\134", &"\"".repeat(255)] {
            let bytes = bytes(name);
            assert!(bytes <= bound, "{bytes} > {bound}");
        }
        let bytes = bytes(&"\"".repeat(255));
        let bound = fact.max_output() as u64 * gateway::limits::result_factor(Fact::ListeningPorts);
        assert!(bytes > bound, "{bytes} <= {bound}");
        // The lines of `sshd_host_keys` have the same form.
        assert_eq!(
            gateway::limits::result_factor(Fact::SshdHostKeys),
            gateway::limits::result_factor(fact)
        );
    }

    /// One result of `active_units` takes at most its factor times its value. With the longest names
    /// it takes more than the factor of `listening_ports`, so the fact needs a larger one.
    #[test]
    fn a_result_of_active_units_stays_within_its_factor() {
        let fact = Fact::ActiveUnits;
        let max = fact.max_output() as u64;
        let bytes = |id: &str, name: &str, rest: &str| {
            largest_result(id, fact, &format!("{name} {rest}"), name)
        };
        let longest = longest_service();
        for name in ["a.service", &longest] {
            for (id, rest) in [
                ("service-failed-units", "- failed failed 0"),
                ("service-restart-loop", "- active running 6"),
            ] {
                let bytes = bytes(id, name, rest);
                let bound = max * gateway::limits::result_factor(fact);
                assert!(bytes <= bound, "{id}: {bytes} > {bound}");
            }
        }
        let bytes = bytes("service-failed-units", &longest, "- failed failed 0");
        let bound = max * gateway::limits::result_factor(Fact::ListeningPorts);
        assert!(bytes > bound, "{bytes} <= {bound}");
    }

    /// A value of `scan` with these lines, sorted by class, and this last line. The class `cut` has
    /// `more` lines that did not print.
    pub(crate) fn scan_value(lines: &[String], (cut, more): (&str, usize), last: &str) -> String {
        let mut value = String::new();
        for class in SCAN_CLASSES {
            let own = lines.iter().filter(|l| l.split(' ').next() == Some(class));
            let own: Vec<&String> = own.collect();
            for line in &own {
                value += &format!("{line}\n");
            }
            let count = own.len() + if class == cut { more } else { 0 };
            value += &format!(
                "count {class} {count}\nsha256 {class} {}\n",
                "0a".repeat(32)
            );
        }
        value + "count left_out 0\n" + last
    }

    /// The value with this section of the left-out mounts.
    fn with_left_out(value: &str, paths: &[String], count: usize) -> String {
        let lines: String = paths.iter().map(|p| format!("left_out {p}\n")).collect();
        value.replacen(
            "count left_out 0\n",
            &format!("{lines}count left_out {count}\n"),
            1,
        )
    }

    /// An area file with the check `a-scan` of this class and condition, and the check `b-ssh`, whose
    /// read comes after the one of the scan in the order of the ids.
    pub(crate) fn scan_area(class: &str, condition: &str) -> String {
        let check = |id: &str, read: &str| {
            format!(
                "\n[[check]]\nid = \"{id}\"\ntitle = \"The files are right\"\nadvice = \"Some advice.\"\n\
                 read = [{{ {read} }}]\n"
            )
        };
        format!(
            "[defaults]\narea = \"files\"\nclass = \"human-only\"\ndistributions = [\"debian 13\"]\n\
             profiles = [\"strict\"]\nexposure = \"hardening\"\n{}{}",
            check(
                "a-scan",
                &format!(
                    "fact = \"scan\", scan_class = \"{class}\", finding_when = {{ {condition} }}"
                )
            ),
            check(
                "b-ssh",
                "fact = \"ssh_password_login\", finding_when = { equals = \"enabled\" }"
            ),
        )
    }

    /// A line holds only the start of a long value, so the end of the scan and the counts of a class
    /// can be missing there. The object `scan` says why a scan has no result and what its finding lacks.
    #[test]
    fn a_line_of_a_scan_says_whether_it_is_whole() {
        let lines = |class: &str, count: usize, rest: &str| -> Vec<String> {
            let line = |n| format!("{class} {rest} /srv/{n}{}", "x".repeat(100));
            (0..count).map(line).collect()
        };
        let writable = lines("world_writable", 2000, "0666 root root");
        let verified = lines("setuid", 200, "4755 root root passwd verified");
        let unknown = [
            verified.clone(),
            lines("setuid", 3, "4755 a a none unknown"),
        ]
        .concat();
        let unresolved = [lines("unowned", 1, "1 1"), lines("unresolved", 200, "2 2")].concat();
        let state = "any_line = { 5 = { equals = \"modified\" } }";
        let all = "not_empty = true";
        let whole = ("", 0);
        for (class, condition, value, wanted, scan) in [
            (
                "world_writable",
                all,
                scan_value(&writable, ("world_writable", 1), "incomplete output_limit"),
                ("finding", None),
                json!({"end": "output_limit", "lines": 2000, "count": 2001, "left_out": []}),
            ),
            (
                "unread",
                all,
                scan_value(&writable, whole, "incomplete deadline"),
                ("not_checked", Some("scan_incomplete")),
                json!({"end": "deadline", "lines": 0, "count": 0, "left_out": []}),
            ),
            (
                "setuid",
                state,
                scan_value(&verified, ("setuid", 1), "complete"),
                ("not_checked", Some("scan_incomplete")),
                json!({"end": "complete", "lines": 200, "count": 201, "unknown": 0, "left_out": []}),
            ),
            (
                "setuid",
                state,
                scan_value(&unknown, whole, "complete"),
                ("not_checked", Some("scan_incomplete")),
                json!({"end": "complete", "lines": 203, "count": 203, "unknown": 3, "left_out": []}),
            ),
            (
                "unowned",
                all,
                with_left_out(
                    &scan_value(&unresolved, whole, "complete"),
                    &["/mnt/a".to_string()],
                    3,
                ),
                ("finding", None),
                json!({"end": "complete", "lines": 1, "count": 1, "unresolved": 200,
                    "left_out": ["/mnt/a"], "left_out_more": 2}),
            ),
        ] {
            assert!(value.len() > WHOLE_VALUE_BYTES);
            let library = Library::parse_area("files", &scan_area(class, condition)).unwrap();
            let mut fake = Fake::new(&[("os_release", Ok("debian 13")), ("scan", Ok(&value))]);
            let line = run_ids(&library, &["a-scan"], &mut fake).remove(0);
            assert_eq!((line.state, line.reason.as_deref()), wanted, "{class}");
            let result = &line.outputs["results"][0];
            assert!(result["value_head"].is_string(), "{class}");
            let mut scan = scan;
            scan["class"] = json!(class);
            assert_eq!(result["scan"], scan);
        }
        // A read that failed says nothing of a class.
        let library = Library::parse_area("files", &scan_area("unread", all)).unwrap();
        let mut fake = Fake::new(&[("os_release", Ok("debian 13")), ("scan", Ok("complete"))]);
        let line = run_ids(&library, &["a-scan"], &mut fake).remove(0);
        assert_eq!(line.reason.as_deref(), Some("unexpected_value"));
        assert!(line.outputs["results"][0].get("scan").is_none());
    }

    /// The scan comes last, so a slow one costs no other read its result, and it has the excluded
    /// paths of the target.
    #[test]
    fn the_scan_is_the_last_read() {
        let area = scan_area("unread", "not_empty = true");
        let library = Library::parse_area("files", &area).unwrap();
        let checks = library.profile("strict").unwrap();
        let exclude = ["/srv/a".to_string(), "/srv/b".to_string()];
        let wanted = ["os_release", "ssh_password_login", "scan /srv/a /srv/b"];
        assert_eq!(words(&batch_reads(&library, &checks, &exclude)), wanted);
        let mut fake = Fake::new(&[("os_release", Ok("debian 13"))]);
        let read = |f: &str, a: Option<&str>| fake.read(f, a);
        let lines = run(&library, &checks, &exclude, read, TODAY);
        assert_eq!(fake.calls, wanted);
        assert_eq!(lines[0].outputs["results"][0]["argument"], "/srv/a /srv/b");
    }

    /// The command line refuses a longer line and a longer answer. The longest finding of a scan has
    /// 2000 lines that fill the value, with paths of double quotes, which take two bytes in JSON.
    #[test]
    fn the_largest_finding_of_a_scan_stays_within_the_limits() {
        let start = |n: usize| format!("world_writable 0666 root root /{n:04}");
        // The section takes its space from the classes, and its paths are in the line too.
        let bytes = MAX_LEFT_OUT_BYTES / MAX_LEFT_OUT;
        let mounts = vec![format!("/{}", "\"".repeat(bytes - 11)); MAX_LEFT_OUT];
        let full = |value: &str| with_left_out(value, &mounts, 9999);
        let rest = full(&scan_value(&[], ("", 0), "complete")).len();
        let room = Fact::Scan.max_output() - 1 - rest;
        let quotes = room / MAX_CLASS_LINES - start(0).len() - 1;
        let lines = (0..MAX_CLASS_LINES).map(|n| start(n) + &"\"".repeat(quotes));
        let value = full(&scan_value(&lines.collect::<Vec<_>>(), ("", 0), "complete"));
        assert!(value.len() < Fact::Scan.max_output());
        assert!(value.len() > Fact::Scan.max_output() - 8 * 1024);
        let area = scan_area("world_writable", "not_empty = true");
        let library = Library::parse_area("files", &area).unwrap();
        let mut fake = Fake::new(&[("os_release", Ok("debian 13")), ("scan", Ok(&value))]);
        let line = run_ids(&library, &["a-scan"], &mut fake).remove(0);
        assert_eq!(line.items.len(), MAX_CLASS_LINES);
        let bytes = line.entry("web-1", "fp").to_string().len() as u64;
        assert!(bytes > 7 * 1024 * 1024, "{bytes}");
        assert!(
            bytes + 64 * 1024 <= gateway::limits::MAX_LINE_BYTES,
            "{bytes}"
        );
        const { assert!(gateway::limits::MAX_LINE_BYTES < gateway::limits::MAX_RESPONSE) };
    }
}
