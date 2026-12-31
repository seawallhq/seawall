//! `status`: reads the latest state of each check from the record, without the gateway, and the
//! target names of the scope file, because a target that has left it does not count. With
//! `--run <corr>`, it asks the gateway instead about one run of `check` or `retest`: the run's
//! state, each target's line and, with `--results --target <name>`, that target's lines. `check`
//! and `retest` follow their run with the same request.
//!
//! The gateway gives the lines of a target in pages. [`Pages`] asks for them one after the other
//! and holds the gateway to the number of lines that it gave first, so a gateway that repeats a
//! page, goes back or never ends gives `bad_response`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use checks::{Fact, LeftOut, Library};
use serde_json::{Map, Value};

use crate::commands::check::{cannot_tell_place, check_check_item, check_line};
use crate::gateway::{Limits, ask_map, refusal, str_of, with_reason};
use crate::output::{Outcome, print_line};
use crate::record::{RETRY_DELAY, record_failure};

/// The read timeout of a request that makes the gateway read its whole record. One read of a
/// record of 1 GiB takes up to a minute on a laptop. It does not depend on the checks.
pub(crate) const RECORD_READ_TIMEOUT: Duration = Duration::from_secs(600);

/// `status` of a run without results: a few lines per target.
pub(crate) const STATUS_LIMITS: Limits = Limits {
    read_timeout: RECORD_READ_TIMEOUT,
    max_response: 1024 * 1024,
    timeout_hint: "The gateway can still be reading the record",
};

/// `status` of a run with a page of the results of one target.
const PAGE_LIMITS: Limits = Limits {
    read_timeout: RECORD_READ_TIMEOUT,
    max_response: gateway::limits::MAX_RESPONSE,
    timeout_hint: "The gateway can still be reading the record",
};

/// The most lines of one target that the command line takes from a gateway. A library has some
/// hundred checks.
const MAX_TARGET_LINES: u64 = 10_000;

/// The key of the number of checks that have no rule for the release of a target, in the lines of the
/// record and in the answers of the gateway.
pub(crate) const WITHOUT_RULE: &str = "checks_without_rule";

/// The key of the number of clean checks of a target whose scan left out folders, in the answer to
/// `status` of a run.
const CLEAN_WITH_LEFT_OUT: &str = "clean_with_left_out";

/// How long the command line reads the pages of `targets` targets before it gives up: one hour,
/// plus one request at its read timeout for each target.
pub(crate) fn pages_bound(targets: usize) -> Duration {
    Duration::from_secs(3600) + RECORD_READ_TIMEOUT * u32::try_from(targets).unwrap_or(u32::MAX)
}

/// The answer to `status` of a run, in the form that [`parse_run_status`] checked.
#[derive(Debug)]
pub(crate) struct RunStatus(Map<String, Value>);

impl RunStatus {
    /// `running`, `complete`, `stopped` or `interrupted`.
    pub(crate) fn state(&self) -> &str {
        str_of(self.0.get("state"))
    }

    /// The exit code of the run so far, 0 or 1.
    pub(crate) fn exit(&self) -> u8 {
        u8::from(self.0.get("exit").and_then(Value::as_u64) != Some(0))
    }

    /// Each target's line: `target`, `profile`, `progress`, `counts`, `gate` and `no_checks`.
    pub(crate) fn targets(&self) -> &[Value] {
        self.0
            .get("targets")
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice)
    }

    /// The entries of one target's lines, when the request asked for its results.
    pub(crate) fn lines(&self) -> &[Value] {
        self.0
            .get("lines")
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice)
    }

    pub(crate) fn fingerprint(&self) -> Option<String> {
        self.0
            .get("fingerprint")
            .and_then(Value::as_str)
            .map(str::to_string)
    }

    /// The index of the line after this page, or `None` when the target has no further line now.
    /// The error is the text for `bad_response`: the page is not the one from `from` on, or it
    /// says that lines follow and holds none, or `next` is not the index after its lines.
    fn next(&self, from: usize) -> Result<Option<usize>, String> {
        let index = |key: &str| {
            let value = self.0.get(key)?;
            Some(value.as_u64().and_then(|n| usize::try_from(n).ok()))
        };
        if index("from") != Some(Some(from)) {
            return Err(format!("the page does not start at the line {from}"));
        }
        if !self.0.get("lines").is_some_and(Value::is_array) {
            return Err("the page has no lines array".into());
        }
        match (self.0.get("next"), index("next")) {
            (Some(Value::Null), _) => Ok(None),
            (_, Some(Some(next))) if next > from && next == from + self.lines().len() => {
                Ok(Some(next))
            }
            _ => Err(format!(
                "the next of the page from the line {from} is not the line after it"
            )),
        }
    }

    /// Takes the entries out of a page.
    pub(crate) fn take_lines(&mut self) -> Vec<Value> {
        match self.0.get_mut("lines") {
            Some(Value::Array(lines)) => std::mem::take(lines),
            _ => Vec::new(),
        }
    }
}

/// The number of lines of a target of a run: the sum of its `counts`. The error is the text for
/// `bad_response`.
pub(crate) fn line_count(item: &Value) -> Result<usize, String> {
    let name = str_of(item.get("target"));
    let sum = item
        .get("counts")
        .and_then(Value::as_object)
        .and_then(|counts| {
            counts
                .values()
                .try_fold(0u64, |sum, n| Some(sum.saturating_add(n.as_u64()?)))
        })
        .ok_or_else(|| format!("the target {name} has no counts"))?;
    if sum > MAX_TARGET_LINES {
        return Err(format!(
            "the target {name} has {sum} lines, and {MAX_TARGET_LINES} is the most"
        ));
    }
    usize::try_from(sum).map_err(|e| e.to_string())
}

fn bad_response(detail: String) -> Outcome {
    Outcome::failure("bad_response", detail, None)
}

/// The end of the time that a command has for its pages.
#[derive(Clone, Copy)]
pub(crate) struct PagesEnd {
    at: Instant,
    bound: Duration,
}

impl PagesEnd {
    pub(crate) fn after(bound: Duration) -> PagesEnd {
        PagesEnd {
            at: Instant::now() + bound,
            bound,
        }
    }
}

/// The results of one target of a run, page by page. The number of lines is fixed before the
/// second request, so the loop ends whatever the gateway answers.
pub(crate) struct Pages<'a> {
    socket: &'a Path,
    corr: &'a str,
    target: &'a str,
    /// The number of lines still to come, or `None` before a first page that gives the count.
    left: Option<usize>,
    /// Whether the first page was asked for.
    asked: bool,
    /// The index of the next wanted line.
    from: usize,
    /// The run was going when the count was given, so the target can have more lines than that.
    /// The pages end at the count.
    running: bool,
    /// The fingerprints of the lines so far. No two lines of a record have the same one.
    seen: HashSet<String>,
    end: PagesEnd,
}

impl<'a> Pages<'a> {
    /// The pages of a target of a run that has ended, with the number of its lines from
    /// [`line_count`]. With `None`, the first page gives the number.
    pub(crate) fn new(
        socket: &'a Path,
        corr: &'a str,
        target: &'a str,
        count: Option<usize>,
        end: PagesEnd,
    ) -> Pages<'a> {
        Pages {
            socket,
            corr,
            target,
            left: count,
            asked: false,
            from: 0,
            running: false,
            seen: HashSet::new(),
            end,
        }
    }

    /// The next page, or `None` after the last one. There is always a first page, also for a
    /// target with no line.
    pub(crate) fn next(&mut self) -> Result<Option<RunStatus>, Outcome> {
        if self.asked && self.left == Some(0) {
            return Ok(None);
        }
        self.asked = true;
        if Instant::now() >= self.end.at {
            let detail = format!(
                "the results did not arrive within {} seconds",
                self.end.bound.as_secs()
            );
            return Err(Outcome::failure("run_timeout", detail, None));
        }
        let page = run_status(self.socket, self.corr, Some((self.target, self.from)))?;
        self.checked(page).map(Some).map_err(bad_response)
    }

    /// Holds a page to the count and to the pages before it, and cuts the lines past the count of
    /// a run that was going.
    fn checked(&mut self, mut page: RunStatus) -> Result<RunStatus, String> {
        let next = page.next(self.from)?;
        let left = match self.left {
            Some(left) => left,
            None => {
                self.running = page.state() == "running";
                let item = page
                    .targets()
                    .iter()
                    .find(|item| str_of(item.get("target")) == self.target);
                line_count(item.ok_or("the page does not list its target")?)?
            }
        };
        let mut lines = page.take_lines();
        if !self.running && (lines.len() > left || (lines.len() == left && next.is_some())) {
            return Err("the target has more lines than its counts".into());
        }
        lines.truncate(left);
        if lines.len() < left && next.is_none() {
            return Err("the target has fewer lines than its counts".into());
        }
        for line in &lines {
            let fingerprint = line.get("fingerprint").and_then(Value::as_str);
            let fingerprint = fingerprint.ok_or("a line has no string fingerprint")?;
            if !self.seen.insert(fingerprint.to_string()) {
                return Err("a line came twice".into());
            }
        }
        self.left = Some(left - lines.len());
        self.from += lines.len();
        page.0.insert("lines".into(), Value::Array(lines));
        Ok(page)
    }
}

/// The results that a command got so far. As text, each page is printed and dropped. For
/// `--json`, which prints one object at the end, all entries are kept.
pub(crate) struct Results {
    as_json: bool,
    /// The entries of all pages, for `--json` only.
    pub(crate) entries: Vec<Value>,
    /// Whether every line so far is `clean`.
    pub(crate) all_clean: bool,
    /// The fingerprint of the last line.
    pub(crate) last_line: Option<String>,
    /// The fingerprint of the last answer.
    pub(crate) last_answer: Option<String>,
}

impl Results {
    pub(crate) fn new(as_json: bool) -> Results {
        Results {
            as_json,
            entries: Vec::new(),
            all_clean: true,
            last_line: None,
            last_answer: None,
        }
    }

    pub(crate) fn add(&mut self, page: &mut RunStatus) {
        self.last_answer = page.fingerprint();
        for line in page.take_lines() {
            self.all_clean &= str_of(line.get("state")) == "clean";
            self.last_line = Some(str_of(line.get("fingerprint")).to_string());
            if self.as_json {
                self.entries.push(line);
            } else {
                print_line(&check_line(&line));
            }
        }
    }
}

/// Asks the gateway `status` of the run `corr`, with the page of the results of a target from a
/// line on when `page` gives both. The error is the outcome of a refusal, such as `unknown_run`,
/// of a failed exchange or of a bad response.
pub(crate) fn run_status(
    socket: &Path,
    corr: &str,
    page: Option<(&str, usize)>,
) -> Result<RunStatus, Outcome> {
    let mut request = Map::new();
    request.insert("op".into(), Value::from("status"));
    request.insert("corr".into(), Value::from(corr));
    let limits = match page {
        Some((name, from)) => {
            request.insert("results".into(), Value::Bool(true));
            request.insert("target".into(), Value::from(name));
            request.insert("from".into(), Value::from(from));
            &PAGE_LIMITS
        }
        None => &STATUS_LIMITS,
    };
    let response = ask_map(socket, request, limits)?;
    if let Some(outcome) = refusal(&response, "status") {
        return Err(outcome);
    }
    check_run_status(response).map_err(bad_response)
}

/// Parses an answer to `status` of a run and checks its form.
#[cfg(test)]
pub(crate) fn parse_run_status(line: &[u8]) -> Result<RunStatus, String> {
    check_run_status(crate::gateway::parse_gateway(line)?)
}

/// Checks the form of an accepted answer to `status` of a run: a string `corr` and `state`,
/// `exit` 0 or 1, a `targets` array of objects with a string `target` and `progress` and, when
/// there, the numbers `checks_without_rule` and `clean_with_left_out`, and, when there, a `lines` array of entries in the form of
/// a `check` answer.
fn check_run_status(map: Map<String, Value>) -> Result<RunStatus, String> {
    if !map.get("corr").is_some_and(Value::is_string)
        || !map.get("state").is_some_and(Value::is_string)
    {
        return Err("the status of the run has no string corr or state".into());
    }
    if !matches!(map.get("exit").and_then(Value::as_u64), Some(0 | 1)) {
        return Err("the status of the run has no exit 0 or 1".into());
    }
    let Some(targets) = map.get("targets").and_then(Value::as_array) else {
        return Err("the status of the run has no targets array".into());
    };
    for item in targets {
        if !item.get("target").is_some_and(Value::is_string)
            || !item.get("progress").is_some_and(Value::is_string)
        {
            return Err("a target of the run has no string target or progress".into());
        }
        for key in [WITHOUT_RULE, CLEAN_WITH_LEFT_OUT] {
            if item.get(key).is_some_and(|n| !n.is_u64()) {
                return Err(format!("a target of the run has no valid {key}"));
            }
        }
    }
    if let Some(lines) = map.get("lines") {
        let Some(lines) = lines.as_array() else {
            return Err("the lines of the run are not an array".into());
        };
        lines.iter().try_for_each(check_check_item)?;
    }
    Ok(RunStatus(map))
}

/// The text line of a target of a run: `<target> <profile> <state> [<reason>]` for a target
/// stopped at the gate, `<target> <profile> clean=<n> finding=<n> check_failed=<n>
/// not_checked=<n> [<reason>]` for a target that is done, the same with `partial` before the counts
/// for a target with some lines missing, and `<target> <profile> <progress>` otherwise. The reason
/// after the counts is that of `no_checks`, the target line. An older gateway sends no such field.
pub(crate) fn target_text(item: &Value) -> String {
    let name = str_of(item.get("target"));
    let profile = item.get("profile").and_then(Value::as_str).unwrap_or("-");
    if let Some(gate) = item.get("gate").filter(|g| g.is_object()) {
        return with_reason(
            format!("{name} {profile} {}", str_of(gate.get("state"))),
            gate,
        );
    }
    let mark = match str_of(item.get("progress")) {
        "done" => "",
        "partial" => "partial ",
        progress => return format!("{name} {profile} {progress}"),
    };
    let count = |state: &str| {
        item.get("counts")
            .and_then(|c| c.get(state))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };
    let text = format!(
        "{name} {profile} {mark}clean={} finding={} check_failed={} not_checked={}",
        count("clean"),
        count("finding"),
        count("check_failed"),
        count("not_checked")
    );
    match item.get("no_checks").filter(|n| n.is_object()) {
        Some(no_checks) => with_reason(text, no_checks),
        None => text,
    }
}

/// The text line of a target on whose release checks of the library have no rule.
pub(crate) fn without_rule_text(target: &str, number: u64) -> String {
    let checks = match number {
        1 => "1 check of the library has",
        _ => &format!("{number} checks of the library have"),
    };
    format!("{target} {checks} no rule for this release")
}

/// The text line of a target with clean checks whose scan left out folders.
fn left_out_text(target: &str, number: u64) -> String {
    format!("{target} {number} of the clean checks left out folders")
}

/// The text lines of a target of a run: [`target_text`], then [`without_rule_text`] and
/// [`left_out_text`], each when the target has its number.
pub(crate) fn target_lines(item: &Value) -> Vec<String> {
    let name = str_of(item.get("target"));
    let number = |key: &str| item.get(key).and_then(Value::as_u64);
    let without_rule = number(WITHOUT_RULE).map(|n| without_rule_text(name, n));
    let left_out = number(CLEAN_WITH_LEFT_OUT).map(|n| left_out_text(name, n));
    [Some(target_text(item)), without_rule, left_out]
        .into_iter()
        .flatten()
        .collect()
}

/// `status --run <corr>`: one `status` request to the gateway, or one for each page of the
/// results of a target. It prints `run <corr> <state>`, each target's line and, with a target,
/// that target's lines, and exits with the run's `exit`.
pub(crate) fn run(socket: &Path, corr: &str, target: Option<&str>, as_json: bool) -> Outcome {
    let result = match target {
        None => run_status(socket, corr, None),
        Some(name) => {
            let end = PagesEnd::after(pages_bound(1));
            run_results(&mut Pages::new(socket, corr, name, None, end), as_json)
        }
    };
    let status = match result {
        Ok(status) => status,
        Err(outcome) => return outcome,
    };
    // With results, the text is printed already.
    let lines = match target {
        None => head(&status),
        Some(_) => Vec::new(),
    };
    let fingerprint = status.fingerprint();
    let code = status.exit();
    Outcome {
        json: status.0,
        lines,
        error_text: None,
        fingerprint,
        code,
    }
}

/// The text lines of a run before its results: `run <corr> <state>` and each target's line.
fn head(status: &RunStatus) -> Vec<String> {
    let corr = str_of(status.0.get("corr"));
    let mut lines = vec![format!("run {corr} {}", status.state())];
    lines.extend(status.targets().iter().flat_map(target_lines));
    lines
}

/// The first page of a run's results with the entries of every page: what one page would give, so
/// it has no `from` and no `next`. As text, it prints the lines of each page as it arrives, and
/// the entries stay empty.
fn run_results(pages: &mut Pages, as_json: bool) -> Result<RunStatus, Outcome> {
    let mut results = Results::new(as_json);
    let mut first: Option<RunStatus> = None;
    while let Some(mut page) = pages.next()? {
        if first.is_none() && !as_json {
            head(&page).iter().for_each(|line| print_line(line));
        }
        results.add(&mut page);
        first.get_or_insert(page);
    }
    // There is always a first page.
    let mut status = first.ok_or_else(|| bad_response("no page".into()))?;
    status.0.remove("from");
    status.0.remove("next");
    status.0.insert("lines".into(), results.entries.into());
    Ok(status)
}

/// The latest state of one check on one target, from its record line.
#[derive(Debug, PartialEq)]
struct CheckState {
    state: String,
    reason: Option<String>,
    /// The file and the line after the reason `cannot_tell`.
    place: Option<String>,
    /// What the scan of a clean check left out.
    left_out: LeftOut,
    seq: Value,
    time: Value,
}

impl CheckState {
    /// The state `not_checked` of a whole target. No record line stands behind it, so it has no
    /// `seq` and no `time`.
    fn of_target(reason: &str) -> CheckState {
        CheckState {
            state: "not_checked".to_string(),
            reason: Some(reason.to_string()),
            place: None,
            left_out: LeftOut::default(),
            seq: Value::Null,
            time: Value::Null,
        }
    }
}

/// The check column of the target line, which has no check id. `-` is never a check id.
const TARGET_LINE: &str = "-";

/// The run of `check` whose `started` line was read last, until its end line.
#[derive(Debug)]
struct OpenRun {
    corr: String,
    /// The targets with a check line or the target line in this run, and whether it gave the target
    /// line.
    targets: BTreeMap<String, bool>,
}

/// The latest line of each pair of target and check id, sorted by target and then check id, and
/// which targets had a full check.
#[derive(Debug)]
struct Latest {
    states: BTreeMap<(String, String), CheckState>,
    /// The targets that a run of `check` or `retest` named in its `started` line.
    named: BTreeSet<String>,
    open: Option<OpenRun>,
    /// The targets with a full check: a complete run of `check` gave them check lines and no target
    /// line. A later complete run that gives the target line takes a target out again.
    fully_checked: BTreeSet<String>,
    /// The number of checks with no rule for the release of each target, from its newest check line
    /// with a known distribution. A target whose line has no number is not here.
    without_rule: BTreeMap<String, u64>,
    /// The built-in library, or `None` when it does not load.
    library: Option<Library>,
}

impl Latest {
    fn new(library: Option<Library>) -> Latest {
        Latest {
            states: BTreeMap::new(),
            named: BTreeSet::new(),
            open: None,
            fully_checked: BTreeSet::new(),
            without_rule: BTreeMap::new(),
            library,
        }
    }

    /// Whether a line of this check shows that the target has checks for its release, so that its
    /// target line no longer holds. The line of a check that runs on every release does not show
    /// it. The line of a check that the library does not have, as in an old record, does. Without
    /// a library, no line does, so the target line stays.
    fn replaces_the_target_line(&self, check: &str) -> bool {
        self.library.as_ref().is_some_and(|library| {
            library
                .check(check)
                .is_none_or(|check| check.names_exact_releases())
        })
    }

    /// Takes a `run` line of the gateway. A run of `retest` gives only the names of its targets,
    /// because it runs a part of the checks and can go beside a run of `check`.
    fn run(&mut self, line: &Value) {
        let started = line.pointer("/outputs/phase") == Some(&Value::from("started"));
        if started && let Some(targets) = line.pointer("/outputs/targets") {
            let names = targets.as_array().into_iter().flatten();
            self.named
                .extend(names.filter_map(Value::as_str).map(str::to_string));
        }
        if line.get("action") != Some(&Value::from("check")) {
            return;
        }
        let corr = line.get("corr").and_then(Value::as_str);
        if started {
            self.open = corr.map(|corr| OpenRun {
                corr: corr.to_string(),
                targets: BTreeMap::new(),
            });
            return;
        }
        let ended = self.open.take_if(|open| Some(open.corr.as_str()) == corr);
        if line.pointer("/outputs/phase") != Some(&Value::from("complete")) {
            return;
        }
        for (target, target_line) in ended.into_iter().flat_map(|run| run.targets) {
            if target_line {
                self.fully_checked.remove(&target);
            } else {
                self.fully_checked.insert(target);
            }
        }
    }

    /// Takes a `run` line as [`Latest::run`] says.
    ///
    /// Keeps the line when it is the result of one check on one target: kind `check`,
    /// component `gateway`, action `check` or `retest`, a string `target` and a string
    /// `outputs.check`. The target line of a target on which no check that names exact releases ran
    /// (`outputs.check` null and `outputs.checks` 0) counts as the pair of the target and `-`,
    /// until the line of such a check replaces it. Lines with action `fix_plan` do not count. A later line of the same
    /// pair replaces the earlier one. A reason that is not a string counts as null.
    fn add(&mut self, line: &Value) {
        let is = |key: &str, want: &str| line.get(key).and_then(Value::as_str) == Some(want);
        if !(is("component", "gateway") && (is("action", "check") || is("action", "retest"))) {
            return;
        }
        if is("kind", "run") {
            self.run(line);
        }
        if !is("kind", "check") {
            return;
        }
        let target_line = line.pointer("/outputs/check") == Some(&Value::Null)
            && line.pointer("/outputs/checks") == Some(&Value::from(0));
        let check = if target_line {
            Some(TARGET_LINE)
        } else {
            line.pointer("/outputs/check").and_then(Value::as_str)
        };
        let (Some(target), Some(check), Some(state)) = (
            line.get("target").and_then(Value::as_str),
            check,
            line.get("state").and_then(Value::as_str),
        ) else {
            return;
        };
        if is("action", "check")
            && let Some(open) = self.open.as_mut().filter(|open| is("corr", &open.corr))
        {
            *open.targets.entry(target.to_string()).or_default() |= target_line;
        }
        if !target_line && self.replaces_the_target_line(check) {
            self.states
                .remove(&(target.to_string(), TARGET_LINE.to_string()));
        }
        let outputs = &line["outputs"];
        let release = outputs["os_release"].as_str();
        if release.is_some_and(|value| Fact::OsRelease.can_print(value)) {
            match outputs[WITHOUT_RULE].as_u64() {
                Some(number) => self.without_rule.insert(target.to_string(), number),
                None => self.without_rule.remove(target),
            };
        }
        let reason = line.pointer("/outputs/reason").and_then(Value::as_str);
        let place = cannot_tell_place(reason, line.pointer("/outputs/results"));
        self.states.insert(
            (target.to_string(), check.to_string()),
            CheckState {
                state: state.to_string(),
                reason: reason.map(str::to_string),
                place: place.map(str::to_string),
                left_out: match state {
                    "clean" => LeftOut::of(&outputs["results"]),
                    _ => LeftOut::default(),
                },
                seq: line.get("seq").cloned().unwrap_or(Value::Null),
                time: line.get("time").cloned().unwrap_or(Value::Null),
            },
        );
    }

    /// Adds the pair of the target and `-` for each target with no full check, unless it has the
    /// target line.
    fn add_unchecked_targets(&mut self) {
        let with_lines = self.states.keys().map(|(target, _)| target);
        let unchecked: Vec<String> = with_lines
            .chain(&self.named)
            .filter(|target| !self.fully_checked.contains(*target))
            .cloned()
            .collect();
        for target in unchecked {
            self.states
                .entry((target, TARGET_LINE.to_string()))
                .or_insert_with(|| CheckState::of_target("no_complete_run"));
        }
    }

    /// Gives each target that is not in `scope` the pair of the target and `-` that says so, also in
    /// the place of its target line.
    fn mark_targets_out_of_scope(&mut self, scope: &BTreeSet<String>) {
        let targets: BTreeSet<String> = self.states.keys().map(|(t, _)| t.clone()).collect();
        for target in targets.difference(scope) {
            self.states.insert(
                (target.clone(), TARGET_LINE.to_string()),
                CheckState::of_target("not_in_scope"),
            );
            self.without_rule.remove(target);
        }
    }

    /// The outcome: one line per pair and per target with no full check, exit 0 when every one is
    /// `clean`. Before the first line of a target stands its number of checks with no rule for its
    /// release, when it has one, and the JSON has these numbers by target. The JSON of a target line
    /// has `check` null, as in `check --json`. A clean check whose scan left out folders names them, and
    /// stays clean. With the target
    /// names of the scope file, the lines of any other target do not count for the exit code. With
    /// the reason why the file cannot be read, every line counts, and the outcome gives the reason.
    fn outcome(
        mut self,
        scope: Option<Result<BTreeSet<String>, String>>,
        fingerprint: String,
    ) -> Outcome {
        self.add_unchecked_targets();
        let (scope, scope_error) = match scope {
            Some(Ok(scope)) => (Some(scope), None),
            Some(Err(detail)) => (None, Some(detail)),
            None => (None, None),
        };
        if let Some(scope) = &scope {
            self.mark_targets_out_of_scope(scope);
        }
        let mut lines = Vec::new();
        let mut checks = Vec::new();
        let mut all_clean = true;
        // The number of a target comes before its first line.
        let mut numbers = self.without_rule.clone();
        for ((target, check), entry) in self.states {
            if let Some(number) = numbers.remove(&target) {
                lines.push(without_rule_text(&target, number));
            }
            let counts = scope.as_ref().is_none_or(|scope| scope.contains(&target));
            all_clean &= !counts || entry.state == "clean";
            let left_out = entry.left_out.after_clean();
            let text = format!("{target} {check} {}{left_out}", entry.state);
            let words = [Some(text), entry.reason.clone(), entry.place];
            lines.push(words.into_iter().flatten().collect::<Vec<_>>().join(" "));
            let mut item = Map::new();
            item.insert("target".into(), Value::from(target));
            let check = (check != TARGET_LINE).then_some(check);
            item.insert("check".into(), Value::from(check));
            item.insert("state".into(), Value::from(entry.state));
            item.insert(
                "reason".into(),
                entry.reason.map_or(Value::Null, Value::from),
            );
            item.insert("seq".into(), entry.seq);
            item.insert("time".into(), entry.time);
            if let Some(left_out) = entry.left_out.answer() {
                item.insert("left_out".into(), left_out);
            }
            checks.push(Value::Object(item));
        }
        if let Some(detail) = &scope_error {
            lines.push(format!("scope file unreadable: {detail}"));
        }
        let mut fields = vec![
            ("checks", Value::from(checks)),
            ("scope_error", Value::from(scope_error)),
        ];
        if !self.without_rule.is_empty() {
            let numbers = self.without_rule.into_iter();
            let numbers: Map<String, Value> = numbers.map(|(t, n)| (t, n.into())).collect();
            fields.push((WITHOUT_RULE, Value::from(numbers)));
        }
        let mut outcome = Outcome::success(fields, lines, Some(fingerprint));
        outcome.code = if all_clean { 0 } else { 1 };
        outcome
    }
}

/// Reads the record in one pass with `read_chain`, once more after a short wait when it fails,
/// and prints the latest state of each check and target, and the targets with no full check. With a
/// scope file, the targets that it does not hold do not count for the exit code.
pub(crate) fn status(record: &Path, scope: Option<&Path>) -> Outcome {
    let read = || {
        let mut latest = Latest::new(Library::built_in().ok());
        evidence::read_chain(record, |line| latest.add(&line)).map(|fp| (latest, fp))
    };
    let result = read().or_else(|_| {
        thread::sleep(RETRY_DELAY);
        read()
    });
    match result {
        Ok((latest, fp)) => {
            let names = |scope: gateway::scope::Scope| {
                let targets = scope.targets.into_iter();
                targets.map(|target| target.name).collect()
            };
            let scope = scope.map(|path| gateway::scope::load(path).map(names));
            latest.outcome(scope, fp)
        }
        Err(e) => record_failure(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn built_in() -> Latest {
        Latest::new(Some(Library::built_in().unwrap()))
    }

    /// A record line as `read_chain` passes it, with the fields that `status` reads.
    fn record_line(seq: u64, kind: &str, action: &str, target: Value, outputs: Value) -> Value {
        let state = if kind == "refusal" {
            Value::Null
        } else {
            outputs
                .get("state")
                .cloned()
                .unwrap_or(Value::from("clean"))
        };
        serde_json::json!({
            "seq": seq,
            "time": format!("2026-12-18T00:00:{seq:02}Z"),
            "kind": kind,
            "component": "gateway",
            "target": target,
            "action": action,
            "outputs": outputs,
            "state": state,
        })
    }

    fn checked(seq: u64, target: &str, check: &str, state: &str, reason: Value) -> Value {
        let mut line = record_line(
            seq,
            "check",
            "check",
            Value::from(target),
            serde_json::json!({"check": check, "reason": reason, "results": []}),
        );
        line["state"] = Value::from(state);
        line
    }

    /// A `run` line on these targets.
    fn run_line(action: &str, corr: &str, phase: &str, targets: &[&str]) -> Value {
        let outputs = serde_json::json!({"phase": phase, "targets": targets});
        let mut line = record_line(0, "run", action, Value::Null, outputs);
        line["corr"] = Value::from(corr);
        line
    }

    /// The lines with this action and `corr`.
    fn with_run(action: &str, corr: &str, lines: &[Value]) -> Vec<Value> {
        let mut lines = lines.to_vec();
        for line in &mut lines {
            line["action"] = Value::from(action);
            line["corr"] = Value::from(corr);
        }
        lines
    }

    /// The lines of a run between its `started` line and the line of its end. With no end, the run
    /// was interrupted.
    fn run_of(
        action: &str,
        corr: &str,
        targets: &[&str],
        lines: &[Value],
        end: Option<&str>,
    ) -> Vec<Value> {
        let mut run = vec![run_line(action, corr, "started", targets)];
        run.extend(with_run(action, corr, lines));
        run.extend(end.map(|phase| run_line(action, corr, phase, targets)));
        run
    }

    fn complete(corr: &str, targets: &[&str], lines: &[Value]) -> Vec<Value> {
        run_of("check", corr, targets, lines, Some("complete"))
    }

    fn outcome_of(lines: &[Value]) -> Outcome {
        let mut latest = built_in();
        lines.iter().for_each(|line| latest.add(line));
        latest.outcome(None, FP.to_string())
    }

    /// A clean line of a check that names exact releases.
    fn clean(target: &str) -> Value {
        checked(1, target, "ssh-password-login", "clean", Value::Null)
    }

    fn gate(target: &str) -> Value {
        let outputs = serde_json::json!({"reason": "unreachable", "detail": "x"});
        record_line(1, "check", "check", Value::from(target), outputs)
    }

    fn target_line(target: &str) -> Value {
        let outputs = serde_json::json!({
            "check": null,
            "checks": 0,
            "reason": "no_checks_for_distribution",
            "state": "not_checked",
        });
        record_line(1, "check", "check", Value::from(target), outputs)
    }

    const CLEAN_1: &str = "web-1 ssh-password-login clean";
    const CLEAN_2: &str = "web-2 ssh-password-login clean";
    const UNCHECKED_1: &str = "web-1 - not_checked no_complete_run";
    const UNCHECKED_2: &str = "web-2 - not_checked no_complete_run";

    /// Each target of a run that had no full check has its own line, so `status` is not clean.
    #[test]
    fn a_target_without_a_full_check_is_not_clean() {
        let both = ["web-1", "web-2"];
        let first = [clean("web-1")];
        let cut = |end| run_of("check", "r1", &both, &first, end);
        let retest = |lines: &[Value], end| run_of("retest", "t1", &both, lines, end);
        let full = complete("r1", &["web-1"], &first);
        let cases: [(&str, Vec<Value>, &[&str]); 14] = [
            (
                "a retest of an earlier gateway, with no run line",
                with_run("retest", "t1", &first),
                &[UNCHECKED_1, CLEAN_1],
            ),
            (
                "a complete retest",
                retest(&[clean("web-1"), clean("web-2")], Some("complete")),
                &[UNCHECKED_1, CLEAN_1, UNCHECKED_2, CLEAN_2],
            ),
            (
                "check lines with no run line",
                first.to_vec(),
                &[UNCHECKED_1, CLEAN_1],
            ),
            (
                "a stopped first run that did not reach web-2",
                cut(Some("stopped")),
                &[UNCHECKED_1, CLEAN_1, UNCHECKED_2],
            ),
            (
                "an interrupted first run that did not reach web-2",
                cut(None),
                &[UNCHECKED_1, CLEAN_1, UNCHECKED_2],
            ),
            (
                "an interrupted first run, and the end line of another run",
                [cut(None), vec![run_line("check", "r2", "complete", &both)]].concat(),
                &[UNCHECKED_1, CLEAN_1, UNCHECKED_2],
            ),
            (
                "a complete run with a gate line only for web-2",
                complete("r1", &both, &[clean("web-1"), gate("web-2")]),
                &[CLEAN_1, UNCHECKED_2],
            ),
            (
                "the same after a retest that reached web-2",
                [
                    retest(&[clean("web-2")], Some("complete")),
                    complete("r1", &both, &[clean("web-1"), gate("web-2")]),
                ]
                .concat(),
                &[CLEAN_1, UNCHECKED_2, CLEAN_2],
            ),
            (
                "a retest with a gate line only for web-2",
                [
                    full.clone(),
                    retest(&[clean("web-1"), gate("web-2")], Some("complete")),
                ]
                .concat(),
                &[CLEAN_1, UNCHECKED_2],
            ),
            (
                "a stopped retest that did not reach web-2",
                [full.clone(), retest(&first, Some("stopped"))].concat(),
                &[CLEAN_1, UNCHECKED_2],
            ),
            (
                "an interrupted retest that did not reach web-2",
                [full.clone(), retest(&first, None)].concat(),
                &[CLEAN_1, UNCHECKED_2],
            ),
            (
                "a target line that the line of a retest replaced",
                [
                    complete("r1", &["web-1"], &[target_line("web-1")]),
                    with_run("retest", "t1", &first),
                ]
                .concat(),
                &[UNCHECKED_1, CLEAN_1],
            ),
            (
                "the same after a full check",
                [
                    full.clone(),
                    complete("r2", &["web-1"], &[target_line("web-1")]),
                    with_run("retest", "t1", &first),
                ]
                .concat(),
                &[UNCHECKED_1, CLEAN_1],
            ),
            (
                "a target line of the latest run",
                [
                    full.clone(),
                    complete("r2", &["web-1"], &[target_line("web-1")]),
                ]
                .concat(),
                &["web-1 - not_checked no_checks_for_distribution", CLEAN_1],
            ),
        ];
        for (name, lines, want) in cases {
            let o = outcome_of(&lines);
            assert_eq!(o.lines, want, "{name}");
            assert_eq!(o.code, 1, "{name}");
        }
        let json: Value = serde_json::from_str(&outcome_of(&first).json_line()).unwrap();
        assert_eq!(
            json["checks"][0],
            serde_json::json!({"target": "web-1", "check": null, "state": "not_checked", "reason": "no_complete_run", "seq": null, "time": null})
        );
    }

    #[test]
    fn a_full_check_stays_full() {
        let one = ["web-1"];
        let first = [clean("web-1")];
        let full = complete("r1", &one, &first);
        let with_corr = with_run("check", "r1", &first);
        let retest = run_of("retest", "t1", &one, &first, Some("complete"));
        let around = |middle: &[Value]| {
            [
                vec![run_line("check", "r1", "started", &one)],
                middle.to_vec(),
                with_corr.clone(),
                middle.to_vec(),
                vec![run_line("check", "r1", "complete", &one)],
            ]
            .concat()
        };
        let mut no_targets = full.clone();
        no_targets[0]["outputs"] = serde_json::json!({"phase": "started"});
        let mut odd_names = full.clone();
        odd_names[0]["outputs"]["targets"] = serde_json::json!([1, null, "web-1"]);
        for (name, lines) in [
            ("a complete run", full.clone()),
            ("a retest after it", [full.clone(), retest.clone()].concat()),
            (
                "an interrupted run after it",
                [full.clone(), run_of("check", "r2", &one, &first, None)].concat(),
            ),
            (
                "a stopped run after it",
                [
                    full.clone(),
                    run_of("check", "r2", &one, &[], Some("stopped")),
                ]
                .concat(),
            ),
            (
                "a gate line only after it",
                [full.clone(), complete("r2", &one, &[gate("web-1")])].concat(),
            ),
            (
                "a retest line in it",
                around(&with_run("retest", "t1", &first)),
            ),
            ("a whole retest in it", around(&retest)),
            ("a started line without targets", no_targets),
            ("a started line with names that are no text", odd_names),
        ] {
            let o = outcome_of(&lines);
            assert_eq!(o.lines, [CLEAN_1], "{name}");
            assert_eq!(o.code, 0, "{name}");
        }
    }

    #[test]
    fn status_keeps_the_latest_line_of_each_pair_in_sorted_order() {
        let unknown_line = serde_json::json!([
            {"read_reason": "cannot_tell", "detail": "x: cannot tell: /etc/profile line 3"}
        ]);
        let lines = [
            checked(1, "web-1", "open-port", "finding", Value::Null),
            checked(2, "db-1", "open-port", "clean", Value::Null),
            checked(
                3,
                "web-1",
                "account-lock",
                "check_failed",
                Value::from("read_failed"),
            ),
            // Lines that do not count.
            record_line(
                4,
                "check",
                "scope_check",
                Value::from("web-1"),
                serde_json::json!({"host_key": "x"}),
            ),
            record_line(
                5,
                "check",
                "check",
                Value::from("web-1"),
                serde_json::json!({"reason": "unreachable", "detail": "x"}),
            ),
            record_line(
                6,
                "check",
                "check",
                Value::Null,
                serde_json::json!({"targets": 0}),
            ),
            record_line(
                7,
                "refusal",
                "check",
                Value::from("web-1"),
                serde_json::json!({"reason": "host_key_mismatch"}),
            ),
            record_line(
                8,
                "check",
                "check",
                Value::from(1),
                serde_json::json!({"check": "open-port"}),
            ),
            {
                let mut l = checked(9, "web-1", "open-port", "clean", Value::Null);
                l["component"] = Value::from("helper");
                l
            },
            // The later run changes the state, and a reason that is not a string counts as null. The
            // place of a read counts only with the reason `cannot_tell`.
            {
                let mut l = checked(10, "web-1", "open-port", "clean", Value::from(5));
                l["outputs"]["results"] = unknown_line.clone();
                l
            },
        ];
        // A complete run before them gave both targets a full check.
        let both = ["db-1", "web-1"];
        let first = both.map(|target| checked(0, target, "open-port", "clean", Value::Null));
        let mut unknown = checked(
            11,
            "web-1",
            "accounts",
            "check_failed",
            "cannot_tell".into(),
        );
        unknown["outputs"]["results"] = unknown_line;
        let lines = [complete("r1", &both, &first), lines.to_vec(), vec![unknown]];
        let o = outcome_of(&lines.concat());
        assert_eq!(
            o.lines,
            [
                "db-1 open-port clean",
                "web-1 account-lock check_failed read_failed",
                "web-1 accounts check_failed cannot_tell /etc/profile line 3",
                "web-1 open-port clean",
            ]
        );
        assert_eq!(o.code, 1);
        let json: Value = serde_json::from_str(&o.json_line()).unwrap();
        assert_eq!(json["ok"], true);
        assert_eq!(json["error"], Value::Null);
        assert_eq!(json["fingerprint"], FP);
        assert_eq!(
            json["checks"][3],
            serde_json::json!({"target": "web-1", "check": "open-port", "state": "clean", "reason": null, "seq": 10, "time": "2026-12-18T00:00:10Z"})
        );
        assert_eq!(json["checks"][1]["reason"], "read_failed");
    }

    #[test]
    fn status_counts_retest_lines_and_not_fix_plan_lines() {
        let mut latest = built_in();
        for line in complete("r1", &["web-1"], &[clean("web-1")]) {
            latest.add(&line);
        }
        let mut planned = checked(2, "web-1", "ssh-password-login", "finding", Value::Null);
        planned["action"] = Value::from("fix_plan");
        latest.add(&planned);
        assert_eq!(latest.states.values().next().unwrap().state, "clean");
        let mut retested = checked(3, "web-1", "ssh-password-login", "finding", Value::Null);
        retested["action"] = Value::from("retest");
        latest.add(&retested);
        let o = latest.outcome(None, FP.to_string());
        assert_eq!(o.lines, ["web-1 ssh-password-login finding"]);
        assert_eq!(o.code, 1);
    }

    /// A clean line names the folders that its scan left out, and a later line replaces them with its state.
    #[test]
    fn a_clean_line_names_the_folders_that_its_scan_left_out() {
        let line = |state: &str, scan: Value| {
            let mut line = checked(1, "web-1", "a", state, Value::Null);
            line["outputs"]["results"] =
                serde_json::json!([{"fact": "scan", "argument": "/srv/data", "scan": scan}]);
            line
        };
        // An earlier version recorded no mounts.
        let old = line("clean", serde_json::json!({"class": "setuid"}));
        let scan = serde_json::json!({"left_out": ["/net"], "left_out_more": 2});
        let new = line("clean", scan.clone());
        let plain = checked(2, "web-1", "a", "clean", Value::Null);
        for (lines, text, left_out) in [
            (
                vec![old],
                "web-1 a clean, without /srv/data",
                serde_json::json!({"folders": ["/srv/data"], "more": 0}),
            ),
            (
                vec![new.clone()],
                "web-1 a clean, without /srv/data, /net and 2 more",
                serde_json::json!({"folders": ["/srv/data", "/net"], "more": 2}),
            ),
            (vec![new, plain], "web-1 a clean", Value::Null),
            (vec![line("finding", scan)], "web-1 a finding", Value::Null),
        ] {
            let o = outcome_of(&complete("r1", &["web-1"], &lines));
            assert_eq!(o.lines, [text]);
            assert_eq!(o.code, u8::from(text.ends_with("finding")));
            assert_eq!(o.json["checks"][0]["left_out"], left_out);
        }
    }

    #[test]
    fn status_counts_the_target_line_until_a_check_line_replaces_it() {
        let mut latest = built_in();
        let target_line = record_line(
            1,
            "check",
            "check",
            Value::from("web-1"),
            serde_json::json!({
                "check": null,
                "checks": 0,
                "reason": "no_checks_for_distribution",
                "os_release": "debian 10",
                "state": "not_checked",
            }),
        );
        latest.add(&target_line);
        let o = latest.outcome(None, FP.to_string());
        assert_eq!(o.lines, ["web-1 - not_checked no_checks_for_distribution"]);
        assert_eq!(o.code, 1);
        let json: Value = serde_json::from_str(&o.json_line()).unwrap();
        assert!(json["checks"][0]["check"].is_null(), "{json}");
        assert!(json["checks"][0].get("check").is_some(), "{json}");

        let line = checked(2, "web-1", "a", "clean", Value::Null);
        let runs = [
            complete("r1", &["web-1"], &[target_line]),
            complete("r2", &["web-1"], &[line]),
        ];
        let o = outcome_of(&runs.concat());
        assert_eq!(o.lines, ["web-1 a clean"]);
        assert_eq!(o.code, 0);
    }

    #[test]
    fn a_check_of_every_release_leaves_the_target_line() {
        const RELEASE: &str = "boot-os-supported";
        const TARGET: &str = "web-1 - not_checked no_checks_for_distribution";
        let target_line = |seq, action: &str| {
            record_line(
                seq,
                "check",
                action,
                Value::from("web-1"),
                serde_json::json!({
                    "check": null,
                    "checks": 0,
                    "reason": "no_checks_for_distribution",
                    "os_release": "debian 10",
                    "state": "not_checked",
                }),
            )
        };
        let release = |seq, action: &str| {
            let mut line = checked(seq, "web-1", RELEASE, "clean", Value::Null);
            line["action"] = Value::from(action);
            line
        };
        let outcome = |lines: &[Value], mut latest: Latest| {
            lines.iter().for_each(|line| latest.add(line));
            let outcome = latest.outcome(None, FP.to_string());
            (outcome.lines, outcome.code)
        };
        let both = vec![TARGET.to_string(), format!("web-1 {RELEASE} clean")];
        let first = [target_line(1, "check"), release(2, "check")];
        // A run that ended between the two lines: the first run, then one after a complete run.
        assert_eq!(outcome(&first[..1], built_in()), (vec![TARGET.into()], 1));
        let cut = [&first[..], &[target_line(3, "check")]].concat();
        assert_eq!(outcome(&cut, built_in()), (both.clone(), 1));
        // A complete run, and a retest after it.
        assert_eq!(outcome(&first, built_in()), (both.clone(), 1));
        let retest = [
            &first[..],
            &[target_line(3, "retest"), release(4, "retest")],
        ]
        .concat();
        assert_eq!(outcome(&retest, built_in()), (both, 1));

        // The line of a check that names exact releases removes the target line, except when the
        // library did not load.
        let login = checked(3, "web-1", "ssh-password-login", "clean", Value::Null);
        let upgraded = [
            complete("r1", &["web-1"], &first),
            complete("r2", &["web-1"], &[release(3, "check"), login]),
        ]
        .concat();
        let (lines, code) = outcome(&upgraded, built_in());
        assert_eq!(lines.len(), 2);
        assert_eq!((lines.contains(&TARGET.to_string()), code), (false, 0));
        let (lines, code) = outcome(&upgraded, Latest::new(None));
        assert_eq!((lines.contains(&TARGET.to_string()), code), (true, 1));
    }

    #[test]
    fn the_line_of_a_target_of_a_run() {
        let line = |item: Value| target_text(&item);
        assert_eq!(
            line(
                serde_json::json!({"target": "web-1", "profile": "baseline", "progress": "done",
                "counts": {"clean": 3, "finding": 1, "check_failed": 0, "not_checked": 2, "refused": 0},
                "gate": null})
            ),
            "web-1 baseline clean=3 finding=1 check_failed=0 not_checked=2"
        );
        assert_eq!(
            line(
                serde_json::json!({"target": "db-1", "profile": "strict", "progress": "done",
                "counts": {"refused": 1}, "gate": {"state": "refused", "reason": "host_key_mismatch"}})
            ),
            "db-1 strict refused host_key_mismatch"
        );
        assert_eq!(
            line(
                serde_json::json!({"target": "db-1", "profile": "strict", "progress": "waiting",
                "counts": {}, "gate": null})
            ),
            "db-1 strict waiting"
        );
        assert_eq!(
            line(
                serde_json::json!({"target": "db-1", "profile": "strict", "progress": "partial",
                "counts": {"clean": 2, "finding": 1}, "gate": null})
            ),
            "db-1 strict partial clean=2 finding=1 check_failed=0 not_checked=0"
        );
        let left_out = serde_json::json!({"target": "web-1", "profile": "strict", "progress": "waiting",
            "clean_with_left_out": 3});
        assert_eq!(
            target_lines(&left_out),
            [
                "web-1 strict waiting",
                "web-1 3 of the clean checks left out folders"
            ]
        );
        let counts = "old-1 baseline clean=0 finding=1 check_failed=0 not_checked=1";
        for (no_checks, reason) in [
            (
                serde_json::json!({"state": "not_checked", "reason": "no_checks_for_distribution"}),
                " no_checks_for_distribution",
            ),
            (Value::Null, ""),
        ] {
            assert_eq!(
                line(
                    serde_json::json!({"target": "old-1", "profile": "baseline", "progress": "done",
                    "counts": {"finding": 1, "not_checked": 1}, "gate": null, "no_checks": no_checks})
                ),
                format!("{counts}{reason}")
            );
        }
    }

    /// The newest line of a known release sets the number of a target or takes it away.
    #[test]
    fn status_shows_the_number_of_checks_with_no_rule() {
        const LINE: &str = "web-1 256 checks of the library have no rule for this release";
        const ONE: &str = "web-1 1 check of the library has no rule for this release";
        let line = |release: Value, number: Value| {
            let mut line = clean("web-1");
            line["outputs"]["os_release"] = release;
            line["outputs"][WITHOUT_RULE] = number;
            line
        };
        let rocky = || line("rocky 9.9".into(), 256.into());
        let cases = [
            (vec![rocky()], Some((LINE, 256))),
            (
                vec![rocky(), line("rocky 9.9".into(), 1.into())],
                Some((ONE, 1)),
            ),
            (vec![rocky(), line("debian 13".into(), Value::Null)], None),
            // A target whose release was not read keeps its number.
            (
                vec![rocky(), line(Value::Null, Value::Null)],
                Some((LINE, 256)),
            ),
        ];
        for (lines, want) in cases {
            let o = outcome_of(&complete("r1", &["web-1"], &lines));
            let text = want.map(|(text, _)| text);
            assert_eq!(
                o.lines,
                text.into_iter().chain([CLEAN_1]).collect::<Vec<_>>()
            );
            let numbers = want.map(|(_, n)| serde_json::json!({ "web-1": n }));
            assert_eq!(o.json.get(WITHOUT_RULE), numbers.as_ref());
            assert_eq!(o.code, 0);
        }
        // A target outside the scope file.
        let mut latest = built_in();
        let lines = complete("r1", &["web-1"], &[rocky()]);
        lines.iter().for_each(|line| latest.add(line));
        let o = latest.outcome(Some(Ok(BTreeSet::new())), FP.to_string());
        assert_eq!(o.lines, ["web-1 - not_checked not_in_scope", CLEAN_1]);
        assert_eq!(o.json.get(WITHOUT_RULE), None);
    }

    #[test]
    fn the_form_of_the_status_of_a_run() {
        let ok = format!(
            r#"{{"ok":true,"corr":"r1","state":"running","exit":0,"targets":[{{"target":"web-1","progress":"checking"}}],"fingerprint":"{FP}"}}"#
        );
        let status = parse_run_status(ok.as_bytes()).unwrap();
        assert_eq!(status.state(), "running");
        assert_eq!(status.exit(), 0);
        assert_eq!(status.targets().len(), 1);
        assert!(status.lines().is_empty());
        assert_eq!(status.fingerprint().as_deref(), Some(FP));
        for bad in [
            ok.replace(r#""corr":"r1","#, ""),
            ok.replace(r#""exit":0"#, r#""exit":2"#),
            ok.replace(r#""exit":0"#, r#""exit":"0""#),
            ok.replace(
                r#""targets":[{"target":"web-1","progress":"checking"}]"#,
                r#""targets":{}"#,
            ),
            ok.replace(r#""progress":"checking""#, r#""progress":1"#),
            ok.replace(
                r#""progress":"checking""#,
                r#""progress":"checking","checks_without_rule":"256""#,
            ),
            ok.replace(
                r#""progress":"checking""#,
                r#""progress":"checking","clean_with_left_out":"3""#,
            ),
            ok.replace(
                r#""fingerprint""#,
                r#""lines":[{"target":"web-1"}],"fingerprint""#,
            ),
            ok.replace(r#""fingerprint""#, r#""lines":{},"fingerprint""#),
            ok.replace(&format!(r#","fingerprint":"{FP}""#), ""),
        ] {
            assert!(parse_run_status(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn status_exit_code() {
        for (state, code) in [
            ("clean", 0),
            ("finding", 1),
            ("check_failed", 1),
            ("not_checked", 1),
        ] {
            let lines = [
                checked(1, "web-1", "a", "clean", Value::Null),
                checked(2, "web-2", "a", state, Value::Null),
            ];
            let o = outcome_of(&complete("r1", &["web-1", "web-2"], &lines));
            assert_eq!(o.code, code, "{state}");
        }
        let o = built_in().outcome(None, FP.to_string());
        assert_eq!(o.code, 0);
        assert!(o.lines.is_empty());
        assert_eq!(o.json["checks"], serde_json::json!([]));
    }
}
