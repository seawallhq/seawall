//! The fold: the states of servers, their lanes, the runs and the plans, from the lines of the
//! record.
//!
//! The fold holds names, states, reasons, the keys of the items of findings, ids, `seq` and times.
//! With the folders that the scan of a clean check left out, the keys are all that it holds of what was
//! read on a server: [`crate::Source::lines`] reads the values again from the record.
//!
//! See docs/designs/seawall.md, "11. `crates/web/`".

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use checks::{CheckLine, Covers, LeftOut, Library, State, counts_as_accepted};
use gateway::report::{self, Action, Current, Lines, Scanner, StepBody, TargetLine, Whole};
use protocol::plan_block::parse_utc;
use serde_json::Value;

use crate::plans::{Plan, PlanStep, Plans};

/// A complete run says something about now for this many seconds.
pub(crate) const FRESH_SECONDS: u64 = 36 * 60 * 60;

/// The time of a run can be this many seconds after `now`, because two clocks differ a little. The
/// gateway allows a target the same difference (`EXPIRY_MARGIN` in `crates/gateway/src/recover.rs`).
pub(crate) const CLOCK_DIFFERENCE: u64 = 5 * 60;

/// The time of a line in Unix seconds, and whether the line is too old to say something about `now`.
/// A time that cannot be read, or that is more than [`CLOCK_DIFFERENCE`] after `now`, does not say
/// when the line was written. Then there is no time, and the line counts as old.
pub(crate) fn age(time: &str, now: u64) -> (Option<u64>, bool) {
    let time = parse_utc(time)
        .ok()
        .filter(|time| *time <= now.saturating_add(CLOCK_DIFFERENCE));
    let old = time.is_none_or(|time| now > time.saturating_add(FRESH_SECONDS));
    (time, old)
}

/// The place of a line in the record, and its time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct At {
    /// The `seq` of the line.
    pub seq: u64,
    /// The `time` of the line, as the record has it.
    pub time: String,
}

impl At {
    pub(crate) fn of(line: &Value) -> At {
        At {
            seq: line["seq"].as_u64().unwrap_or_default(),
            time: line["time"].as_str().unwrap_or_default().to_string(),
        }
    }
}

/// The small part of a line that the fold needs. A thread makes it, so the fold itself is fast.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Step {
    body: Option<Body>,
    /// The name of the server that the line names, and what the line says about the way to it.
    contact: Option<(String, Contact)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Body {
    Run(report::Step),
    Plan(PlanStep),
}

impl Step {
    /// The step of a record line, or `None` for a line that changes nothing in the fold.
    pub(crate) fn of(line: &Value) -> Option<Step> {
        let body = report::Step::of(line)
            .map(Body::Run)
            .or_else(|| PlanStep::of(line).map(Body::Plan));
        let contact = Contact::of(line);
        (body.is_some() || contact.is_some()).then_some(Step { body, contact })
    }
}

/// Lines in a row about one server that say the same about the way to it.
///
/// Every line of the gateway that names the server is in one, whatever its action is and whether or
/// not its run ended. A state never comes from here: a contact only ends a row of failed tries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Contact {
    /// The `seq` of the first line, and of the last one.
    first: u64,
    last: u64,
    kind: ContactKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ContactKind {
    /// The line of one check or of a read. Its own reason does not matter, so the many lines of one
    /// run make one contact.
    Read,
    /// A line about the whole server.
    Whole(Whole),
    /// A line that says nothing about the way to the server, such as a refusal before the connect. The
    /// gateway can still have reached the server, as for the `outcome` line of a fix.
    Other,
}

/// The refusals that need an answer of the server.
const GATE_REFUSALS: [&str; 3] = [
    "host_key_mismatch",
    "helper_checksum_mismatch",
    "helper_too_old",
];

impl Contact {
    fn of(line: &Value) -> Option<(String, Contact)> {
        if line["component"] != "gateway" {
            return None;
        }
        let kind = match line["kind"].as_str()? {
            "read" => ContactKind::Read,
            "check" if line["outputs"]["check"].is_string() => ContactKind::Read,
            // The gateway made no connection, because it could not load its own key.
            "check" if line["outputs"]["reason"] == "read_key_invalid" => ContactKind::Other,
            "check" => ContactKind::Whole(Whole::of(line)),
            "refusal" => {
                let whole = Whole::of(line);
                match &whole.reason {
                    Some(reason) if GATE_REFUSALS.contains(&&**reason) => ContactKind::Whole(whole),
                    _ => ContactKind::Other,
                }
            }
            "outcome" => ContactKind::Other,
            _ => return None,
        };
        let seq = line["seq"].as_u64().unwrap_or_default();
        let contact = Contact {
            first: seq,
            last: seq,
            kind,
        };
        Some((line["target"].as_str()?.to_string(), contact))
    }

    /// Whether this contact ends a row of tries that say this. Every sign of a contact ends a row of
    /// tries without an answer, so the words "no answer" are never wrong. For another reason, a line
    /// that says nothing about the way to the server must not move its start.
    fn ends(&self, whole: &Whole) -> bool {
        match &self.kind {
            ContactKind::Whole(own) => own != whole,
            ContactKind::Read => true,
            ContactKind::Other => whole.no_answer,
        }
    }
}

/// The word for a server, the worst first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Word {
    /// A check found a weakness.
    Problem,
    /// A check, or the check of the whole server, could not finish.
    CheckFailed,
    /// Something was not checked, or nothing was checked lately.
    NotChecked,
    /// Every check of the profile counts as accepted, and the last complete run is not old.
    Clean,
}

/// What the fold knows about a server now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The older files are not read yet, and the lines so far have no complete run of the server.
    /// The older files can hold a problem, so this is no word about the server.
    NotReadYet,
    /// The state of the server.
    Known(Server),
}

/// The state of a server: its latest complete run, with newer lines of re-tests over it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    /// The word for the server.
    pub word: Word,
    /// Whether the last complete run says nothing about now: it is more than 36 hours old, its time
    /// is more than 5 minutes after now, or its time cannot be read.
    pub old: bool,
    /// The time of the last complete run as the record has it, or `None` when there is none.
    pub checked: Option<String>,
    /// For a server that is `NotChecked` only because its last complete run is old: the time of
    /// that run, when the run itself was clean. It is `None` when only a later re-test made the
    /// server clean, because the record does not say that it was clean at the time of the run. It is
    /// also `None` when the time is more than 5 minutes after now or cannot be read, because such a
    /// time names no day on which the server was clean.
    pub clean_until: Option<String>,
    /// Whether the word is `NotChecked` only because the last complete run is old. No line says
    /// that something was not checked.
    pub clean_but_old: bool,
    /// The line of each check that gives its state, with its `seq`, and the line that stands for
    /// the whole server.
    pub lines: Lines,
}

/// One check of a whole server, with the word that [`Fold::server`] gave right after it.
///
/// A complete run of `check` is one, and so is a run of `retest` that has the line of a check, from
/// its first line on. A re-test that only has a gate line looked at nothing and is none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Moment {
    /// The `seq` of its last line.
    pub seq: u64,
    /// The time of that line in Unix seconds, or `None` when it cannot be read.
    pub time: Option<u64>,
    /// The word at that time.
    pub word: Word,
    /// [`Server::clean_but_old`] at that time.
    pub clean_but_old: bool,
    /// The time of the complete run that the word rests on. A re-test does not move it.
    pub run_time: Option<u64>,
    /// Whether it is a complete run of `check`.
    pub complete: bool,
    /// The check whose line is the only one that does not count as accepted, when there is one.
    pub only: Option<String>,
    /// The run, by the `seq` of its `started` line.
    pub run: u64,
    /// For a server that was clean: what the scans of its checks left out.
    pub left_out: Arc<LeftOut>,
}

/// A stretch of lines of one check that say the same.
///
/// The time after `last` is unknown, also when the next span has the same state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    /// The state.
    pub state: State,
    /// The reason of `check_failed` and `not_checked`.
    pub reason: Option<String>,
    /// The first line that said so.
    pub first: At,
    /// The last line that said so.
    pub last: At,
    /// The lines of re-tests after the first line, in the order of the record. No [`Moment`] says
    /// which check a re-test looked at.
    pub retests: Vec<At>,
    /// For `clean`: what the scan of the check left out. Clean lines with other folders are in two spans, also when
    /// the history joins them.
    pub left_out: Arc<LeftOut>,
    /// The run of the last line, by the `seq` of its `started` line.
    run: u64,
    /// The runs that ended the span, by the `seq` of their `started` lines. The target line comes
    /// before the check lines of its run, so a line of the only run in this set takes the end back.
    ended: BTreeSet<u64>,
}

/// A try that checked nothing: a gate line or a target line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Try {
    /// What the line says.
    pub whole: Whole,
    /// The line.
    pub at: At,
}

/// What the record says about one server over time, for one profile and one machine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lanes {
    /// The spans of each check, by check id, in the order of the record.
    pub checks: BTreeMap<String, Vec<Span>>,
    /// The tries that checked nothing, in the order of the record. Equal ones are not joined.
    pub tries: Vec<Try>,
}

/// Something that changes the lanes of a server.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Change {
    at: At,
    /// The run of the line, by the `seq` of its `started` line.
    run: u64,
    body: ChangeBody,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ChangeBody {
    /// The line of one check.
    Check {
        check: String,
        state: State,
        reason: Option<String>,
        left_out: Arc<LeftOut>,
        retest: bool,
    },
    /// A gate line or a target line. It ends the spans of all checks but `others`, which have a
    /// line in the same run.
    Whole {
        whole: Whole,
        others: BTreeSet<String>,
    },
    /// The end of a complete run that has no gate or target line for the server. It ends the spans
    /// of the checks that have no line in the run.
    Complete { others: BTreeSet<String> },
}

/// The values of [`LeftOut`] in the lanes and the moments, each once. The checks of a run share one scan, so
/// without this, a run with other containers adds the same list of paths for each check.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Shared(BTreeSet<Arc<LeftOut>>);

impl Shared {
    fn take(&mut self, left_out: &LeftOut) -> Arc<LeftOut> {
        if let Some(known) = self.0.get(left_out) {
            return Arc::clone(known);
        }
        let new = Arc::new(left_out.clone());
        self.0.insert(Arc::clone(&new));
        new
    }
}

impl Change {
    /// The change of a line of a run of this action. `others` are the checks that have a line in the same run, as
    /// far as they are known.
    fn of(
        at: At,
        run: u64,
        action: Action,
        line: &TargetLine,
        others: &BTreeSet<String>,
        shared: &mut Shared,
    ) -> Change {
        let body = match line {
            TargetLine::Check(line) => ChangeBody::Check {
                check: line.check.clone(),
                state: line.state,
                reason: line.reason.clone(),
                left_out: shared.take(&line.left_out),
                retest: action == Action::Retest,
            },
            TargetLine::Whole(whole) => ChangeBody::Whole {
                whole: whole.clone(),
                others: others.clone(),
            },
        };
        Change { at, run, body }
    }
}

impl Lanes {
    /// Takes the next change, in the order of `seq`.
    fn take(&mut self, change: &Change) {
        match &change.body {
            ChangeBody::Check {
                check,
                state,
                reason,
                left_out,
                retest,
            } => {
                let spans = self.checks.entry(check.clone()).or_default();
                if let Some(span) = spans.last_mut()
                    && span.state == *state
                    && span.reason == *reason
                    && span.left_out == *left_out
                    && span.ended.iter().all(|run| *run == change.run)
                {
                    span.last = change.at.clone();
                    if *retest {
                        span.retests.push(change.at.clone());
                    }
                    span.run = change.run;
                    span.ended.clear();
                    return;
                }
                spans.push(Span {
                    state: *state,
                    reason: reason.clone(),
                    first: change.at.clone(),
                    last: change.at.clone(),
                    retests: Vec::new(),
                    left_out: Arc::clone(left_out),
                    run: change.run,
                    ended: BTreeSet::new(),
                });
            }
            ChangeBody::Whole { whole, others } => {
                self.tries.push(Try {
                    whole: whole.clone(),
                    at: change.at.clone(),
                });
                self.end(change.run, others);
            }
            ChangeBody::Complete { others } => self.end(change.run, others),
        }
    }

    /// The first try of the unbroken row of tries that say the same as the one with this `seq`, and that
    /// end with it.
    pub(crate) fn began(&self, seq: u64, contacts: &[Contact]) -> Option<&Try> {
        let index = self.tries.iter().rposition(|own| own.at.seq == seq)?;
        let mut first = &self.tries[index];
        for before in self.tries[..index].iter().rev() {
            let from = contacts.partition_point(|contact| contact.last <= before.at.seq);
            let between = contacts[from..].iter();
            let mut between = between.take_while(|contact| contact.first < first.at.seq);
            if before.whole != first.whole || between.any(|contact| contact.ends(&first.whole)) {
                break;
            }
            first = before;
        }
        Some(first)
    }

    /// Ends the last span of each check that has no line in this run.
    fn end(&mut self, run: u64, others: &BTreeSet<String>) {
        for (check, spans) in &mut self.checks {
            if let Some(span) = spans.last_mut()
                && span.run != run
                && !others.contains(check)
            {
                span.ended.insert(run);
            }
        }
    }
}

/// How far a run is, by the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// The record has no end line of the run. That says nothing more: a gateway that was killed, or
    /// that could not write the end line, leaves such a run until a later run of the same action
    /// starts. Whether the run still goes is a question to the gateway (`status`).
    Started,
    /// Every server had its turn.
    Complete,
    /// The run was stopped.
    Stopped,
    /// The run has no end line, and a later run of the same action started. One run of each action
    /// goes at a time, so this one is over.
    Interrupted,
}

/// One run of `check` or `retest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// The run id.
    pub id: String,
    /// The operation.
    pub action: Action,
    /// How far the run is.
    pub phase: Phase,
    /// The `started` line.
    pub first: At,
    /// The last line of the run so far, without its `read` lines.
    pub last: At,
    /// The number of result lines (`check` and `refusal`) of each server of the run, by name.
    pub lines: BTreeMap<String, u64>,
}

/// A run whose `started` line was read last, until its end line.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OpenRun {
    /// The place in the list of runs.
    index: usize,
    corr: String,
    started: u64,
    targets: BTreeMap<String, OpenTarget>,
}

/// One server of an open run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct OpenTarget {
    profile: Option<String>,
    /// The machine, or `None` for a `started` line that names none.
    machine: Option<String>,
    /// The lines of a run of `check` so far. They count when the run is complete.
    lines: Vec<(At, TargetLine)>,
    /// The lanes from before the first line of a re-test beside this run of `check`.
    before: Option<Lanes>,
}

/// The states that the lines of the record give.
///
/// A caller of the page gets a fold from [`crate::Source::view`], which has checked the lines. A
/// fold that somebody makes with `default` and [`Fold::line`] is as good as the lines that it got.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fold {
    /// Whether the fold has every line from the first one on.
    whole: bool,
    /// The rule of `report`.
    scanner: Scanner,
    /// The newest re-test line by server name, machine and check, with its `seq`.
    retests: BTreeMap<(String, String, String), (u64, CheckLine)>,
    /// The changes by all re-tests, by server name and machine, in the order of `seq`.
    retest_changes: BTreeMap<(String, String), Vec<Change>>,
    shared: Shared,
    /// By server name, machine and profile.
    lanes: BTreeMap<(String, String, String), Lanes>,
    /// By server name, machine and profile, in the order of `seq`.
    moments: BTreeMap<(String, String, String), Vec<Moment>>,
    runs: Vec<Run>,
    open_check: Option<OpenRun>,
    open_retest: Option<OpenRun>,
    plans: Plans,
    /// By server name, in the order of `seq`.
    contacts: BTreeMap<String, Vec<Contact>>,
}

impl Default for Fold {
    /// The fold of a record with no line.
    fn default() -> Fold {
        Fold {
            whole: true,
            scanner: Scanner::default(),
            retests: BTreeMap::new(),
            retest_changes: BTreeMap::new(),
            shared: Shared::default(),
            lanes: BTreeMap::new(),
            moments: BTreeMap::new(),
            runs: Vec::new(),
            open_check: None,
            open_retest: None,
            plans: Plans::default(),
            contacts: BTreeMap::new(),
        }
    }
}

impl Fold {
    /// A fold that starts in the middle of the record.
    pub(crate) fn of_newest() -> Fold {
        Fold {
            whole: false,
            ..Fold::default()
        }
    }

    pub(crate) fn whole(&self) -> bool {
        self.whole
    }

    /// Takes the next line of the record. The caller has checked it.
    pub fn line(&mut self, line: &Value) {
        if let Some(step) = Step::of(line) {
            self.step(&step);
        }
    }

    pub(crate) fn step(&mut self, step: &Step) {
        if let Some((server, contact)) = &step.contact {
            self.contact(server, contact);
        }
        match &step.body {
            None => {}
            Some(Body::Plan(step)) => self.plans.step(step),
            Some(Body::Run(step)) => {
                self.scanner.step(step);
                self.run_step(step);
            }
        }
    }

    /// Takes a contact at once, so the end of its run does not matter. Neighbours that say the same are
    /// joined.
    fn contact(&mut self, server: &str, contact: &Contact) {
        if !self.contacts.contains_key(server) {
            self.contacts.insert(server.to_string(), Vec::new());
        }
        let Some(contacts) = self.contacts.get_mut(server) else {
            return;
        };
        match contacts.last_mut() {
            Some(last) if last.kind == contact.kind => last.last = contact.last,
            _ => contacts.push(contact.clone()),
        }
    }

    /// The contacts with a server of this name, in the order of the record. A contact names no machine:
    /// one with an earlier machine of the same name can only make a row of tries shorter.
    pub(crate) fn contacts(&self, name: &str) -> &[Contact] {
        self.contacts.get(name).map_or(&[], Vec::as_slice)
    }

    fn run_step(&mut self, step: &report::Step) {
        let at = At {
            seq: step.seq,
            time: step.time.clone(),
        };
        let open = match step.action {
            Action::Check => &mut self.open_check,
            Action::Retest => &mut self.open_retest,
        };
        match &step.body {
            StepBody::Started(targets) => {
                if let Some(open) = open.take() {
                    self.runs[open.index].phase = Phase::Interrupted;
                }
                *open = Some(OpenRun {
                    index: self.runs.len(),
                    corr: step.corr.clone(),
                    started: step.seq,
                    targets: targets
                        .iter()
                        .map(|target| {
                            let open = OpenTarget {
                                profile: target.profile.clone(),
                                machine: machine(&target.identity),
                                ..OpenTarget::default()
                            };
                            (target.name.clone(), open)
                        })
                        .collect(),
                });
                self.runs.push(Run {
                    id: step.corr.clone(),
                    action: step.action,
                    phase: Phase::Started,
                    first: at.clone(),
                    last: at,
                    lines: targets.iter().map(|t| (t.name.clone(), 0)).collect(),
                });
            }
            StepBody::Result { target, line, .. } => {
                let Some(open) = open.as_mut().filter(|open| open.corr == step.corr) else {
                    return;
                };
                let Some(own) = open.targets.get_mut(target) else {
                    return;
                };
                let run = &mut self.runs[open.index];
                run.last = at.clone();
                *run.lines.entry(target.clone()).or_default() += 1;
                match step.action {
                    Action::Check => own.lines.push((at, line.clone())),
                    Action::Retest => {
                        if let Some(machine) = own.machine.clone() {
                            let started = open.started;
                            self.retested(target, machine, started, at, line);
                        }
                    }
                }
            }
            StepBody::Ended { complete } => {
                let Some(open) = open.take_if(|open| open.corr == step.corr) else {
                    return;
                };
                let run = &mut self.runs[open.index];
                run.last = at.clone();
                run.phase = if *complete {
                    Phase::Complete
                } else {
                    Phase::Stopped
                };
                if *complete && step.action == Action::Check {
                    self.completed(open, &at);
                }
            }
        }
    }

    /// Takes a line of a re-test of this machine. It counts at once, in the lanes of each profile.
    fn retested(&mut self, name: &str, machine: String, run: u64, at: At, line: &TargetLine) {
        if let TargetLine::Check(line) = line {
            let key = (name.to_string(), machine.clone(), line.check.clone());
            self.retests.insert(key, (at.seq, line.clone()));
        }
        let change = Change::of(
            at,
            run,
            Action::Retest,
            line,
            &BTreeSet::new(),
            &mut self.shared,
        );
        // A run of `check` that is open can still get older lines into its lanes when it ends.
        if let Some(open) = &mut self.open_check
            && let Some(target) = open.targets.get_mut(name)
            && target.machine.as_ref() == Some(&machine)
            && let Some(profile) = &target.profile
            && target.before.is_none()
        {
            let key = (name.to_string(), machine.clone(), profile.clone());
            target.before = self.lanes.get(&key).cloned();
        }
        let first = (name.to_string(), machine.clone(), String::new());
        let mut profiles = Vec::new();
        for (key, lanes) in self.lanes.range_mut(first..) {
            if key.0 != name || key.1 != machine {
                break;
            }
            lanes.take(&change);
            profiles.push(key.2.clone());
        }
        if matches!(line, TargetLine::Check(_)) {
            for profile in profiles {
                self.moment(name, &machine, &profile, run, &change.at, false);
            }
        }
        let key = (name.to_string(), machine);
        self.retest_changes.entry(key).or_default().push(change);
    }

    /// Adds the moment of a run, or moves the one that the run has. The scanner has the line already.
    fn moment(
        &mut self,
        name: &str,
        machine: &str,
        profile: &str,
        run: u64,
        at: &At,
        complete: bool,
    ) {
        let time = parse_utc(&at.time).ok();
        // The key of a machine is its identity as text.
        let identity: Value = serde_json::from_str(machine).unwrap_or_default();
        let Some(current) = self.scanner.current(name, profile, &identity) else {
            return;
        };
        let lines = self.with_retests(name, Some(machine), current);
        // No time is before every run, so a clean word does not count without one.
        let server = known(current, lines, time.unwrap_or_default());
        let mut bad = unaccepted(&server.lines, &current.lines);
        let only = match (&server.lines.no_checks, bad.next(), bad.next()) {
            (None, Some((check, _)), None) => Some(check.clone()),
            _ => None,
        };
        drop(bad);
        let left_out = match server.word == Word::Clean || server.clean_but_old {
            true => LeftOut::together(server.lines.of_profile().map(|(_, line)| &line.left_out)),
            false => LeftOut::default(),
        };
        let moment = Moment {
            seq: at.seq,
            time,
            word: server.word,
            clean_but_old: server.clean_but_old,
            run_time: parse_utc(&current.time).ok(),
            complete,
            only,
            run,
            left_out: self.shared.take(&left_out),
        };
        let key = (name.to_string(), machine.to_string(), profile.to_string());
        let moments = self.moments.entry(key).or_default();
        // A run of `check` can end between two lines of one re-test.
        let own = moments
            .iter()
            .enumerate()
            .rev()
            .take_while(|(_, moment)| moment.seq > run)
            .find(|(_, moment)| moment.run == run)
            .map(|(index, _)| index);
        if let Some(index) = own {
            moments.remove(index);
        }
        moments.push(moment);
    }

    /// Puts the lines of a complete run of `check` into the lanes of its servers. Lines of a re-test
    /// that came beside the run are put between them, in the order of `seq`. New lanes begin with
    /// all earlier lines of re-tests of the machine.
    fn completed(&mut self, open: OpenRun, at: &At) {
        for (name, target) in open.targets {
            let (Some(profile), Some(machine)) = (target.profile, target.machine) else {
                continue;
            };
            self.moment(&name, &machine, &profile, open.started, at, true);
            let others: BTreeSet<String> = target
                .lines
                .iter()
                .filter_map(|(_, line)| match line {
                    TargetLine::Check(line) => Some(line.check.clone()),
                    TargetLine::Whole(_) => None,
                })
                .collect();
            let whole = |line: &(At, TargetLine)| matches!(line.1, TargetLine::Whole(_));
            let has_whole = target.lines.iter().any(whole);
            let mut changes: Vec<Change> = target
                .lines
                .into_iter()
                .map(|(at, line)| {
                    let shared = &mut self.shared;
                    Change::of(at, open.started, Action::Check, &line, &others, shared)
                })
                .collect();
            if !has_whole {
                changes.push(Change {
                    at: at.clone(),
                    run: open.started,
                    body: ChangeBody::Complete { others },
                });
            }
            let key = (name.clone(), machine.clone(), profile);
            if let Some(retests) = self.retest_changes.get(&(name, machine)) {
                let from = if self.lanes.contains_key(&key) {
                    retests.partition_point(|change| change.at.seq <= open.started)
                } else {
                    0
                };
                changes.extend_from_slice(&retests[from..]);
            }
            changes.sort_by_key(|change| change.at.seq);
            let lanes = self.lanes.entry(key).or_default();
            if let Some(before) = target.before {
                *lanes = before;
            }
            for change in &changes {
                lanes.take(change);
            }
        }
    }

    /// The `targets` of the answer of the operation `report` for these servers, and whether every
    /// line counts as accepted. Each server comes with its name, its profile and its
    /// `scope::Target::identity`. It is the answer of `seawall report` when the view is whole.
    pub fn report<'a>(
        &self,
        servers: impl IntoIterator<Item = (&'a str, &'a str, Value)>,
        library: &Library,
    ) -> (Vec<Value>, bool) {
        self.scanner.finish(servers, library)
    }

    /// The state of a server with this name, profile and `scope::Target::identity`, at `now` in Unix
    /// seconds.
    ///
    /// It starts from the state of `report`. A newer line of a re-test of the same machine replaces
    /// the line of its own check, when the run has one. A check that did not run because of its
    /// requirement stays not checked until it has a newer line itself, also when a re-test makes the
    /// requirement clean.
    pub fn server(&self, name: &str, profile: &str, identity: &Value, now: u64) -> Answer {
        let Some(current) = self.scanner.current(name, profile, identity) else {
            if !self.whole {
                return Answer::NotReadYet;
            }
            return Answer::Known(Server {
                word: Word::NotChecked,
                old: false,
                checked: None,
                clean_until: None,
                clean_but_old: false,
                lines: Lines::default(),
            });
        };
        let lines = self.with_retests(name, machine(identity).as_deref(), current);
        Answer::Known(known(current, lines, now))
    }

    /// The lines of the run, each with the newer line of a re-test of this machine in its place.
    fn with_retests(&self, name: &str, machine: Option<&str>, current: &Current) -> Lines {
        let mut lines = current.lines.clone();
        if let Some(machine) = machine {
            for (check, line) in &mut lines.checks {
                let key = (name.to_string(), machine.to_string(), check.clone());
                if let Some((seq, retest)) = self.retests.get(&key)
                    && let Some(own) = lines.seqs.get_mut(check)
                    && *seq > *own
                {
                    *own = *seq;
                    // A line of a re-test names no profile.
                    *line = CheckLine {
                        outside_profile: line.outside_profile,
                        ..retest.clone()
                    };
                }
            }
        }
        lines
    }

    /// The checks of a server with this name, profile and `scope::Target::identity`, in the order of
    /// the record. While the older files are not read, the first ones are missing.
    pub fn moments(&self, name: &str, profile: &str, identity: &Value) -> &[Moment] {
        machine(identity)
            .and_then(|machine| {
                let key = (name.to_string(), machine, profile.to_string());
                self.moments.get(&key)
            })
            .map_or(&[], Vec::as_slice)
    }

    /// The lines of the state of a server that do not count as accepted, by check id.
    pub fn unaccepted(
        &self,
        name: &str,
        profile: &str,
        identity: &Value,
        server: &Server,
    ) -> Vec<CheckLine> {
        let Some(current) = self.scanner.current(name, profile, identity) else {
            return Vec::new();
        };
        unaccepted(&server.lines, &current.lines)
            .map(|(_, line)| line.clone())
            .collect()
    }

    /// The lanes of a server with this name, profile and `scope::Target::identity`, or `None` when
    /// no complete run lists it.
    pub fn lanes(&self, name: &str, profile: &str, identity: &Value) -> Option<&Lanes> {
        let key = (name.to_string(), machine(identity)?, profile.to_string());
        self.lanes.get(&key)
    }

    /// The runs of `check` and `retest`, in the order of their `started` lines.
    pub fn runs(&self) -> &[Run] {
        &self.runs
    }

    /// The plans, in the order of their first lines.
    pub fn plans(&self) -> &[Plan] {
        &self.plans.list
    }
}

/// Whether nothing came back from the server at the line with this `seq` and at every later one.
pub(crate) fn silent_since(contacts: &[Contact], seq: u64) -> bool {
    contacts.last().is_some_and(|last| {
        last.first <= seq && matches!(&last.kind, ContactKind::Whole(whole) if whole.no_answer)
    })
}

/// The key of a machine: its identity as text. A null identity names no machine.
fn machine(identity: &Value) -> Option<String> {
    (!identity.is_null()).then(|| identity.to_string())
}

/// The word of the worst line that does not count as accepted. `run` has the lines of the run, and
/// `lines` the same lines with newer ones of re-tests over them.
///
/// A line of the run that points to its requirement counts as that requirement did in the run. A
/// clean re-test of the requirement says nothing about a check that did not run. For the same
/// reason, a line of a re-test that points to its requirement does not count as accepted.
fn word(lines: &Lines, run: &Lines) -> Word {
    let whole = match &lines.no_checks {
        Some(whole) if whole.state == "not_checked" => Word::NotChecked,
        Some(_) => Word::CheckFailed,
        // A server with no line at all must never look clean.
        None if lines.checks.is_empty() => Word::NotChecked,
        None => Word::Clean,
    };
    unaccepted(lines, run)
        .map(|(_, line)| match line.state {
            State::Finding => Word::Problem,
            State::CheckFailed => Word::CheckFailed,
            State::NotChecked | State::Skipped | State::Clean => Word::NotChecked,
        })
        .fold(whole, Word::min)
}

/// The lines that do not count as accepted, by the rule of [`word`]. A required check outside the
/// profile has none: the checks that require it say what it means for the server.
fn unaccepted<'a>(
    lines: &'a Lines,
    run: &'a Lines,
) -> impl Iterator<Item = (&'a String, &'a CheckLine)> {
    static NONE: BTreeMap<String, CheckLine> = BTreeMap::new();
    lines.of_profile().filter(|(check, line)| {
        let of_run = lines.seqs.get(*check) == run.seqs.get(*check);
        let beside = if of_run { &run.checks } else { &NONE };
        !counts_as_accepted(line, beside, &Covers::default())
    })
}

/// The state of a server at `now` from its latest complete run and from `lines`, which are the lines
/// of that run with newer ones of re-tests over them.
fn known(current: &Current, lines: Lines, now: u64) -> Server {
    let (time, old) = age(&current.time, now);
    let mut word = word(&lines, &current.lines);
    let mut clean_until = None;
    let clean_but_old = word == Word::Clean && old;
    if clean_but_old {
        word = Word::NotChecked;
        // A newer line of a re-test says nothing about the time of the run.
        let run_was_clean = self::word(&current.lines, &current.lines) == Word::Clean;
        clean_until = (run_was_clean && time.is_some()).then(|| current.time.clone());
    }
    Server {
        word,
        old,
        checked: Some(current.time.clone()),
        clean_until,
        clean_but_old,
        lines,
    }
}
