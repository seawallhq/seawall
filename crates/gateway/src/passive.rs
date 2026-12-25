//! The mail and DNS checks of a passive run: which records of a domain it asks for, and what the
//! answers say. The search for hosts, `discovery.rs`, shares the limit of open requests and the form of
//! a check line.
//!
//! [`Checks`] holds the passive outside checks of scope `domain`, each with the rule of
//! `domain::mail` that gives its observation. [`Checks::ask`] asks for the records and
//! [`Checks::judge`] gives the record lines. Neither knows the lookup service or the record: the
//! caller hands over the function that asks, and writes the lines.
//!
//! See docs/designs/domain_assessment.md, "Passive runs (part one)", "Outside checks" and "Record".

use std::collections::BTreeMap;
use std::future::poll_fn;
use std::pin::pin;
use std::task::Poll;

use checks::outside::{OutsideCheck, OutsideLibrary, ResultState};
use domain::data::{
    CNAME_SUFFIXES, CNAME_SUFFIXES_NAME, RANGES, RANGES_NAME, ROOT_HINTS, ROOT_HINTS_NAME,
    data_sha256,
};
use domain::lookup::{Rcode, RecordType, ResolveError, valid_name};
use domain::mail::{
    Judged, Outcome, Reply, caa_record, dkim_keys, dmarc_policy, dmarc_record, mta_sts_record,
    spf_all, spf_lookups, spf_names_needed, spf_record, spoofing_level,
};
use domain::reasons::Reason;
use evidence::State;
use serde_json::{Value, json};
use tokio::time::{Instant, timeout_at};

use crate::discovery::{Finder, Summary};

/// The most requests of a run that are open at once. The client has 16 connections, and the wait for
/// one counts toward the time of a request. So no request of the run waits for a connection, and a
/// proof check beside the run gets one too.
pub(crate) const OPEN: usize = 8;

/// A name and the type of its records.
pub(crate) type Question = (String, RecordType);

/// The replies that the rules read.
struct Answers {
    /// The TXT replies of the domain and of the names that its SPF records lead to, by name.
    spf: BTreeMap<String, Reply>,
    mx: Reply,
    caa: Reply,
    dmarc: Reply,
    mta_sts: Reply,
    /// The reply of each DKIM selector.
    dkim: Vec<(String, Reply)>,
}

impl Answers {
    /// Whether the time ended before every answer was there.
    fn truncated(&self) -> bool {
        let others = [&self.mx, &self.caa, &self.dmarc, &self.mta_sts];
        let keys = self.dkim.iter().map(|(_, reply)| reply);
        let mut all = self.spf.values().chain(others).chain(keys);
        all.any(|reply| matches!(reply, Err(Reason::TimeLimit)))
    }
}

/// Gives the observation of a domain from the replies.
type Rule = fn(&str, &Answers) -> Outcome;

/// The rule of an observation of scope `domain`.
fn rule(observation: &str) -> Option<Rule> {
    Some(match observation {
        "spf_record" => |domain, answers| spf_record(domain, &answers.spf),
        "spf_all" => |domain, answers| spf_all(domain, &answers.spf),
        "spf_lookups" => |domain, answers| spf_lookups(domain, &answers.spf),
        "dmarc_record" => |_, answers| dmarc_record(&answers.dmarc),
        "dmarc_policy" => |_, answers| dmarc_policy(&answers.dmarc),
        "dkim_keys" => |_, answers| dkim_keys(&answers.dkim),
        "mta_sts_record" => |_, answers| mta_sts_record(&answers.mx, &answers.mta_sts),
        "caa_record" => |_, answers| caa_record(&answers.caa),
        "spoofing_level" => |domain, answers| spoofing_level(domain, &answers.spf, &answers.dmarc),
        _ => return None,
    })
}

/// One `check` line of a run, without the fields that every line of the run has.
#[derive(Debug, PartialEq)]
pub(crate) struct CheckLine {
    pub(crate) state: State,
    pub(crate) outputs: Value,
}

/// The lines of a domain, one for each check.
pub(crate) struct Judgement {
    pub(crate) lines: Vec<CheckLine>,
    /// Whether the time ended before every answer was there.
    pub(crate) truncated: bool,
}

/// The passive checks and the data that they use.
pub(crate) struct Checks {
    /// Those of scope `domain`, in id order.
    checks: Vec<(OutsideCheck, Rule)>,
    /// The built-in DKIM selectors.
    selectors: Vec<String>,
    /// The search for the hosts of the domain, with the check of scope `host`.
    pub(crate) finder: Finder,
    /// The checksum of the built-in data that decides the results of a run.
    pub(crate) data_sha256: String,
}

impl Checks {
    /// The checks of the library. The error names a check whose observation has no rule here.
    pub(crate) fn new(library: &OutsideLibrary) -> Result<Checks, String> {
        let checks = library
            .checks()
            .filter(|check| check.is_passive_of_domain())
            .map(|check| {
                let name = check.observation().name;
                let rule =
                    rule(name).ok_or_else(|| format!("{}: no rule for {name}", check.id()))?;
                Ok((check.clone(), rule))
            })
            .collect::<Result<_, String>>()?;
        let files = library.passive_data();
        let mut data = vec![
            (ROOT_HINTS_NAME, ROOT_HINTS.as_bytes()),
            (RANGES_NAME, RANGES.as_bytes()),
            (CNAME_SUFFIXES_NAME, CNAME_SUFFIXES.as_bytes()),
        ];
        data.extend(
            files
                .iter()
                .map(|(name, text)| (name.as_str(), text.as_bytes())),
        );
        Ok(Checks {
            checks,
            selectors: library.dkim_selectors().to_vec(),
            finder: Finder::new(library)?,
            data_sha256: data_sha256(&data),
        })
    }

    /// Asks for the records of a domain and judges them. `own` holds the DKIM selectors of the scope
    /// file. After `end`, nothing more is asked, and each answer that is not there is
    /// `time_limit`. When the caller drops the call, the open requests are dropped with it.
    pub(crate) async fn run<F>(
        &self,
        domain: &str,
        own: &[String],
        end: Instant,
        ask: impl Fn(String, RecordType) -> F,
    ) -> Judgement
    where
        F: Future<Output = Reply>,
    {
        let answers = self.ask(domain, own, end, ask).await;
        Judgement {
            lines: self.judge(domain, &answers),
            truncated: answers.truncated(),
        }
    }

    async fn ask<F>(
        &self,
        domain: &str,
        own: &[String],
        end: Instant,
        ask: impl Fn(String, RecordType) -> F,
    ) -> Answers
    where
        F: Future<Output = Reply>,
    {
        let mut selectors = self.selectors.clone();
        for selector in own {
            if !selectors.contains(selector) {
                selectors.push(selector.clone());
            }
        }
        // One request for each type: a type that fails would fail the others of its request.
        let mut questions = vec![
            (domain.to_owned(), RecordType::Txt),
            (domain.to_owned(), RecordType::Mx),
            (domain.to_owned(), RecordType::Caa),
            (format!("_dmarc.{domain}"), RecordType::Txt),
            (format!("_mta-sts.{domain}"), RecordType::Txt),
        ];
        let first = questions.len();
        let key = |selector| (format!("{selector}._domainkey.{domain}"), RecordType::Txt);
        questions.extend(selectors.iter().map(key));
        let mut replies = ask_records(questions, end, &ask).await;
        let keys = replies.split_off(first);
        let Ok([mut txt, mut mx, mut caa, dmarc, mta_sts]) = <[Reply; 5]>::try_from(replies) else {
            unreachable!("one reply for each question");
        };
        fail_contradictions([&mut txt, &mut mx, &mut caa]);
        let mut spf = BTreeMap::from([(domain.to_owned(), txt)]);
        loop {
            let names = spf_names_needed(domain, &spf);
            if names.is_empty() {
                break;
            }
            let questions = names.iter().map(|name| (name.clone(), RecordType::Txt));
            let replies = ask_records(questions.collect(), end, &ask).await;
            spf.extend(names.into_iter().zip(replies));
        }
        Answers {
            spf,
            mx,
            caa,
            dmarc,
            mta_sts,
            dkim: selectors.into_iter().zip(keys).collect(),
        }
    }

    fn judge(&self, domain: &str, answers: &Answers) -> Vec<CheckLine> {
        self.checks
            .iter()
            .map(|(check, rule)| line(check, rule(domain, answers)))
            .collect()
    }

    /// The lines of a run that a stop ended before it had its answers.
    pub(crate) fn stopped(&self) -> Vec<CheckLine> {
        let checks = self.checks.iter();
        checks.map(|(check, _)| stopped_line(check)).collect()
    }
}

/// The line of a check that a stop ended.
pub(crate) fn stopped_line(check: &OutsideCheck) -> CheckLine {
    CheckLine {
        state: State::NotChecked,
        outputs: outputs(check, Some(Reason::Stopped.as_str()), Vec::new()),
    }
}

/// The line of a check with its one result.
pub(crate) fn line(check: &OutsideCheck, outcome: Outcome) -> CheckLine {
    let (value, state, reason) = match outcome.result {
        Judged::Value(value) => (Some(value), check.state_of(value), None),
        Judged::NotChecked(reason) => {
            let word = reason.as_str();
            (Some(word), check.state_of(word), Some(word))
        }
        Judged::Failed(reason) => (None, None, Some(reason.as_str())),
    };
    // A value that the observation does not have is never clean.
    let state = match state.unwrap_or(ResultState::CheckFailed) {
        ResultState::Clean => State::Clean,
        ResultState::NotChecked => State::NotChecked,
        ResultState::CheckFailed => State::CheckFailed,
        ResultState::Finding => State::Finding,
    };
    let result = json!({
        "address": null,
        "port": null,
        "value": value,
        "state": state.name(),
        "reason": reason,
        "evidence": outcome.evidence,
    });
    CheckLine {
        state,
        outputs: outputs(check, reason, vec![result]),
    }
}

/// The `outputs` of a check line. A passive check has no part and no egress, and the scope file ties
/// no target to the domain itself.
fn outputs(check: &OutsideCheck, reason: Option<&str>, results: Vec<Value>) -> Value {
    json!({
        "check": check.id(),
        "phase": check.phase().as_str(),
        "observe": check.observation().name,
        "part": null,
        "scope_target": null,
        "egress": null,
        "reason": reason,
        "results": results,
    })
}

/// The entry of a domain in the `outcome` line of its passive run. `found` holds what the search for
/// hosts gave, and is `None` for a run without a whole search.
pub(crate) fn outcome_entry(domain: &str, truncated: bool, found: Option<&Summary>) -> Value {
    json!({
        "domain": domain,
        "truncated": truncated.then_some("time"),
        "ct": found.map(|found| &found.ct),
        "wildcard_dns": found.map(|found| &found.wildcard_dns),
        "wildcard_reason": found.and_then(|found| found.wildcard_reason.map(Reason::as_str)),
        "hosts": found.map(|found| &found.hosts),
    })
}

/// Whether a reply says that its name exists. `None` for a reply that failed.
pub(crate) fn exists(reply: &Reply) -> Option<bool> {
    let resolved = reply.as_ref().ok()?;
    match (resolved.rcode, resolved.error) {
        (Rcode::Nxdomain, None) => Some(false),
        (Rcode::Noerror, None | Some(ResolveError::Limit)) => Some(true),
        _ => None,
    }
}

/// Fails the replies about one name whose servers contradict each other: one type says that the name
/// does not exist, and another one has records or an empty answer. The resolver finds this only
/// inside one request. A reply that failed for another reason keeps it.
fn fail_contradictions(replies: [&mut Reply; 3]) {
    let says = |word| replies.iter().any(|reply| exists(reply) == Some(word));
    if says(true) && says(false) {
        for reply in replies {
            if exists(reply).is_some() {
                *reply = Err(Reason::Servfail);
            }
        }
    }
}

/// Asks for the records of each question, at most [`OPEN`] at once, and gives the replies in the same
/// order. A name that is too long for DNS is not asked and gives `limit`. At `end`, each question
/// without a reply gives `time_limit`.
pub(crate) async fn ask_records<F>(
    questions: Vec<Question>,
    end: Instant,
    ask: &impl Fn(String, RecordType) -> F,
) -> Vec<Reply>
where
    F: Future<Output = Reply>,
{
    let ask = |(name, record): Question| async move {
        if valid_name(&name) {
            ask(name, record).await
        } else {
            Err(Reason::Limit)
        }
    };
    let replies = ask_all(questions, OPEN, end, ask).await;
    let late = |reply: Option<Reply>| reply.unwrap_or(Err(Reason::TimeLimit));
    replies.into_iter().map(late).collect()
}

/// Asks the questions, at most `most` at once, and gives their replies in the same order. A question
/// that has no reply at `end` gives `None`.
pub(crate) async fn ask_all<Q, R, F>(
    questions: Vec<Q>,
    most: usize,
    end: Instant,
    ask: impl Fn(Q) -> F,
) -> Vec<Option<R>>
where
    F: Future<Output = R>,
{
    let mut replies: Vec<Option<R>> = questions.iter().map(|_| None).collect();
    if Instant::now() >= end {
        return replies;
    }
    let mut waiting = questions.into_iter().enumerate();
    let mut open = Vec::with_capacity(most);
    let work = poll_fn(|context| {
        loop {
            while open.len() < most
                && let Some((index, question)) = waiting.next()
            {
                open.push((index, Box::pin(ask(question))));
            }
            let before = open.len();
            open.retain_mut(|(index, request)| match request.as_mut().poll(context) {
                Poll::Ready(reply) => {
                    replies[*index] = Some(reply);
                    false
                }
                Poll::Pending => true,
            });
            if open.is_empty() && waiting.len() == 0 {
                return Poll::Ready(());
            }
            // A request that ended leaves room for the next one, which must be polled once.
            if open.len() == before {
                return Poll::Pending;
            }
        }
    });
    // The time ran out when this is an error, and the replies say so already.
    let _ = timeout_at(end, pin!(work)).await;
    replies
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::{Cell, RefCell};
    use std::time::Duration;

    use checks::Library;
    use domain::lookup::{self, Caa, Mx, Resolved};
    use tokio::runtime::{Builder, Runtime};
    use tokio::time::sleep;

    /// The time that a fake request takes.
    const REQUEST: Duration = Duration::from_secs(10);

    fn checks() -> Checks {
        crate::outside_checks(&Library::built_in().unwrap()).unwrap()
    }

    /// A runtime whose clock moves on at once when every task waits.
    fn paused() -> Runtime {
        let mut builder = Builder::new_current_thread();
        builder.enable_time().start_paused(true).build().unwrap()
    }

    fn reply(name: &str, change: impl FnOnce(&mut lookup::Answers)) -> Reply {
        let mut answers = lookup::Answers {
            mx: Some(Vec::new()),
            txt: Some(Vec::new()),
            caa: Some(Vec::new()),
            ..lookup::Answers::default()
        };
        change(&mut answers);
        Ok(Resolved {
            name: name.to_owned(),
            rcode: Rcode::Noerror,
            error: None,
            answers,
        })
    }

    fn txt(name: &str, texts: &[&str]) -> Reply {
        let texts = texts.iter().map(|text| (*text).to_owned()).collect();
        reply(name, |answers| answers.txt = Some(texts))
    }

    /// The observation of each line with the value of its result, or the reason of one without a value.
    fn words(lines: &[CheckLine]) -> Vec<(&str, &str)> {
        let words = lines.iter().map(|line| {
            let result = &line.outputs["results"][0];
            let word = result["value"].as_str().or(result["reason"].as_str());
            (line.outputs["observe"].as_str().unwrap(), word.unwrap())
        });
        words.collect()
    }

    #[test]
    fn every_domain_check_has_a_rule() {
        let key = include_str!("../../domain/tests/fixtures/mail/rsa-2048.spki.txt");
        let key = format!("v=DKIM1; k=rsa; p={}", key.trim());
        let mx = Mx {
            preference: 10,
            exchange: "mail.a.example".into(),
        };
        let caa = Caa {
            flags: 0,
            tag: "issue".into(),
            value: "ca.example".into(),
        };
        let spf = |texts: &[&str]| BTreeMap::from([("a.example".to_owned(), txt("a", texts))]);
        let good = Answers {
            spf: spf(&["v=spf1 -all"]),
            mx: reply("a", |answers| answers.mx = Some(vec![mx])),
            caa: reply("a", |answers| answers.caa = Some(vec![caa])),
            dmarc: txt("d", &["v=DMARC1; p=reject"]),
            mta_sts: txt("m", &["v=STSv1; id=1;"]),
            dkim: vec![("k1".into(), txt("k", &[&key]))],
        };
        let bad = Answers {
            spf: spf(&["v=spf1 -all", "v=spf1 -all"]),
            mx: txt("a", &[]),
            caa: txt("a", &[]),
            dmarc: txt("d", &[]),
            mta_sts: txt("m", &[]),
            dkim: Vec::new(),
        };
        // Two rules that change places give another list for one of the two domains.
        for (answers, expected) in [
            (
                good,
                [
                    ("caa_record", "present"),
                    ("dkim_keys", "strong"),
                    ("dmarc_record", "one"),
                    ("dmarc_policy", "reject"),
                    ("mta_sts_record", "present"),
                    ("spf_lookups", "within_limit"),
                    ("spf_record", "one"),
                    ("spf_all", "fail"),
                    ("spoofing_level", "low"),
                ],
            ),
            (
                bad,
                [
                    ("caa_record", "missing"),
                    ("dkim_keys", "no_selector"),
                    ("dmarc_record", "missing"),
                    ("dmarc_policy", "no_dmarc"),
                    ("mta_sts_record", "no_mx"),
                    ("spf_lookups", "within_limit"),
                    ("spf_record", "multiple"),
                    ("spf_all", "no_all"),
                    ("spoofing_level", "high"),
                ],
            ),
        ] {
            let lines = checks().judge("a.example", &answers);
            assert_eq!(words(&lines), expected);
        }
    }

    #[test]
    fn each_name_is_asked_once_with_at_most_eight_requests_open() {
        let part = "a".repeat(60);
        let domain = format!("{part}.{part}.{part}.example");
        let long = "s".repeat(63);
        // `mail` is a built-in selector too, and the name of the long one is over 253 characters.
        let own = ["mail", "own", &long].map(str::to_owned);
        let asked = RefCell::new(Vec::new());
        let (open, most) = (Cell::new(0), Cell::new(0));
        let ask = |name: String, record: RecordType| {
            let (asked, open, most, domain) = (&asked, &open, &most, &domain);
            async move {
                asked.borrow_mut().push((name.clone(), record));
                open.set(open.get() + 1);
                most.set(most.get().max(open.get()));
                sleep(REQUEST).await;
                open.set(open.get() - 1);
                let texts: &[&str] = match name.as_str() {
                    name if name == domain => &["v=spf1 include:one.example a:x.example -all"],
                    "one.example" => &["v=spf1 include:two.example include:three.example -all"],
                    "two.example" => &["v=spf1 include:three.example -all"],
                    "three.example" => &["v=spf1 -all"],
                    _ => &[],
                };
                txt(&name, texts)
            }
        };
        let checks = checks();
        let judged = paused().block_on(async {
            let end = Instant::now() + Duration::from_secs(1800);
            checks.run(&domain, &own, end, ask).await
        });
        assert!(!judged.truncated);
        assert_eq!(most.get(), OPEN);
        let own_name = |label: &str| format!("{label}.{domain}");
        let mut expected = vec![
            (domain.clone(), RecordType::Txt),
            (domain.clone(), RecordType::Mx),
            (domain.clone(), RecordType::Caa),
            (own_name("_dmarc"), RecordType::Txt),
            (own_name("_mta-sts"), RecordType::Txt),
            (own_name("own._domainkey"), RecordType::Txt),
        ];
        for selector in &checks.selectors {
            let name = own_name(&format!("{selector}._domainkey"));
            expected.push((name, RecordType::Txt));
        }
        for name in ["one.example", "two.example", "three.example"] {
            expected.push((name.to_owned(), RecordType::Txt));
        }
        expected.sort();
        let mut asked = asked.into_inner();
        asked.sort();
        assert_eq!(asked, expected);
        // A selector that cannot be asked is a failed check and never a clean one.
        assert_eq!(words(&judged.lines)[1], ("dkim_keys", "limit"));
        assert_eq!(judged.lines[1].state, State::CheckFailed);
    }

    #[test]
    fn the_time_limit_keeps_the_answers_that_came() {
        let asked = RefCell::new(Vec::new());
        let ask = |name: String, record: RecordType| {
            let asked = &asked;
            async move {
                asked.borrow_mut().push(name.clone());
                if record == RecordType::Mx {
                    std::future::pending::<()>().await;
                }
                sleep(REQUEST).await;
                match name.as_str() {
                    "a.example" => txt(&name, &["v=spf1 include:one.example -all"]),
                    _ => txt(&name, &[]),
                }
            }
        };
        let limit = Duration::from_secs(1800);
        let judged = paused().block_on(async {
            let start = Instant::now();
            let judged = checks().run("a.example", &[], start + limit, ask).await;
            assert_eq!(start.elapsed(), limit);
            judged
        });
        assert_eq!(
            outcome_entry("a.example", judged.truncated, None)["truncated"],
            "time"
        );
        assert_eq!(
            words(&judged.lines),
            [
                ("caa_record", "missing"),
                ("dkim_keys", "no_selector"),
                ("dmarc_record", "missing"),
                ("dmarc_policy", "no_dmarc"),
                ("mta_sts_record", "time_limit"),
                ("spf_lookups", "time_limit"),
                ("spf_record", "one"),
                ("spf_all", "time_limit"),
                ("spoofing_level", "time_limit"),
            ]
        );
        // The names of the next round are not asked any more.
        assert!(!asked.borrow().contains(&"one.example".to_owned()));
    }
}
