//! The ownership proof of a domain: `domain_add` makes its token, and `domain_prove` checks its proof
//! by DNS.
//!
//! The gateway asks the lookup service (`gateway::lookup_client`) and judges the answer with
//! `domain::proof::proved`. Only an answer that passes the second parse gives a result. A lookup that
//! fails is a refusal and writes no `proof` line, so a service that is down never starts a lapse.
//!
//! The state of the domains is folded from the `proof` lines of the record at start. After that, each
//! new line goes through `Gateway::write_proof`, which folds the line before it writes it. So the
//! `lapsed` of the line, the answer and a later fold agree. No lock is held during a lookup.
//!
//! The state belongs to one opening of the record. After a failed append, of any operation, the
//! gateway opens the record again, and then another folder can be in its place. So each use of the
//! state goes through `Gateway::current_domains`, which reads the record again when it was opened
//! since, and refuses a record that lacks the last line that the state knows.
//!
//! See docs/designs/domain_assessment.md, "Ownership proof", "Gateway operations" and "Record".

use std::io;
use std::sync::MutexGuard;
use std::sync::atomic::Ordering;

use domain::lookup::{DnsProof, Request, Response, valid_name};
use domain::proof::{new_token, proved, record_name, record_value};
use domain::reasons::Reason;
use domain::state::Domains;
use evidence::{Event, Kind, State};
use gateway::lookup_client::{LookupClient, LookupError};
use gateway::scope;
use serde_json::{Value, json};
use tokio::runtime::Runtime;

use crate::{Caller, Entry, Gateway, record_failed};

/// The state of the domains, and the place in the record that it belongs to.
pub(crate) struct HeldDomains {
    domains: Domains,
    /// The fingerprint of the last line that the state knows. A record without it is another one.
    last: String,
    /// The opening of the record that the state belongs to ([`Gateway::openings`]). `None` after a
    /// panic with the lock held, which can have left the state behind the record.
    opening: Option<u64>,
}

impl HeldDomains {
    /// The state that the start read, up to the line with the fingerprint `last`.
    pub(crate) fn new(domains: Domains, last: String) -> Self {
        HeldDomains {
            domains,
            last,
            opening: Some(0),
        }
    }
}

/// Why a proof check has no result.
pub(crate) enum NoProof {
    /// The domain gets a `refusal` line.
    Refused(Refused),
    /// The state of the domains cannot be read from the record, so no line can be written.
    Record,
}

impl<T: Into<Refused>> From<T> for NoProof {
    fn from(refused: T) -> Self {
        NoProof::Refused(refused.into())
    }
}

/// Why a domain got no result, as its `refusal` line says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refused {
    pub(crate) reason: Reason,
    pub(crate) detail: Option<String>,
}

impl From<Reason> for Refused {
    fn from(reason: Reason) -> Self {
        Refused {
            reason,
            detail: None,
        }
    }
}

impl From<LookupError> for Refused {
    fn from(error: LookupError) -> Self {
        Refused {
            reason: error.reason,
            detail: Some(error.detail),
        }
    }
}

impl Refused {
    /// The `outputs` of the `refusal` line.
    pub(crate) fn outputs(&self) -> Value {
        json!({ "reason": self.reason.as_str(), "detail": self.detail })
    }
}

/// A `proof` line that was written.
struct ProofLine {
    fingerprint: String,
    /// Whether the domain is lapsed after the line.
    lapsed: bool,
}

/// A runtime for the lookups of one request or one run.
pub(crate) fn runtime() -> io::Result<Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
}

/// Builds a runtime and runs the lookup on it. Without a runtime no request can go out, so that is
/// `lookup_unavailable`.
pub(crate) fn ask_now<T>(
    build: impl FnOnce() -> io::Result<Runtime>,
    ask: impl Future<Output = Result<T, LookupError>>,
) -> Result<T, LookupError> {
    build()
        .map_err(|e| LookupError::unavailable(format_args!("starting the lookup runtime: {e}")))?
        .block_on(ask)
}

/// A response that is not the answer to its request. A refusal of the service, such as `busy`, is
/// `lookup_unavailable` with the word of the service.
fn no_answer(response: Response) -> LookupError {
    match response {
        Response::Refused(refused) => {
            let word = json!(refused.error);
            let word = word.as_str().unwrap_or_default();
            match refused.detail {
                Some(detail) => LookupError::unavailable(format_args!("{word}: {detail}")),
                None => LookupError::unavailable(word),
            }
        }
        _ => LookupError {
            reason: Reason::LookupBadOutput,
            detail: "the response is of another request".into(),
        },
    }
}

/// Asks for the proof record of a domain, for this run or outside a run.
pub(crate) async fn ask_proof(
    client: &LookupClient,
    run: Option<&str>,
    domain: &str,
    token: String,
) -> Result<DnsProof, LookupError> {
    let request = Request::ProofDns {
        run: run.map(str::to_owned),
        domain: domain.to_owned(),
        token,
    };
    match client.ask(&request).await? {
        Response::Proof(proof) => Ok(proof),
        response => Err(no_answer(response)),
    }
}

/// Tells the service that a run ended. For a run that it does not know, it changes nothing.
pub(crate) async fn ask_end_run(client: &LookupClient, run: &str) -> Result<(), LookupError> {
    let request = Request::EndRun {
        run: run.to_owned(),
    };
    match client.ask(&request).await? {
        Response::Ended => Ok(()),
        response => Err(no_answer(response)),
    }
}

impl Gateway {
    /// Runs `domain_add`: makes the token of a domain and writes it in a `proof` line. The refusals
    /// come in this order: `scope_file_invalid`, `not_in_scope`, `not_available` for a name that is
    /// too long for a proof record, and `domain_exists`, whose answer has the `value` of the token
    /// that the domain has.
    pub(crate) fn domain_add(&self, caller: &Caller, request: &Value, domain: &str) -> Value {
        let refuse = |reason: &str, detail: Option<String>| {
            self.refuse_domain(caller, "domain_add", request, Some(domain), reason, detail)
        };
        if let Err(refused) = self.in_scope(domain) {
            return refuse(refused.reason.as_str(), refused.detail);
        }
        let label = record_name(domain);
        if !valid_name(&label) {
            let detail = "the name is too long: with _seawall-proof. it is over 253 characters";
            return refuse("not_available", Some(detail.into()));
        }
        // The lock is held from the test to the line, so two requests make one token.
        let Some(mut held) = self.current_domains() else {
            return record_failed();
        };
        if let Some(state) = held.domains.get(domain) {
            let mut answer = refuse(Reason::DomainExists.as_str(), None);
            if answer["error"] == Reason::DomainExists.as_str() {
                answer["value"] = json!(record_value(&state.token));
            }
            return answer;
        }
        let token = new_token();
        let value = record_value(&token);
        let outputs = json!({ "token": token, "label": label, "value": value });
        let Some(line) = self.write_proof(&mut held, None, "domain_add", domain, None, outputs)
        else {
            return record_failed();
        };
        json!({
            "ok": true,
            "domain": domain,
            "label": label,
            "value": value,
            "fingerprint": line.fingerprint,
        })
    }

    /// Runs `domain_prove`: one proof check of a domain, outside any run, so it waits for none and
    /// the stop state does not refuse it. The refusals come in this order: `scope_file_invalid`,
    /// `not_in_scope`, `no_token`, `lookup_unavailable` and `lookup_bad_output`.
    pub(crate) fn domain_prove(&self, caller: &Caller, request: &Value, domain: &str) -> Value {
        let action = "domain_prove";
        let check = || -> Result<DnsProof, NoProof> {
            self.in_scope(domain)?;
            let token = self.token(domain)?;
            let ask = ask_proof(&self.lookup, None, domain, token);
            Ok(ask_now(runtime, ask)?)
        };
        let proof = match check() {
            Ok(proof) => proof,
            Err(NoProof::Record) => return record_failed(),
            Err(NoProof::Refused(refused)) => {
                let reason = refused.reason.as_str();
                let detail = refused.detail;
                return self.refuse_domain(caller, action, request, Some(domain), reason, detail);
            }
        };
        let Some(line) = self.write_result(None, action, domain, &proof) else {
            return record_failed();
        };
        json!({
            "ok": true,
            "domain": domain,
            "state": state_of(&proof).name(),
            "lapsed": line.lapsed,
            "error": proof.error,
            "servers": proof.servers,
            "cname": proof.cname,
            "fingerprint": line.fingerprint,
        })
    }

    /// Whether the scope file, read again for each request, holds the domain.
    fn in_scope(&self, domain: &str) -> Result<(), Refused> {
        let scope = scope::load(&self.config.scope).map_err(|detail| Refused {
            reason: Reason::ScopeFileInvalid,
            detail: Some(detail),
        })?;
        if scope.domains.iter().any(|d| d.name == domain) {
            Ok(())
        } else {
            Err(Reason::NotInScope.into())
        }
    }

    /// The token of a domain, or `no_token`.
    pub(crate) fn token(&self, domain: &str) -> Result<String, NoProof> {
        let held = self.current_domains().ok_or(NoProof::Record)?;
        let state = held.domains.get(domain).ok_or(Reason::NoToken)?;
        Ok(state.token.clone())
    }

    /// Writes the result of a proof check and says whether the write worked.
    pub(crate) fn write_check(&self, run: &str, domain: &str, proof: &DnsProof) -> bool {
        self.write_result(Some(run), "daily", domain, proof)
            .is_some()
    }

    fn write_result(
        &self,
        corr: Option<&str>,
        action: &str,
        domain: &str,
        proof: &DnsProof,
    ) -> Option<ProofLine> {
        let outputs = json!({
            "error": proof.error,
            "servers": proof.servers,
            "cname": proof.cname,
        });
        let state = Some(state_of(proof));
        let mut held = self.current_domains()?;
        self.write_proof(&mut held, corr, action, domain, state, outputs)
    }

    /// Writes one `proof` line and keeps the state after it. It folds the line into a copy of the
    /// state first, takes the line's `lapsed` from there, and keeps the copy only when the line is
    /// in the record. The caller holds the lock of the state.
    fn write_proof(
        &self,
        held: &mut HeldDomains,
        corr: Option<&str>,
        action: &str,
        domain: &str,
        state: Option<State>,
        outputs: Value,
    ) -> Option<ProofLine> {
        let mut next = held.domains.clone();
        let mut lapsed = false;
        let entry = Entry {
            kind: Kind::Proof,
            target: Some(domain.to_owned()),
            outputs,
            state,
        };
        let inputs = json!({ "method": "dns" });
        let fingerprint = self.write_held(held, action, corr, inputs, entry, |event| {
            // The fields of the line that the fold reads.
            next.add(&json!({
                "time": event.time,
                "kind": event.kind.name(),
                "target": event.target,
                "action": event.action,
                "inputs": event.inputs,
                "outputs": event.outputs,
                "state": event.state.map(State::name),
            }))
            .map_err(|e| e.to_string())?;
            if event.state.is_some() {
                lapsed = next.get(domain).is_some_and(|state| state.lapsed);
                event.outputs["lapsed"] = json!(lapsed);
            }
            Ok(())
        })?;
        held.domains = next;
        Some(ProofLine {
            fingerprint,
            lapsed,
        })
    }

    /// Writes a line of a daily run that is no `proof` line. It belongs to the record that holds the
    /// other lines of the run, so it needs the current state too.
    pub(crate) fn write_run_line(
        &self,
        run: &str,
        action: &str,
        inputs: Value,
        entry: Entry,
    ) -> Option<String> {
        let mut held = self.current_domains()?;
        self.write_held(&mut held, action, Some(run), inputs, entry, |_| Ok(()))
    }

    /// Writes a line to the record that the state belongs to, and to no other: since the state was
    /// taken, a failed append of another request can have opened the record again.
    fn write_held(
        &self,
        held: &mut HeldDomains,
        action: &str,
        corr: Option<&str>,
        inputs: Value,
        entry: Entry,
        prepare: impl FnOnce(&mut Event) -> Result<(), String>,
    ) -> Option<String> {
        let opening = held.opening;
        // The writer lock is held while this runs.
        let checked = |event: &mut Event| {
            if opening != Some(self.openings.load(Ordering::Relaxed)) {
                return Err("the record was opened again during the operation".into());
            }
            prepare(event)
        };
        let (fingerprint, _) = self.write_event(Some(action), corr, inputs, entry, checked)?;
        held.last.clone_from(&fingerprint);
        Some(fingerprint)
    }

    /// The lock on the state of the domains, with the state as the record has it. `None` when the
    /// state had to be read again and that failed: the operation then answers and writes nothing from
    /// it, and the next use tries again.
    fn current_domains(&self) -> Option<MutexGuard<'_, HeldDomains>> {
        let mut held = self.lock_domains();
        let is_current = {
            let record = self.lock_record();
            record.is_some() && held.opening == Some(self.openings.load(Ordering::Relaxed))
        };
        if !is_current {
            match self.read_domains(&held.last) {
                Ok(read) => *held = read,
                Err(e) => {
                    eprintln!("seawall-gatewayd: reading the domains of the record: {e}");
                    // The writer can belong to a folder that is not the record. The next append
                    // opens the record again.
                    *self.lock_record() = None;
                    return None;
                }
            }
        }
        Some(held)
    }

    /// The lock on the state of the domains. The poison of a panic is cleared, so one panic causes
    /// one new read and not one for each later operation.
    fn lock_domains(&self) -> MutexGuard<'_, HeldDomains> {
        self.domains.lock().unwrap_or_else(|poisoned| {
            self.domains.clear_poison();
            let mut held = poisoned.into_inner();
            held.opening = None;
            held
        })
    }

    /// Reads the state of the domains from the record. It refuses a record without the line with the
    /// fingerprint `known`: a record only grows, so that is another one, such as an empty folder or a
    /// copy from before that line.
    fn read_domains(&self, known: &str) -> Result<HeldDomains, String> {
        let mut domains = self.config.no_domains();
        let mut folded = Ok(());
        let mut found = false;
        let (opening, last) = self.read_again(|line| {
            // Each line holds the fingerprint of the line before it.
            found |= line["prev"] == known;
            if folded.is_ok() {
                folded = domains.add(&line);
            }
        })?;
        folded.map_err(|e| e.to_string())?;
        if !found && last != known {
            return Err("the record lacks a line that it had before".into());
        }
        Ok(HeldDomains {
            domains,
            last,
            opening: Some(opening),
        })
    }

    /// Refuses a request of a domain operation: the line and the answer have a `detail`, a text or
    /// null.
    pub(crate) fn refuse_domain(
        &self,
        caller: &Caller,
        action: &str,
        request: &Value,
        target: Option<&str>,
        reason: &str,
        detail: Option<String>,
    ) -> Value {
        let outputs = json!({ "reason": reason, "detail": detail });
        let target = target.map(str::to_owned);
        let mut answer = self.refuse(caller, Some(action), request, target, reason, outputs);
        if answer["error"] == reason {
            answer["detail"] = json!(detail);
        }
        answer
    }
}

/// The state of the `proof` line of these answers.
fn state_of(proof: &DnsProof) -> State {
    if proved(proof) {
        State::Proved
    } else {
        State::NotProved
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::thread;

    use domain::lookup::{MAX_DETAIL, Refusal};

    use crate::tests::test_gateway;

    const A: &str = "a.example";

    /// Adds the domain [`A`], which this scope file holds.
    fn add(gateway: &Gateway) -> Value {
        fs::write(&gateway.config.scope, "[[domain]]\nname = \"a.example\"\n").unwrap();
        let caller = Caller {
            uid: 0,
            user: None,
            role: None,
        };
        gateway.domain_add(&caller, &json!({ "op": "domain_add" }), A)
    }

    /// An append that reports an error can leave its line in the record.
    #[test]
    fn a_line_that_the_state_missed_counts_after_a_failed_write() {
        let (gateway, dir) = test_gateway("domains-missed");
        let token = "b".repeat(64);
        let entry = Entry {
            kind: Kind::Proof,
            target: Some(A.into()),
            outputs: json!({ "token": token }),
            state: None,
        };
        let inputs = json!({ "method": "dns" });
        assert!(
            gateway
                .write_inputs(Some("domain_add"), inputs, None, entry)
                .is_some()
        );
        // The start of another line, as a kill or a full disk leaves it.
        let record = &gateway.config.record;
        let last = evidence::record_files(record).unwrap().pop().unwrap();
        let mut file = OpenOptions::new().append(true).open(last).unwrap();
        file.write_all(br#"{"v":4,"insta"#).unwrap();
        *gateway.lock_record() = None;
        let answer = add(&gateway);
        assert_eq!(answer["error"], "domain_exists", "{answer}");
        assert_eq!(answer["value"], record_value(&token));
        evidence::verify_chain(record).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    /// Another request can fail its append while an operation holds the state.
    #[test]
    fn a_record_that_was_opened_again_during_an_operation_gets_no_line() {
        let (gateway, dir) = test_gateway("domains-opened");
        let mut held = gateway.current_domains().unwrap();
        *gateway.lock_record() = None;
        let outputs = json!({ "token": new_token() });
        let line = gateway.write_proof(&mut held, None, "domain_add", A, None, outputs);
        assert!(line.is_none());
        assert!(held.domains.get(A).is_none());
        drop(held);
        let record = &gateway.config.record;
        assert!(evidence::read_all(record).unwrap().is_empty());
        // The next operation reads the record and goes on.
        assert_eq!(add(&gateway)["ok"], true);
        assert_eq!(evidence::read_all(record).unwrap().len(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_panic_with_the_domains_held_causes_one_read_of_the_record() {
        let (gateway, dir) = test_gateway("domains-panic");
        assert_eq!(add(&gateway)["ok"], true);
        let joined = thread::scope(|scope| {
            let holder = scope.spawn(|| {
                let mut held = gateway.lock_domains();
                held.domains = gateway.config.no_domains();
                panic!("poison the lock of the domains for the test");
            });
            holder.join()
        });
        assert!(joined.is_err());
        assert!(gateway.domains.is_poisoned());
        assert_eq!(add(&gateway)["error"], "domain_exists");
        assert!(!gateway.domains.is_poisoned());
        assert!(gateway.lock_domains().opening.is_some());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_runtime_that_cannot_be_built_is_lookup_unavailable() {
        let failed = ask_now(|| Err(io::Error::other("no more files")), async {
            panic!("a request went out") as Result<(), LookupError>
        });
        let error = failed.expect_err("a refusal");
        assert_eq!(error.reason, Reason::LookupUnavailable);
        assert_eq!(error.detail, "starting the lookup runtime: no more files");
    }

    #[test]
    fn a_refusal_of_the_service_is_lookup_unavailable_with_its_word() {
        let long = "d".repeat(MAX_DETAIL);
        for (refusal, detail, expected) in [
            (Refusal::Busy, None, "busy".to_owned()),
            (Refusal::BadRequest, Some("why"), "bad_request: why".into()),
            (
                Refusal::Internal,
                Some(long.as_str()),
                format!("internal: {}", &long[..MAX_DETAIL - 10]),
            ),
        ] {
            let error = no_answer(Response::refused(refusal, detail));
            assert_eq!(error.reason, Reason::LookupUnavailable);
            assert_eq!(error.detail, expected);
        }
        assert_eq!(no_answer(Response::Ended).reason, Reason::LookupBadOutput);
    }
}
