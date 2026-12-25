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
//! A failed write leaves no line and changes no state, and the gateway writes only to the record that
//! it read at start. So the state is read again only after a panic with its lock held
//! (`Gateway::current_domains`).
//!
//! See docs/designs/domain_assessment.md, "Ownership proof", "Gateway operations" and "Record".

use std::io;
use std::net::IpAddr;
use std::sync::MutexGuard;

use domain::lookup::{Certificates, DnsProof, RecordType, Request, Response};
use domain::mail::Reply;
use domain::proof::{new_token, proved, record_name, record_value};
use domain::reasons::Reason;
use domain::state::Domains;
use evidence::{Event, Kind, State};
use gateway::lookup_client::{LookupClient, LookupError};
use gateway::scope;
use serde_json::{Value, json};
use tokio::runtime::Runtime;

use crate::{Caller, Entry, Gateway, current, log, record_failed};

/// Why a proof check has no result.
pub(crate) enum NoProof {
    /// The domain gets a `refusal` line.
    Refused(Refused),
    /// The record cannot be read, or another one is in its place, so no line can be written.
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
pub(crate) struct ProofLine {
    fingerprint: String,
    /// Whether the domain is lapsed after the line.
    pub(crate) lapsed: bool,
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

/// Asks for the records of one type of a name, for this run. The first usable answer of its name
/// servers counts. The reply of a request that failed is its reason.
pub(crate) async fn ask_resolve(
    client: &LookupClient,
    run: &str,
    name: String,
    record: RecordType,
) -> Reply {
    let request = Request::Resolve {
        run: Some(run.to_owned()),
        name,
        types: vec![record],
    };
    ask_records(client, &request).await
}

/// The same, from every name server of the name. When two of them differ, the reply says so.
pub(crate) async fn ask_agreed(
    client: &LookupClient,
    run: &str,
    name: String,
    record: RecordType,
) -> Reply {
    let request = Request::ResolveAgreed {
        run: Some(run.to_owned()),
        name,
        record_type: record,
    };
    ask_records(client, &request).await
}

async fn ask_records(client: &LookupClient, request: &Request) -> Reply {
    let answer = match client.ask(request).await {
        Ok(Response::Resolved(resolved)) => return Ok(resolved),
        Ok(response) => no_answer(response),
        Err(error) => error,
    };
    Err(answer.reason)
}

/// Searches the certificate logs for the names under a domain, for this run.
pub(crate) async fn ask_ct(
    client: &LookupClient,
    run: &str,
    domain: &str,
) -> Result<Certificates, Reason> {
    let request = Request::Ct {
        run: Some(run.to_owned()),
        domain: domain.to_owned(),
    };
    let answer = match client.ask(&request).await {
        Ok(Response::Ct(certificates)) => return Ok(certificates),
        Ok(response) => no_answer(response),
        Err(error) => error,
    };
    Err(answer.reason)
}

/// Asks the registry of an address for its owner, for this run. A registry can name none. The error is
/// the word that says why there is no answer.
pub(crate) async fn ask_rdap(
    client: &LookupClient,
    run: &str,
    address: IpAddr,
) -> Result<Option<String>, String> {
    let request = Request::Rdap {
        run: Some(run.to_owned()),
        address,
    };
    let answer = match client.ask(&request).await {
        Ok(Response::Rdap(Ok(network))) => return Ok(network.owner),
        Ok(Response::Rdap(Err(error))) => return Err(error.to_string()),
        Ok(response) => no_answer(response),
        Err(error) => error,
    };
    Err(answer.reason.as_str().to_owned())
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
    /// come in this order: `scope_file_invalid`, `not_in_scope`, and `domain_exists`, whose answer has
    /// the `value` of the token that the domain has. The scope file holds no name that is too long for
    /// a proof record.
    pub(crate) fn domain_add(&self, caller: &Caller, request: &Value, domain: &str) -> Value {
        let refuse = |reason: &str, detail: Option<String>| {
            self.refuse_domain(caller, "domain_add", request, Some(domain), reason, detail)
        };
        if let Err(refused) = self.in_scope(domain) {
            return refuse(refused.reason.as_str(), refused.detail);
        }
        let label = record_name(domain);
        // The lock is held from the test to the line, so two requests make one token.
        let Some(mut domains) = self.current_domains() else {
            return record_failed();
        };
        if let Some(state) = domains.get(domain) {
            let mut answer = refuse(Reason::DomainExists.as_str(), None);
            if answer["error"] == Reason::DomainExists.as_str() {
                answer["value"] = json!(record_value(&state.token));
            }
            return answer;
        }
        let token = new_token();
        let value = record_value(&token);
        let outputs = json!({ "token": token, "label": label, "value": value });
        let Some(line) = self.write_proof(&mut domains, None, "domain_add", domain, None, outputs)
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

    /// The domains of the scope file, read again for each request.
    pub(crate) fn scope_domains(&self) -> Result<Vec<scope::Domain>, Refused> {
        let scope = scope::load(&self.config.scope).map_err(|detail| Refused {
            reason: Reason::ScopeFileInvalid,
            detail: Some(detail),
        })?;
        Ok(scope.domains)
    }

    /// Whether the scope file holds the domain.
    fn in_scope(&self, domain: &str) -> Result<(), Refused> {
        if self.scope_domains()?.iter().any(|d| d.name == domain) {
            Ok(())
        } else {
            Err(Reason::NotInScope.into())
        }
    }

    /// Whether the domain is lapsed now.
    pub(crate) fn lapsed(&self, domain: &str) -> Result<bool, NoProof> {
        let domains = self.current_domains().ok_or(NoProof::Record)?;
        Ok(domains.get(domain).is_some_and(|state| state.lapsed))
    }

    /// The token of a domain for a proof check, or `no_token`. No lookup goes out for a line that the
    /// record cannot take, so the record is compared first.
    pub(crate) fn token(&self, domain: &str) -> Result<String, NoProof> {
        let token = {
            let domains = self.current_domains().ok_or(NoProof::Record)?;
            let state = domains.get(domain).ok_or(Reason::NoToken)?;
            state.token.clone()
        };
        // The writer lock ends with this statement, before the message.
        let checked = self.lock_record().check();
        checked.map_err(|e| {
            log::error(format_args!("no proof check of {domain}: {e}"));
            NoProof::Record
        })?;
        Ok(token)
    }

    /// Writes the result of a proof check, for this run or outside a run.
    pub(crate) fn write_result(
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
        let mut domains = self.current_domains()?;
        self.write_proof(&mut domains, corr, action, domain, state, outputs)
    }

    /// Writes one `proof` line and keeps the state after it. It folds the line into a copy of the
    /// state first, takes the line's `lapsed` from there, and keeps the copy only when the line is
    /// in the record. The caller holds the lock of the state.
    fn write_proof(
        &self,
        domains: &mut Domains,
        corr: Option<&str>,
        action: &str,
        domain: &str,
        state: Option<State>,
        outputs: Value,
    ) -> Option<ProofLine> {
        let mut next = domains.clone();
        let mut lapsed = false;
        let entry = Entry {
            kind: Kind::Proof,
            target: Some(domain.to_owned()),
            outputs,
            state,
        };
        let inputs = json!({ "method": "dns" });
        let fold = |event: &mut Event| {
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
        };
        let (fingerprint, _) = self.write_event(Some(action), corr, inputs, entry, fold)?;
        *domains = next;
        Some(ProofLine {
            fingerprint,
            lapsed,
        })
    }

    /// Writes a line of a run of domains that is no `proof` line, so it changes no state.
    pub(crate) fn write_run_line(
        &self,
        run: &str,
        action: &str,
        inputs: Value,
        entry: Entry,
    ) -> Option<String> {
        self.write_event(Some(action), Some(run), inputs, entry, |_| Ok(()))
            .map(|(fingerprint, _)| fingerprint)
    }

    /// The lock on the state of the domains, as [`current`] gives it.
    fn current_domains(&self) -> Option<MutexGuard<'_, Domains>> {
        current(&self.domains, || {
            let mut domains = self.config.no_domains();
            let mut folded = Ok(());
            self.read_record(|line| {
                if folded.is_ok() {
                    folded = domains.add(&line);
                }
            })
            .map_err(|e| e.to_string())?;
            folded.map_err(|e| e.to_string())?;
            Ok(domains)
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
pub(crate) fn state_of(proof: &DnsProof) -> State {
    if proved(proof) {
        State::Proved
    } else {
        State::NotProved
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use std::fs;

    use domain::lookup::{MAX_DETAIL, Refusal};

    use crate::tests::{poison, test_gateway};

    pub(crate) const A: &str = "a.example";

    /// Adds the domain [`A`], which this scope file holds.
    pub(crate) fn add(gateway: &Gateway) -> Value {
        fs::write(&gateway.config.scope, "[[domain]]\nname = \"a.example\"\n").unwrap();
        let caller = Caller {
            uid: 0,
            user: None,
            role: None,
        };
        gateway.domain_add(&caller, &json!({ "op": "domain_add" }), A)
    }

    /// A panic can come between the line and the change of the state.
    #[test]
    fn a_line_that_the_state_missed_counts_after_a_panic() {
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
        poison(&gateway.domains);
        let answer = add(&gateway);
        assert_eq!(answer["error"], "domain_exists", "{answer}");
        assert_eq!(answer["value"], record_value(&token));
        evidence::verify_chain(&gateway.config.record).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_panic_with_the_domains_held_causes_one_read_of_the_record() {
        let (gateway, dir) = test_gateway("domains-panic");
        assert_eq!(add(&gateway)["ok"], true);
        *gateway.domains.lock().unwrap() = gateway.config.no_domains();
        poison(&gateway.domains);
        // A read that fails leaves the state as not trusted, and the next operation reads again.
        let (record, saved) = (&gateway.config.record, dir.join("saved"));
        fs::rename(record, &saved).unwrap();
        assert_eq!(add(&gateway), record_failed());
        assert!(gateway.domains.is_poisoned());
        fs::rename(&saved, record).unwrap();
        assert_eq!(add(&gateway)["error"], "domain_exists");
        assert!(!gateway.domains.is_poisoned());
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
