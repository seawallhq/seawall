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
//! See docs/designs/domain_assessment.md, "Ownership proof", "Gateway operations" and "Record".

use std::io;
use std::sync::{MutexGuard, PoisonError};

use domain::lookup::{DnsProof, Request, Response, valid_name};
use domain::proof::{new_token, proved, record_name, record_value};
use domain::reasons::Reason;
use domain::state::Domains;
use evidence::{Kind, State};
use gateway::lookup_client::{LookupClient, LookupError};
use gateway::scope;
use serde_json::{Value, json};
use tokio::runtime::Runtime;

use crate::{Caller, Entry, Gateway, record_failed};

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
        let mut domains = self.lock_domains();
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
        let proof = self.in_scope(domain).and_then(|()| {
            let token = self.token(domain)?;
            let ask = ask_proof(&self.lookup, None, domain, token);
            Ok(ask_now(runtime, ask)?)
        });
        let proof = match proof {
            Ok(proof) => proof,
            Err(refused) => {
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
    pub(crate) fn token(&self, domain: &str) -> Result<String, Refused> {
        let domains = self.lock_domains();
        let state = domains.get(domain).ok_or(Reason::NoToken)?;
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
        self.write_proof(
            &mut self.lock_domains(),
            corr,
            action,
            domain,
            state,
            outputs,
        )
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
        let (fingerprint, _) = self.write_event(Some(action), corr, inputs, entry, |event| {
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
        *domains = next;
        Some(ProofLine {
            fingerprint,
            lapsed,
        })
    }

    /// The state of the domains. A poisoned lock keeps its value, because a change is one
    /// assignment.
    pub(crate) fn lock_domains(&self) -> MutexGuard<'_, Domains> {
        self.domains.lock().unwrap_or_else(PoisonError::into_inner)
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

    use domain::lookup::{MAX_DETAIL, Refusal};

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
