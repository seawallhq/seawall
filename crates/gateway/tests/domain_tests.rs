//! The operations `domain_add`, `domain_prove` and `domain_daily` of a running gateway, against a fake
//! lookup service. Each test ends with the independent verifier of the record.

#[path = "support/domain_gateway.rs"]
mod domain_gateway;

use std::fs;
use std::thread;
use std::time::{Duration, Instant};

use domain::data::{ROOT_HINTS, ROOT_HINTS_NAME, data_sha256};
use domain::lookup::{Answer, MAX_RESPONSE, ProofError, Refusal, Request, Response};
use domain_gateway::{
    Gateway, NO_GROUP, PATIENCE, Service, add, bad, daily, good, group, proof, prove,
    record_failed, refused, scope,
};
use evidence::{Event, Kind, State, VERSION, Writer};
use serde_json::{Value, json};

const A: &str = "a.example";
const B: &str = "b.example";
const C: &str = "c.example";

fn control(op: &str) -> Value {
    json!({ "op": op })
}

/// The `inputs` of a `refusal` line of the test user.
fn asked(gateway: &Gateway, request: &Value) -> Value {
    let lines = gateway.lines();
    let caller = lines
        .iter()
        .map(|line| &line["inputs"]["caller"])
        .find(|caller| caller.is_object())
        .expect("a line with the caller");
    assert_eq!(caller["role"], "approver");
    json!({ "caller": caller, "request": request })
}

/// The bare line of a token.
fn token_line(domain: &str, token: &str) -> Value {
    json!({
        "kind": "proof",
        "action": "domain_add",
        "target": domain,
        "corr": null,
        "inputs": { "method": "dns" },
        "outputs": {
            "token": token,
            "label": format!("_seawall-proof.{domain}"),
            "value": format!("seawall-proof={token}"),
        },
        "state": null,
    })
}

/// The bare line of a proof check whose servers are those of `good` or `bad`.
fn proof_line(domain: &str, action: &str, corr: &Value, second: &str, lapsed: bool) -> Value {
    let state = if second == "token" {
        "proved"
    } else {
        "not_proved"
    };
    json!({
        "kind": "proof",
        "action": action,
        "target": domain,
        "corr": corr,
        "inputs": { "method": "dns" },
        "outputs": {
            "error": null,
            "servers": [
                { "name": "ns1.example", "address": "192.0.2.1", "answer": "token" },
                { "name": "ns2.example", "address": "192.0.2.2", "answer": second },
            ],
            "cname": null,
            "lapsed": lapsed,
        },
        "state": state,
    })
}

/// The bare `refusal` line of one domain of a run.
fn refusal_line(
    gateway: &Gateway,
    domain: &str,
    run: &Value,
    reason: &str,
    detail: Option<&str>,
) -> Value {
    json!({
        "kind": "refusal",
        "action": "domain_daily",
        "target": domain,
        "corr": run,
        "inputs": asked(gateway, &daily()),
        "outputs": { "reason": reason, "detail": detail },
        "state": null,
    })
}

/// The bare `intent` line of a daily run.
fn intent_line(run: &Value, queued_after: &Value, domains: &[&str]) -> Value {
    let mut line = json!({
        "kind": "intent",
        "action": "run",
        "target": null,
        "corr": run,
        "inputs": {
            "phase": "passive",
            "trigger": "daily",
            "queued_after": queued_after,
            "domains": domains,
            "scope_domains": domains,
            "provider_list_date": null,
            "data_sha256": data_sha256(&[(ROOT_HINTS_NAME, ROOT_HINTS.as_bytes())]),
            "allowlist_sha256": null,
            "hello": null,
            "nuclei_isolation": null,
        },
        "outputs": { "sessions": [], "hosts": [], "wait_seconds": 1800 * domains.len() + 60 },
        "state": null,
    });
    if cfg!(feature = "test-ranges") {
        line["inputs"]["test_ranges"] = json!(true);
    }
    line
}

/// The bare `outcome` line of a run.
fn outcome_line(run: &Value, state: &str, domains: &[&str]) -> Value {
    let reason = (state == "stopped").then_some("stopped");
    json!({
        "kind": "outcome",
        "action": "run",
        "target": null,
        "corr": run,
        "inputs": {},
        "outputs": { "sessions": 0, "sessions_done": 0, "reason": reason, "domains": domains },
        "state": state,
    })
}

/// Starts a daily run and gives its id.
fn start_daily(gateway: &Gateway, service: &mut Service, queued: bool) -> Value {
    let answer = service.during(gateway, &daily());
    assert_eq!(answer["ok"], true, "{answer}");
    assert_eq!(answer["queued"], queued, "{answer}");
    answer["run"].clone()
}

/// A domain name of this length, in labels of at most 63 characters.
fn name_of(length: usize) -> String {
    let mut name = "a".repeat(length);
    for dot in (63..length - 1).step_by(64) {
        name.replace_range(dot..=dot, ".");
    }
    name
}

/// Operators and approvers run each operation, and nobody else does.
#[test]
fn the_roles() {
    let group = group();
    for (operators, approvers, role) in [
        (group.as_str(), NO_GROUP, "operator"),
        (NO_GROUP, group.as_str(), "approver"),
    ] {
        let gateway = Gateway::start_with(&[A], operators, approvers, &[]);
        gateway.add(A);
        refused(&gateway.send(&prove(A)), "lookup_unavailable");
        refused(&gateway.send(&daily()), "lookup_unavailable");
        for line in &gateway.lines()[1..] {
            assert_eq!(line["inputs"]["caller"]["role"], role);
        }
        gateway.verify();
    }
    let gateway = Gateway::start_with(&[A], NO_GROUP, NO_GROUP, &[]);
    for request in [add(A), prove(A), daily()] {
        let answer = gateway.send(&request);
        assert_eq!(answer["error"], "no_role", "{answer}");
        // A refusal before the operation has the common shape.
        assert!(answer.get("detail").is_none(), "{answer}");
    }
    gateway.verify();
}

#[test]
fn the_refusals_of_domain_add_in_order() {
    let long = name_of(239);
    let gateway = Gateway::start(&[]);
    gateway.write_scope("not a scope file");
    let no_proof = json!({ "op": "domain_add", "domain": B });
    let by_file = json!({ "op": "domain_add", "domain": B, "proof": "file" });
    for (request, reason) in [
        (&no_proof, "malformed_request"),
        (&by_file, "not_available"),
    ] {
        let answer = gateway.send(request);
        assert_eq!(answer["error"], reason, "{answer}");
        assert!(answer.get("detail").is_none(), "{answer}");
    }
    let detail = refused(&gateway.send(&add(B)), "scope_file_invalid");
    assert!(detail.is_some());

    let fits = name_of(238);
    gateway.write_scope(&scope(&[A, &long, &fits]));
    assert_eq!(refused(&gateway.send(&add(B)), "not_in_scope"), None);
    let detail = refused(&gateway.send(&add(&long)), "not_available");
    assert!(detail.expect("a detail").contains("over 253 characters"));
    // The long name has no token, also for a proof.
    refused(&gateway.send(&prove(&long)), "no_token");
    gateway.add(&fits);

    let token = gateway.add(A);
    let again = gateway.send(&add(A));
    assert_eq!(refused(&again, "domain_exists"), None);
    assert_eq!(again["value"], format!("seawall-proof={token}"));

    let lines = gateway.bare_lines();
    let kinds: Vec<&Value> = lines.iter().map(|line| &line["kind"]).collect();
    let refusal = "refusal";
    assert_eq!(
        kinds,
        [
            refusal, refusal, refusal, refusal, refusal, refusal, "proof", "proof", refusal
        ]
    );
    assert_eq!(
        lines[8],
        json!({
            "kind": "refusal",
            "action": "domain_add",
            "target": A,
            "corr": null,
            "inputs": asked(&gateway, &add(A)),
            "outputs": { "reason": "domain_exists", "detail": null },
            "state": null,
        })
    );
    gateway.verify();
}

#[test]
fn the_refusals_of_domain_prove_in_order() {
    let gateway = Gateway::start(&[]);
    gateway.write_scope("not a scope file");
    assert!(refused(&gateway.send(&prove(A)), "scope_file_invalid").is_some());
    gateway.write_scope(&scope(&[A]));
    assert_eq!(refused(&gateway.send(&prove(B)), "not_in_scope"), None);
    assert_eq!(refused(&gateway.send(&prove(A)), "no_token"), None);
    gateway.add(A);
    assert!(refused(&gateway.send(&prove(A)), "lookup_unavailable").is_some());
    let mut service = gateway.service();
    let answer = service.raw(&gateway, &prove(A), b"text\n", |_| ());
    assert!(refused(&answer, "lookup_bad_output").is_some());
    let lines = gateway.lines();
    let targets: Vec<&Value> = lines.iter().map(|line| &line["target"]).collect();
    assert_eq!(targets, [A, B, A, A, A, A]);
    gateway.verify();
}

#[test]
fn the_refusals_of_domain_daily_in_order() {
    let mut gateway = Gateway::start(&[A]);
    gateway.write_scope("not a scope file");
    gateway.send(&control("stop"));
    assert_eq!(refused(&gateway.send(&daily()), "stopped"), None);
    // The stop state of the record holds after a restart.
    gateway.restart();
    refused(&gateway.send(&daily()), "stopped");
    gateway.send(&control("resume"));

    gateway.write_scope(&scope(&[A]));
    gateway.add(A);
    let mut service = gateway.service();
    let first = start_daily(&gateway, &mut service, false);
    let call = service.proof(&first, A);
    let second = start_daily(&gateway, &mut service, true);
    gateway.write_scope("not a scope file");
    assert_eq!(refused(&gateway.send(&daily()), "chain_queued"), None);
    service.answer(call, &good(A));
    let call = service.proof(&second, A);
    service.answer(call, &good(A));
    gateway.after_outcomes(2);

    assert!(refused(&gateway.send(&daily()), "scope_file_invalid").is_some());
    gateway.write_scope("");
    assert_eq!(refused(&gateway.send(&daily()), "no_domain"), None);
    gateway.write_scope(&scope(&[A]));
    // The late `end_run` of the last run goes to this service and not to the next one.
    service.no_proof();
    drop(service);
    assert!(refused(&gateway.send(&daily()), "lookup_unavailable").is_some());
    let mut service = gateway.service();
    let answer = service.raw(&gateway, &daily(), b"text\n", |_| ());
    assert!(refused(&answer, "lookup_bad_output").is_some());

    // The refusal of a request belongs to no run and no domain.
    for line in gateway.lines() {
        if line["kind"] == "refusal" {
            assert_eq!(
                (&line["target"], &line["corr"]),
                (&Value::Null, &Value::Null)
            );
            assert_eq!(line["action"], "domain_daily");
        }
    }
    gateway.verify();
}

#[test]
fn a_domain_is_added_and_proved() {
    let gateway = Gateway::start(&[A]);
    let answer = gateway.send(&add(A));
    let value = answer["value"].as_str().expect("a value");
    let token = value.strip_prefix("seawall-proof=").expect("a token");
    assert!(domain::proof::valid_token(token));
    let mut expected = json!({
        "ok": true,
        "domain": A,
        "label": "_seawall-proof.a.example",
        "value": value,
    });
    expected["fingerprint"] = answer["fingerprint"].clone();
    assert_eq!(answer, expected);

    let mut service = gateway.service();
    let answer = service.prove(&gateway, A, token, &good(A));
    let line = proof_line(A, "domain_prove", &Value::Null, "token", false);
    let mut expected = line["outputs"].clone();
    expected["ok"] = json!(true);
    expected["domain"] = json!(A);
    expected["state"] = json!("proved");
    expected["fingerprint"] = json!(evidence::verify_chain(gateway.record()).expect("a chain"));
    assert_eq!(answer, expected);
    assert_eq!(gateway.bare_lines(), [token_line(A, token), line]);
    gateway.verify();
}

#[test]
fn a_domain_is_not_proved_when_a_server_lacks_the_token_or_is_silent() {
    let gateway = Gateway::start(&[A]);
    let token = gateway.add(A);
    let mut service = gateway.service();
    for (last, word) in [(Answer::None, "none"), (Answer::NoAnswer, "no_answer")] {
        let servers = [("ns1.example", Answer::Token), ("ns2.example", last)];
        let answer = service.prove(&gateway, A, &token, &proof(A, None, &servers));
        assert_eq!(answer["ok"], true, "{answer}");
        assert_eq!(answer["state"], "not_proved", "{answer}");
        assert_eq!(answer["lapsed"], false, "{answer}");
        assert_eq!(answer["servers"][1]["name"], "ns2.example");
        assert_eq!(answer["servers"][1]["answer"], word);
        let line = proof_line(A, "domain_prove", &Value::Null, word, false);
        assert_eq!(gateway.bare_lines().last(), Some(&line));
    }
    // The list can miss a server, so the token of each listed one is no proof.
    let servers = [("ns1.example", Answer::Token)];
    let response = proof(A, Some(ProofError::Timeout), &servers);
    let answer = service.prove(&gateway, A, &token, &response);
    assert_eq!(answer["state"], "not_proved", "{answer}");
    assert_eq!(answer["error"], "timeout", "{answer}");
    let lines = gateway.lines();
    let line = lines.last().expect("a line");
    assert_eq!(line["state"], "not_proved");
    assert_eq!(line["outputs"]["error"], "timeout");
    gateway.verify();
}

/// No answer that fails gives a `proof` line, so none can prove a domain or start a lapse.
#[test]
fn an_answer_that_cannot_be_used_is_no_result() {
    let gateway = Gateway::start(&[A]);
    let token = gateway.add(A);
    let line = |response: Response| response.to_line().expect("a line") + "\n";
    let busy = line(Response::refused(Refusal::Busy, None));
    let mut extra: Value = serde_json::from_str(&line(good(A))).expect("json");
    extra["extra"] = json!(1);
    let extra = format!("{extra}\n");
    let too_long = vec![b' '; MAX_RESPONSE + 1];
    let unavailable = "lookup_unavailable";
    let bad_output = "lookup_bad_output";

    let no_service = |request: &Value| {
        let detail = refused(&gateway.send(request), unavailable);
        assert!(detail.expect("a detail").starts_with("connecting to "));
    };
    no_service(&prove(A));
    no_service(&daily());
    let mut service = gateway.service();
    let mut refusals = 2;
    for (request, bytes, reason, detail) in [
        (prove(A), &b""[..], unavailable, "the service closed"),
        (prove(A), busy.as_bytes(), unavailable, "busy"),
        (prove(A), b"text\n", bad_output, ""),
        (prove(A), extra.as_bytes(), bad_output, "unknown field"),
        (prove(A), &too_long, bad_output, "over 4 MiB"),
        (daily(), b"", unavailable, "the service closed"),
        (daily(), busy.as_bytes(), unavailable, "busy"),
        (daily(), b"text\n", bad_output, ""),
        (daily(), &too_long, bad_output, "over 4 MiB"),
    ] {
        let answer = service.raw(&gateway, &request, bytes, |lookup| {
            let is_end = matches!(lookup, Request::EndRun { .. });
            assert_eq!(is_end, request == daily());
        });
        let found = refused(&answer, reason).expect("a detail");
        assert!(found.contains(detail), "{found}");
        refusals += 1;
    }
    // One line for the token, and one refusal for each request.
    let lines = gateway.lines();
    assert_eq!(lines.len(), 1 + refusals);
    assert!(lines[1..].iter().all(|line| line["kind"] == "refusal"));
    // A good answer afterwards proves the domain.
    let answer = service.prove(&gateway, A, &token, &good(A));
    assert_eq!(answer["state"], "proved", "{answer}");
    gateway.verify();
}

#[test]
fn two_adds_at_once_make_one_token() {
    let gateway = Gateway::start(&[A]);
    let answers = thread::scope(|scope| {
        let adds = [(); 2].map(|()| scope.spawn(|| gateway.send(&add(A))));
        adds.map(|add| add.join().expect("an answer"))
    });
    let made = answers.iter().filter(|answer| answer["ok"] == true);
    assert_eq!(made.count(), 1, "{answers:?}");
    let exists = answers.iter().filter(|a| a["error"] == "domain_exists");
    assert_eq!(exists.count(), 1, "{answers:?}");
    assert_eq!(answers[0]["value"], answers[1]["value"]);
    assert!(answers[0]["value"].is_string());
    let lines = gateway.lines();
    let tokens = lines.iter().filter(|line| line["kind"] == "proof");
    assert_eq!(tokens.count(), 1);
    gateway.verify();
}

#[test]
fn a_daily_run_checks_every_domain() {
    let last = "d.example";
    let domains = [A, B, C, last];
    let gateway = Gateway::start(&domains);
    let tokens = [A, C, last].map(|domain| gateway.add(domain));
    let mut service = gateway.service();
    // The answer comes while no `proof_dns` has one.
    let answer = service.during(&gateway, &daily());
    let run = &answer["run"];
    assert!(domain::runs::valid_run_id(run.as_str().expect("a run id")));
    let mut expected = json!({ "ok": true, "run": run, "queued": false, "wait_seconds": 7260 });
    expected["fingerprint"] = answer["fingerprint"].clone();
    assert_eq!(answer, expected);

    let call = service.proof(run, A);
    let Request::ProofDns { token, .. } = &call.request else {
        panic!("another request");
    };
    assert_eq!(*token, tokens[0]);
    service.answer(call, &good(A));
    // The service fails for one domain, and the run goes on.
    drop(service.proof(run, C));
    let call = service.proof(run, last);
    service.answer(call, &bad(last));

    let lines = gateway.after_outcomes(1);
    let closed = "the service closed the connection without a response";
    assert_eq!(
        lines[3..],
        [
            intent_line(run, &Value::Null, &domains),
            proof_line(A, "daily", run, "token", false),
            refusal_line(&gateway, B, run, "no_token", None),
            refusal_line(&gateway, C, run, "lookup_unavailable", Some(closed)),
            proof_line(last, "daily", run, "none", false),
            outcome_line(run, "completed", &domains),
        ]
    );
    let status = gateway.send(&json!({ "op": "status", "corr": run }));
    assert_eq!(status["error"], "unknown_run", "{status}");
    gateway.verify();
}

#[test]
fn one_daily_run_waits_and_a_third_is_refused() {
    let gateway = Gateway::start(&[A]);
    gateway.add(A);
    let mut service = gateway.service();
    let first = start_daily(&gateway, &mut service, false);
    let call = service.proof(&first, A);
    let second = start_daily(&gateway, &mut service, true);
    refused(&service.during(&gateway, &daily()), "chain_queued");
    // The waiting run asks nothing before the outcome of the first.
    service.no_proof();
    service.answer(call, &good(A));
    let call = service.proof(&second, A);
    assert_eq!(gateway.after_outcomes(1).len(), 6);
    service.answer(call, &bad(A));

    let lines = gateway.after_outcomes(2);
    assert_eq!(lines[3]["outputs"]["reason"], "chain_queued");
    assert_eq!(
        [&lines[1..3], &lines[4..]].concat(),
        [
            intent_line(&first, &Value::Null, &[A]),
            intent_line(&second, &first, &[A]),
            proof_line(A, "daily", &first, "token", false),
            outcome_line(&first, "completed", &[A]),
            proof_line(A, "daily", &second, "none", false),
            outcome_line(&second, "completed", &[A]),
        ]
    );
    gateway.verify();
}

#[test]
fn a_stop_ends_the_running_and_the_waiting_run() {
    let gateway = Gateway::start(&[A, B]);
    gateway.add(A);
    gateway.add(B);
    let mut service = gateway.service();
    let first = start_daily(&gateway, &mut service, false);
    let call = service.proof(&first, A);
    let second = start_daily(&gateway, &mut service, true);
    service.answer(call, &good(A));
    let mut call = service.proof(&first, B);

    let stop = gateway.send(&control("stop"));
    assert_eq!(stop["ok"], true, "{stop}");
    service.closed(&mut call);
    let lines = gateway.after_outcomes(2);
    assert_eq!(lines[5]["kind"], "control");
    assert_eq!(
        lines[6..],
        [
            outcome_line(&first, "stopped", &[A]),
            outcome_line(&second, "stopped", &[]),
        ]
    );
    // A second stop changes nothing.
    gateway.send(&control("stop"));
    service.quiet();
    refused(&gateway.send(&daily()), "stopped");
    assert_eq!(gateway.after_outcomes(2).len(), 10);

    gateway.send(&control("resume"));
    let third = start_daily(&gateway, &mut service, false);
    for domain in [A, B] {
        let call = service.proof(&third, domain);
        service.answer(call, &good(domain));
    }
    let lines = gateway.after_outcomes(3);
    let last = lines.last().expect("a line");
    assert_eq!(*last, outcome_line(&third, "completed", &[A, B]));
    gateway.verify();
}

#[test]
fn a_restart_ends_the_open_runs_as_unknown() {
    let mut gateway = Gateway::start(&[A, B, C]);
    gateway.add(A);
    gateway.add(C);
    let mut service = gateway.service();
    let first = start_daily(&gateway, &mut service, false);
    let call = service.proof(&first, A);
    let second = start_daily(&gateway, &mut service, true);
    service.answer(call, &good(A));
    // `b.example` has no token and gets its refusal before this lookup.
    let mut call = service.proof(&first, C);
    gateway.restart();
    service.closed(&mut call);

    let lines = gateway.bare_lines();
    assert_eq!(
        lines[4..],
        [
            proof_line(A, "daily", &first, "token", false),
            refusal_line(&gateway, B, &first, "no_token", None),
            outcome_line(&first, "unknown", &[A, B]),
            outcome_line(&second, "unknown", &[]),
        ]
    );
    gateway.restart();
    assert_eq!(gateway.bare_lines(), lines);
    service.quiet();
    let third = start_daily(&gateway, &mut service, false);
    service.proof(&third, A);
    gateway.verify();
}

#[test]
fn the_token_stays_after_a_restart() {
    let mut gateway = Gateway::start(&[A]);
    let token = gateway.add(A);
    gateway.restart();
    let again = gateway.send(&add(A));
    refused(&again, "domain_exists");
    assert_eq!(again["value"], format!("seawall-proof={token}"));
    let mut service = gateway.service();
    // It checks that the request has the token.
    let answer = service.prove(&gateway, A, &token, &good(A));
    assert_eq!(answer["state"], "proved", "{answer}");
    gateway.verify();
}

/// A failed write changes no state of the domains, and the gateway goes on in the same record.
#[test]
fn the_domains_go_on_when_the_record_is_back() {
    let gateway = Gateway::start(&[A]);
    let token = gateway.add(A);
    let mut service = gateway.service();
    let saved = gateway.lose_record();
    for request in [add(A), prove(A), daily()] {
        assert_eq!(service.during(&gateway, &request), record_failed());
    }
    assert!(!gateway.record().exists());

    fs::rename(saved, gateway.record()).expect("the record folder");
    let again = gateway.send(&add(A));
    refused(&again, "domain_exists");
    assert_eq!(again["value"], format!("seawall-proof={token}"));
    service.no_proof();
    let answer = service.prove(&gateway, A, &token, &good(A));
    assert_eq!(answer["state"], "proved", "{answer}");
    let run = start_daily(&gateway, &mut service, false);
    let call = service.proof(&run, A);
    service.answer(call, &good(A));
    let lines = gateway.after_outcomes(1);
    assert_eq!(lines.last(), Some(&outcome_line(&run, "completed", &[A])));
    gateway.verify();
}

/// A folder in the place of the record gets no line: neither an empty one nor an older copy of the
/// record nor a record of another gateway. The right record then goes on.
#[test]
fn another_record_gets_no_line_of_the_domains() {
    for kind in ["empty", "older", "foreign"] {
        // A request of another operation can come first.
        for status in [false, true] {
            let mut gateway = Gateway::start(&[A, B]);
            let token = gateway.add(A);
            let other = gateway.folder.path("other");
            fs::create_dir(&other).expect("a folder");
            match kind {
                "older" => {
                    for file in evidence::record_files(&gateway.record()).expect("the record") {
                        let name = file.file_name().expect("a name");
                        fs::copy(&file, other.join(name)).expect("a copy");
                    }
                }
                "foreign" => {
                    let mut writer = Writer::open(&other, 1024 * 1024).expect("a record");
                    let event = Event {
                        version: VERSION,
                        installation: "other-install".into(),
                        time: "2026-12-23T09:00:00Z".into(),
                        corr: None,
                        kind: Kind::Control,
                        component: Some("gateway".into()),
                        target: None,
                        action: Some("resume".into()),
                        inputs: json!({}),
                        outputs: json!({}),
                        state: None,
                    };
                    writer.append(&event).expect("a line");
                }
                _ => {}
            }
            let mut service = gateway.service();
            service.prove(&gateway, A, &token, &good(A));
            let right = gateway.bare_lines();
            let saved = gateway.lose_record();
            fs::rename(&other, gateway.record()).expect("the other folder");
            let lines = gateway.lines();
            assert_eq!(lines.len(), usize::from(kind != "empty"));
            if status {
                let answer = gateway.send(&json!({ "op": "status" }));
                assert_eq!(answer, record_failed(), "{kind}");
            }
            for request in [add(A), add(B), prove(A), daily()] {
                let answer = service.during(&gateway, &request);
                assert_eq!(answer, record_failed(), "{kind} {request}");
            }
            assert_eq!(gateway.lines(), lines, "{kind}");

            fs::rename(gateway.record(), &other).expect("the other folder");
            fs::rename(saved, gateway.record()).expect("the record folder");
            assert_eq!(gateway.bare_lines(), right, "{kind}");
            for restart in [false, true] {
                if restart {
                    gateway.restart();
                }
                let again = gateway.send(&add(A));
                refused(&again, "domain_exists");
                assert_eq!(again["value"], format!("seawall-proof={token}"));
            }
            gateway.add(B);
            gateway.verify();
        }
    }
}

/// Loses the record, sends a request of another operation with a new folder in its place, and then
/// puts the record back, as a person repairs it.
fn repair_after_another_folder(gateway: &Gateway) {
    let saved = gateway.lose_record();
    fs::create_dir(gateway.record()).expect("an empty folder");
    let answer = gateway.send(&json!({ "op": "status" }));
    assert_eq!(answer, record_failed());
    fs::rename(gateway.record(), gateway.folder.path("other")).expect("the other folder");
    fs::rename(saved, gateway.record()).expect("the record folder");
}

/// The next line of a domain follows the last line of the record that is back.
#[test]
fn a_token_follows_the_record_that_is_back() {
    let mut gateway = Gateway::start(&[A, B]);
    let first = gateway.add(A);
    repair_after_another_folder(&gateway);
    let second = gateway.add(B);
    let lines = [token_line(A, &first), token_line(B, &second)];
    assert_eq!(gateway.bare_lines(), lines);
    gateway.restart();
    for (domain, token) in [(A, first), (B, second)] {
        let again = gateway.send(&add(domain));
        refused(&again, "domain_exists");
        assert_eq!(again["value"], format!("seawall-proof={token}"));
    }
    gateway.verify();
}

/// The same for the lines of a daily run, with the repair before the run and during it.
#[test]
fn a_daily_run_follows_the_record_that_is_back() {
    for during in [false, true] {
        let mut gateway = Gateway::start(&[A, B]);
        let tokens = [A, B].map(|domain| token_line(domain, &gateway.add(domain)));
        let mut service = gateway.service();
        if !during {
            repair_after_another_folder(&gateway);
        }
        let run = start_daily(&gateway, &mut service, false);
        let call = service.proof(&run, A);
        if during {
            repair_after_another_folder(&gateway);
        }
        service.answer(call, &good(A));
        let call = service.proof(&run, B);
        service.answer(call, &bad(B));
        let lines = gateway.after_outcomes(1);
        assert_eq!(lines[..2], tokens);
        assert_eq!(
            lines[2..],
            [
                intent_line(&run, &Value::Null, &[A, B]),
                proof_line(A, "daily", &run, "token", false),
                proof_line(B, "daily", &run, "none", false),
                outcome_line(&run, "completed", &[A, B]),
            ]
        );
        // The start reads the record and has no open run to settle.
        gateway.restart();
        assert_eq!(gateway.bare_lines(), lines);
        gateway.verify();
    }
}

/// A run whose record is replaced ends without a line there. The gateway goes on, and the next
/// start on the record of the run writes the outcomes.
#[test]
fn a_daily_run_writes_nothing_to_another_record() {
    let mut gateway = Gateway::start(&[A, B]);
    gateway.add(A);
    gateway.add(B);
    let mut service = gateway.service();
    let first = start_daily(&gateway, &mut service, false);
    let call = service.proof(&first, A);
    let second = start_daily(&gateway, &mut service, true);
    let saved = gateway.lose_record();
    fs::create_dir(gateway.record()).expect("an empty folder");
    service.answer(call, &good(A));
    // The run asks for no other domain, and the waiting one does not start.
    service.no_proof();
    for request in [add(A), daily()] {
        assert_eq!(service.during(&gateway, &request), record_failed());
    }
    assert_eq!(gateway.lines(), [Value::Null; 0]);

    fs::remove_dir(gateway.record()).expect("the empty folder");
    fs::rename(saved, gateway.record()).expect("the record folder");
    let third = start_daily(&gateway, &mut service, false);
    for domain in [A, B] {
        let call = service.proof(&third, domain);
        service.answer(call, &good(domain));
    }
    let lines = gateway.after_outcomes(1);
    assert_eq!(lines.len(), 8);
    assert_eq!(lines[7], outcome_line(&third, "completed", &[A, B]),);
    gateway.restart();
    assert_eq!(
        gateway.bare_lines()[8..],
        [
            outcome_line(&first, "unknown", &[]),
            outcome_line(&second, "unknown", &[]),
        ]
    );
    gateway.verify();
}

#[test]
fn a_daily_run_blocks_no_other_work() {
    let gateway = Gateway::start(&[]);
    let target = "[[target]]\nname = \"web-1\"\nhost = \"127.0.0.1\"\nport = 1\n\
                  host_key = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJJMxwkNMB5ymiGms7byjP5enLOf1/+LHWnDXBMI/E8S\"\n";
    gateway.write_scope(&format!("{target}{}", scope(&[A])));
    let token = gateway.add(A);
    let mut service = gateway.service();
    let run = start_daily(&gateway, &mut service, false);
    let call = service.proof(&run, A);

    let answer = service.prove(&gateway, A, &token, &good(A));
    assert_eq!(answer["state"], "proved", "{answer}");
    let check = gateway.send(&json!({ "op": "check" }));
    assert_eq!(check["ok"], true, "{check}");
    assert_eq!(check["targets"][0]["target"], "web-1");
    // The check of a target without a key ends while the daily run goes on.
    let status = json!({ "op": "status", "corr": check["corr"] });
    let start = Instant::now();
    while gateway.send(&status)["state"] != "complete" {
        assert!(start.elapsed() < PATIENCE, "the check did not end");
        thread::sleep(Duration::from_millis(10));
    }
    service.answer(call, &good(A));
    gateway.after_outcomes(1);

    gateway.send(&control("stop"));
    // The late `end_run` of the daily run is not the lookup of the next proof.
    service.no_proof();
    let answer = service.prove(&gateway, A, &token, &good(A));
    assert_eq!(answer["state"], "proved", "{answer}");
    gateway.verify();
}

#[test]
fn a_proof_line_that_is_not_known_stops_the_start() {
    let mut gateway = Gateway::start(&[A]);
    gateway.add(A);
    gateway.kill();
    let mut writer = Writer::open(gateway.record(), 1024 * 1024).expect("the record");
    let event = Event {
        version: VERSION,
        installation: "test-install".into(),
        time: "2026-12-23T09:00:00Z".into(),
        corr: None,
        kind: Kind::Proof,
        component: Some("gateway".into()),
        target: Some(A.into()),
        action: Some("domain_prove".into()),
        inputs: json!({ "method": "other" }),
        outputs: json!({}),
        state: Some(State::Proved),
    };
    writer.append(&event).expect("a line");
    drop(writer);
    let (code, stderr) = gateway.failed_restart();
    assert_eq!(code, Some(1), "{stderr}");
    let expected = "seawall-gatewayd: cannot read the record: record line 2: ";
    assert!(stderr.starts_with(expected), "{stderr}");
    assert_eq!(gateway.lines().len(), 2);
    gateway.verify();
}
