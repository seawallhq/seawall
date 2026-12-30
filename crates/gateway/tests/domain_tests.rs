//! The operations `domain_add`, `domain_prove`, `discover` and `domain_daily` of a running gateway,
//! against a fake lookup service. Each test ends with the independent verifier of the record.

#[path = "support/domain_gateway.rs"]
mod domain_gateway;

use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use domain::ct::{LoggedName, Source};
use domain::data::{DATE, ROOT_HINTS, ROOT_HINTS_NAME, data_sha256};
use domain::lookup::{
    Answer, Answers, Certificates, Cut, MAX_RESPONSE, Mx, Network, ProofError, Rcode, RecordType,
    Refusal, Request, ResolveError, Response, SourceError, SourceState, Sources,
};
use domain_gateway::{
    Folder, Gateway, NO_GROUP, PATIENCE, Question, Service, add, bad, daily, discover, good, group,
    no_record, proof, prove, record_failed, refused, resolved, scope, texts, whole_lines,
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
        refused(&gateway.send(&discover(A)), "lookup_unavailable");
        for line in &gateway.lines()[1..] {
            assert_eq!(line["inputs"]["caller"]["role"], role);
        }
        gateway.verify();
    }
    let gateway = Gateway::start_with(&[A], NO_GROUP, NO_GROUP, &[]);
    for request in [add(A), prove(A), daily(), discover(A)] {
        let answer = gateway.send(&request);
        assert_eq!(answer["error"], "no_role", "{answer}");
        // A refusal before the operation has the common shape.
        assert!(answer.get("detail").is_none(), "{answer}");
    }
    gateway.verify();
}

#[test]
fn the_refusals_of_domain_add_in_order() {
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

    // The longest domain of a scope file has a proof record whose name fits.
    let fits = name_of(238);
    gateway.write_scope(&scope(&[A, &fits]));
    assert_eq!(refused(&gateway.send(&add(B)), "not_in_scope"), None);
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
            refusal, refusal, refusal, refusal, "proof", "proof", refusal
        ]
    );
    assert_eq!(
        lines[6],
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
    service.no_lookup();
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
    service.no_lookup();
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
    for request in [add(A), prove(A), daily(), discover(A)] {
        assert_eq!(service.during(&gateway, &request), record_failed());
    }
    assert!(!gateway.record().exists());

    fs::rename(saved, gateway.record()).expect("the record folder");
    let again = gateway.send(&add(A));
    refused(&again, "domain_exists");
    assert_eq!(again["value"], format!("seawall-proof={token}"));
    service.no_lookup();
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
            for request in [add(A), add(B), prove(A), daily(), discover(A)] {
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
    service.no_lookup();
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
    service.no_lookup();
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

/// A test reads the record while the gateway writes it, so the last line can lack its end.
#[test]
fn a_read_waits_for_the_end_of_a_line_only() {
    const CUT: &str = "no line feed at the end";
    let folder = Folder::new();
    let mut writer = Writer::open(folder.path("record"), 1024 * 1024).expect("a record");
    let event = Event {
        version: VERSION,
        installation: "test-install".into(),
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
    writer.append(&event).expect("a line");
    drop(writer);
    let file = folder.path("record").join("evidence-000001.jsonl");
    let whole = fs::read(&file).expect("the file");
    let (start, rest) = whole.split_at(whole.len() - 20);
    let read = || evidence::read_all(folder.path("record"));

    // The rest of the line comes after the first read.
    fs::write(&file, start).expect("the file");
    let mut reads = 0;
    let lines = whole_lines(PATIENCE, || {
        reads += 1;
        let result = read();
        if reads == 1 {
            let error = result.as_ref().expect_err("a cut line").to_string();
            assert!(error.ends_with(CUT), "{error}");
            let file = fs::OpenOptions::new().append(true).open(&file);
            file.and_then(|mut file| file.write_all(rest))
                .expect("the rest");
        }
        result
    });
    assert_eq!(lines.expect("the whole record").len(), 2);

    // The rest never comes.
    fs::write(&file, start).expect("the file");
    let cut = whole_lines(Duration::from_millis(50), read).expect_err("a cut line");
    assert!(cut.to_string().ends_with(CUT), "{cut}");

    // A whole line that is wrong stays wrong.
    fs::write(&file, "{\n").expect("the file");
    let mut reads = 0;
    let wrong = whole_lines(PATIENCE, || {
        reads += 1;
        read()
    });
    let wrong = wrong.expect_err("a malformed line").to_string();
    assert!(wrong.contains("malformed line: EOF"), "{wrong}");
    assert_eq!(reads, 1);
}

/// The files of checks-library/ whose content decides the results of a `discover`.
const DISCOVER_DATA: [&str; 15] = [
    "providers/root-hints.txt",
    "providers/ranges.txt",
    "providers/cname-suffixes.txt",
    "outside/caa-missing.toml",
    "outside/cname-dangling.toml",
    "outside/dkim-weak.toml",
    "outside/dmarc-missing.toml",
    "outside/dmarc-weak.toml",
    "outside/mta-sts-missing.toml",
    "outside/spf-lookup-limit.toml",
    "outside/spf-missing.toml",
    "outside/spf-permissive.toml",
    "outside/spoofing-risk.toml",
    "outside/dkim-selectors.txt",
    "outside/labels.txt",
];

fn library_file(name: &str) -> Vec<u8> {
    let library = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../checks-library");
    fs::read(library.join(name)).expect("a file of the library")
}

/// The bare `intent` line of a `discover` with a scope file of these domains.
fn discover_intent(run: &Value, domain: &str, scope_domains: &[&str]) -> Value {
    let files = DISCOVER_DATA.map(|name| (name, library_file(name)));
    let files = files.each_ref().map(|(name, bytes)| (*name, &bytes[..]));
    let mut line = intent_line(run, &Value::Null, scope_domains);
    line["target"] = json!(domain);
    line["inputs"]["trigger"] = json!("manual");
    line["inputs"]["domains"] = json!([domain]);
    line["inputs"]["data_sha256"] = json!(data_sha256(&files));
    line["inputs"]["provider_list_date"] = json!(DATE.trim());
    line["outputs"]["wait_seconds"] = json!(2100);
    line
}

/// The bare `refusal` line of the domain of a `discover`.
fn discover_refusal(
    gateway: &Gateway,
    domain: &str,
    run: &Value,
    reason: &str,
    detail: Option<&str>,
) -> Value {
    let mut line = refusal_line(gateway, domain, run, reason, detail);
    line["action"] = json!("discover");
    line["inputs"] = asked(gateway, &discover(domain));
    line
}

/// The bare `outcome` line of a `discover` without a whole search for hosts. `listed` says whether the
/// domain got its `proof` or `refusal` line.
fn discover_outcome(run: &Value, state: &str, domain: &str, listed: bool) -> Value {
    let mut line = outcome_line(run, state, &[]);
    line["target"] = json!(domain);
    if listed {
        line["outputs"]["domains"] = json!([{
            "domain": domain,
            "truncated": null,
            "ct": null,
            "wildcard_dns": null,
            "wildcard_reason": null,
            "hosts": null,
        }]);
    }
    line
}

/// The entry of one certificate source in an `outcome` line.
fn source_entry(state: &str, reason: Option<&str>, names: usize) -> Value {
    json!({ "state": state, "reason": reason, "truncated": null, "names": names })
}

/// The counts of the hosts in an `outcome` line: found, new, changed, gone and unanswered.
fn counts([found, new, changed, gone, unanswered]: [usize; 5]) -> Value {
    json!({
        "found": found,
        "new": new,
        "changed": changed,
        "gone": gone,
        "unanswered": unanswered,
    })
}

/// The bare `outcome` line of a `discover` whose search asked crt.sh alone and got this many names.
fn search_outcome(run: &Value, domain: &str, names: usize, hosts: [usize; 5]) -> Value {
    let mut line = discover_outcome(run, "completed", domain, true);
    let entry = &mut line["outputs"]["domains"][0];
    entry["ct"] = json!({
        "crt.sh": source_entry("ok", None, names),
        "certspotter": source_entry("off", None, 0),
    });
    entry["hosts"] = counts(hosts);
    line
}

/// What the fake service answers to the lookups of a run.
#[derive(Clone)]
struct World {
    /// Name, type and values with a space between them. A name without an entry does not exist.
    records: Vec<(&'static str, RecordType, &'static str)>,
    /// The names of the certificates, in order, all from the first source that is `ok`.
    logged: Vec<&'static str>,
    sources: Sources,
}

impl World {
    fn new(records: &[(&'static str, RecordType, &'static str)]) -> Self {
        World {
            records: records.to_vec(),
            logged: Vec::new(),
            sources: Sources {
                crtsh: SourceState::Ok { truncated: None },
                certspotter: SourceState::Off,
            },
        }
    }

    fn answer(&self, request: &Request) -> Response {
        match request {
            Request::ProofDns { domain, .. } => good(domain),
            Request::Resolve { name, types, .. } => self.resolve(name, types[0]),
            Request::ResolveAgreed {
                name, record_type, ..
            } => self.resolve(name, *record_type),
            Request::Ct { .. } => {
                let first = matches!(self.sources.crtsh, SourceState::Ok { .. });
                let source = if first {
                    Source::CrtSh
                } else {
                    Source::CertSpotter
                };
                let logged = |name: &&str| LoggedName {
                    name: name.to_string(),
                    sources: vec![source],
                    wildcard_below: *name == A,
                };
                Response::Ct(Certificates {
                    sources: self.sources.clone(),
                    names: self.logged.iter().map(logged).collect(),
                })
            }
            Request::Rdap { address, .. } => Response::Rdap(Ok(Network {
                network: Some("NET".into()),
                owner: address.is_ipv4().then(|| "Example Net, Inc.".into()),
            })),
            Request::EndRun { .. } => Response::Ended,
        }
    }

    fn resolve(&self, asked: &str, record: RecordType) -> Response {
        let of_name = || self.records.iter().filter(|(name, ..)| *name == asked);
        let Some((.., values)) = of_name().find(|(_, of, _)| *of == record) else {
            let dangles = of_name().all(|(_, of, _)| *of == RecordType::Cname);
            let rcode = if dangles {
                Rcode::Nxdomain
            } else {
                Rcode::Noerror
            };
            return no_record(asked, rcode, record);
        };
        let values: Vec<&str> = values.split(' ').collect();
        let addresses = || values.iter().map(|value| value.parse::<IpAddr>().unwrap());
        let mut answers = Answers::default();
        match record {
            RecordType::A => {
                let v4 = |address| match address {
                    IpAddr::V4(address) => address,
                    IpAddr::V6(_) => panic!("not an A record"),
                };
                answers.a = Some(addresses().map(v4).collect());
            }
            RecordType::Aaaa => {
                let v6 = |address| match address {
                    IpAddr::V6(address) => address,
                    IpAddr::V4(_) => panic!("not an AAAA record"),
                };
                answers.aaaa = Some(addresses().map(v6).collect());
            }
            RecordType::Cname => answers.cname = Some(Some(values[0].to_owned())),
            RecordType::Ptr => answers.ptr = Some(values.iter().map(|v| v.to_string()).collect()),
            other => panic!("no test has a record of {other:?}"),
        }
        resolved(asked, Rcode::Noerror, None, answers)
    }
}

/// Runs a whole `discover` of [`A`], the `count`th of the gateway. It gives the run, its lines after the
/// checks of the domain, and its requests.
fn search(
    gateway: &Gateway,
    service: &mut Service,
    count: usize,
    answer: impl Fn(&Request) -> Response,
) -> (Value, Vec<Value>, Vec<Request>) {
    let run = start_discover(gateway, service, A);
    let (lines, asked) = service.serve(gateway, count, answer);
    let mut lines: Vec<Value> = lines
        .into_iter()
        .filter(|line| line["corr"] == run)
        .collect();
    let of_hosts = lines.split_off(2 + CHECKS.len());
    assert!(lines[2..].iter().all(|line| line["target"] == A));
    (run, of_hosts, asked)
}

/// The kind and the target of each line, and its state when it has one.
fn told(lines: &[Value]) -> Vec<String> {
    let told = lines.iter().map(|line| {
        let words = ["kind", "target", "state"].map(|key| line[key].as_str());
        words.into_iter().flatten().collect::<Vec<_>>().join(" ")
    });
    told.collect()
}

/// The bare `check` line of a `discover`.
fn check_line(run: &Value, domain: &str, check: [&str; 2], state: &str, reason: &Value) -> Value {
    json!({
        "kind": "check",
        "action": "outside_check",
        "target": domain,
        "corr": run,
        "inputs": {},
        "outputs": {
            "check": check[0],
            "phase": "passive",
            "observe": check[1],
            "part": null,
            "scope_target": null,
            "egress": null,
            "reason": reason,
            "results": [],
        },
        "state": state,
    })
}

/// The checks of a domain with their observations, in the order of their lines.
const CHECKS: [[&str; 2]; 9] = [
    ["caa-missing", "caa_record"],
    ["dkim-weak", "dkim_keys"],
    ["dmarc-missing", "dmarc_record"],
    ["dmarc-weak", "dmarc_policy"],
    ["mta-sts-missing", "mta_sts_record"],
    ["spf-lookup-limit", "spf_lookups"],
    ["spf-missing", "spf_record"],
    ["spf-permissive", "spf_all"],
    ["spoofing-risk", "spoofing_level"],
];

/// The lines of the checks that a stop ended.
fn stopped_checks(run: &Value, domain: &str) -> Vec<Value> {
    let line = |check| check_line(run, domain, check, "not_checked", &json!("stopped"));
    CHECKS.map(line).to_vec()
}

/// Starts a `discover` and gives its id.
fn start_discover(gateway: &Gateway, service: &mut Service, domain: &str) -> Value {
    let answer = service.during(gateway, &discover(domain));
    assert_eq!(answer["ok"], true, "{answer}");
    answer["run"].clone()
}

/// The number of questions of a domain without an SPF record: TXT, MX and CAA of the domain, two more
/// names and the built-in selectors.
const QUESTIONS: usize = 5 + 20;

#[test]
fn the_refusals_of_discover_in_order() {
    let gateway = Gateway::start(&[]);
    gateway.write_scope("not a scope file");
    gateway.send(&control("stop"));
    assert_eq!(refused(&gateway.send(&discover(B)), "stopped"), None);
    gateway.send(&control("resume"));
    gateway.write_scope(&scope(&[A]));
    gateway.add(A);
    let mut service = gateway.service();
    let run = start_discover(&gateway, &mut service, A);
    let call = service.proof(&run, A);
    gateway.write_scope("not a scope file");
    assert_eq!(
        refused(&gateway.send(&discover(B)), "run_in_progress"),
        None
    );
    service.answer(call, &bad(A));
    gateway.after_outcomes(1);
    // The late `end_run` of the run goes to this service and not to the next one.
    service.no_lookup();
    drop(service);

    assert!(refused(&gateway.send(&discover(B)), "scope_file_invalid").is_some());
    gateway.write_scope(&scope(&[A, B]));
    assert_eq!(refused(&gateway.send(&discover(C)), "not_in_scope"), None);
    assert_eq!(refused(&gateway.send(&discover(B)), "no_token"), None);
    gateway.add(B);
    assert!(refused(&gateway.send(&discover(B)), "lookup_unavailable").is_some());
    let mut service = gateway.service();
    let answer = service.raw(&gateway, &discover(B), b"text\n", |request| {
        assert!(matches!(request, Request::EndRun { .. }));
    });
    let detail = refused(&answer, "lookup_bad_output");
    let line = discover_refusal(
        &gateway,
        B,
        &Value::Null,
        "lookup_bad_output",
        detail.as_deref(),
    );
    let lines = gateway.bare_lines();
    assert_eq!(lines.last(), Some(&line));
    // Each refused request has one line, with its domain.
    let refusals = lines.iter().filter(|line| line["kind"] == "refusal");
    let of_no_run = refusals.filter(|line| line["corr"].is_null());
    let targets: Vec<&Value> = of_no_run.map(|line| &line["target"]).collect();
    assert_eq!(targets, [B, B, B, C, B, B, B]);
    gateway.verify();
}

/// The domain has only its proof, and one DKIM selector of its own in the scope file.
#[test]
fn a_passive_run_writes_one_line_for_each_check() {
    let gateway = Gateway::start(&[]);
    let own = "dkim_selectors = [\"own\"]\n";
    gateway.write_scope(&format!("{}{own}{}", scope(&[A]), scope(&[B])));
    gateway.add(A);
    let mut service = gateway.service();
    // The answer comes while no lookup has one.
    let answer = service.during(&gateway, &discover(A));
    let run = &answer["run"];
    assert!(domain::runs::valid_run_id(run.as_str().expect("a run id")));
    let mut expected = json!({ "ok": true, "run": run, "wait_seconds": 2100 });
    expected["fingerprint"] = answer["fingerprint"].clone();
    assert_eq!(answer, expected);

    let call = service.proof(run, A);
    service.answer(call, &good(A));
    let nothing = World::new(&[]);
    let asked = service.resolve_all(run, QUESTIONS + 1, |name, record| {
        no_record(name, Rcode::Noerror, record)
    });
    let selectors = library_file("outside/dkim-selectors.txt");
    let selectors = String::from_utf8(selectors).expect("text") + "own";
    let below = |label: &str| (format!("{label}.{A}"), RecordType::Txt, "resolve");
    let mut questions: Vec<Question> = selectors
        .lines()
        .map(|selector| below(&format!("{selector}._domainkey")))
        .collect();
    // Every name server is asked for the records of the domain itself.
    for record in [RecordType::Txt, RecordType::Mx, RecordType::Caa] {
        questions.push((A.to_owned(), record, "resolve_agreed"));
    }
    questions.extend(["_dmarc", "_mta-sts"].map(below));
    questions.sort();
    assert_eq!(asked, questions);

    let (lines, _) = service.serve(&gateway, 1, |request| nothing.answer(request));
    let result = |check, value: &str, state: &str, reason: &Value, evidence: Value| {
        let mut line = check_line(run, A, check, state, reason);
        line["outputs"]["results"] = json!([{
            "address": null,
            "port": null,
            "value": value,
            "state": state,
            "reason": reason,
            "evidence": evidence,
        }]);
        line
    };
    let finding =
        |check, value, evidence| result(check, value, "finding", &Value::Null, json!(evidence));
    let not_checked = |check, reason| {
        let evidence = json!([]);
        result(check, reason, "not_checked", &json!(reason), evidence)
    };
    let none: [&str; 0] = [];
    let keys: Vec<String> = selectors
        .lines()
        .map(|selector| format!("{selector}: no TXT record"))
        .collect();
    let mut no_key = not_checked(CHECKS[1], "no_selector");
    no_key["outputs"]["results"][0]["evidence"] = json!(keys);
    let [caa, _, dmarc, policy, mta_sts, lookups, spf, end, risk] = CHECKS;
    assert_eq!(
        lines[1..],
        [
            discover_intent(run, A, &[A, B]),
            proof_line(A, "before_run", run, "token", false),
            finding(caa, "missing", &none[..]),
            no_key,
            finding(dmarc, "missing", &none),
            not_checked(policy, "no_dmarc"),
            not_checked(mta_sts, "no_mx"),
            not_checked(lookups, "no_spf"),
            finding(spf, "missing", &none),
            not_checked(end, "no_spf"),
            finding(risk, "high", &["dmarc_record: missing"]),
            search_outcome(run, A, 0, [0; 5]),
        ]
    );
    gateway.verify();
}

#[test]
fn a_failed_lookup_fails_its_checks_only() {
    let mail = |name: &str| {
        let answers = Answers {
            mx: Some(vec![Mx {
                preference: 10,
                exchange: "mail.example".into(),
            }]),
            ..Answers::default()
        };
        resolved(name, Rcode::Noerror, None, answers)
    };
    let failed = |name: &str, error| resolved(name, Rcode::Servfail, error, Answers::default());
    let spf = ["v=spf1 include:spf.example -all"];
    // Every server of the MX records gives an error code, and none of the SPF name replies.
    let failures = |name: &str, record| match (name, record) {
        (A, RecordType::Mx) => failed(name, None),
        (A, RecordType::Txt) => texts(name, &spf),
        ("spf.example", _) => failed(name, Some(ResolveError::Timeout)),
        _ => no_record(name, Rcode::Noerror, record),
    };
    // The servers of the domain contradict each other.
    let contradiction = |name: &str, record| match (name, record) {
        (A, RecordType::Mx) => mail(name),
        (A, RecordType::Txt) => no_record(name, Rcode::Nxdomain, record),
        _ => no_record(name, Rcode::Noerror, record),
    };
    // Two servers of the domain have different SPF records.
    let disagreement = |name: &str, record| match (name, record) {
        (A, RecordType::Mx) => mail(name),
        (A, RecordType::Txt) => failed(name, Some(ResolveError::Disagree)),
        _ => no_record(name, Rcode::Noerror, record),
    };
    type Answered<'a> = &'a dyn Fn(&str, RecordType) -> Response;
    let rows: [(Answered, usize, [&str; 9]); 3] = [
        (
            &failures,
            QUESTIONS + 1,
            [
                "finding",
                "no_selector",
                "finding",
                "no_dmarc",
                "servfail",
                "timeout",
                "clean",
                "timeout",
                "timeout",
            ],
        ),
        (
            &contradiction,
            QUESTIONS,
            [
                "servfail",
                "no_selector",
                "finding",
                "no_dmarc",
                "servfail",
                "servfail",
                "servfail",
                "servfail",
                "servfail",
            ],
        ),
        (
            &disagreement,
            QUESTIONS,
            [
                "finding",
                "no_selector",
                "finding",
                "no_dmarc",
                "finding",
                "servers_disagree",
                "servers_disagree",
                "servers_disagree",
                "servers_disagree",
            ],
        ),
    ];
    for (answer, count, expected) in rows {
        let gateway = Gateway::start(&[A]);
        gateway.add(A);
        let mut service = gateway.service();
        let run = start_discover(&gateway, &mut service, A);
        let call = service.proof(&run, A);
        service.answer(call, &good(A));
        service.resolve_all(&run, count, answer);
        let nothing = World::new(&[]);
        let (lines, _) = service.serve(&gateway, 1, |request| nothing.answer(request));
        let found: Vec<&str> = lines[3..12]
            .iter()
            .map(|line| {
                let state = line["state"].as_str().expect("a state");
                let reason = line["outputs"]["reason"].as_str();
                let failed = reason.is_some_and(|reason| !reason.starts_with("no_"));
                assert_eq!(state == "check_failed", failed, "{line}");
                reason.unwrap_or(state)
            })
            .collect();
        assert_eq!(found, expected);
        assert_eq!(lines[12], search_outcome(&run, A, 0, [0; 5]));
        gateway.verify();
    }
}

#[test]
fn one_run_of_domains_goes_at_a_time() {
    let gateway = Gateway::start(&[A, B]);
    gateway.add(A);
    let mut service = gateway.service();
    let first = start_discover(&gateway, &mut service, A);
    let call = service.proof(&first, A);
    refused(&service.during(&gateway, &discover(A)), "run_in_progress");
    let second = start_daily(&gateway, &mut service, true);
    refused(&service.during(&gateway, &discover(A)), "run_in_progress");
    // The daily run asks nothing before the outcome of the first run.
    service.no_lookup();
    service.answer(call, &bad(A));
    let call = service.proof(&second, A);
    refused(&service.during(&gateway, &discover(A)), "run_in_progress");
    service.answer(call, &good(A));

    let lines = gateway.after_outcomes(2);
    let detail = |run| discover_refusal(&gateway, A, run, "run_in_progress", None);
    let no_run = Value::Null;
    assert_eq!(
        lines[1..],
        [
            discover_intent(&first, A, &[A, B]),
            detail(&no_run),
            intent_line(&second, &first, &[A, B]),
            detail(&no_run),
            proof_line(A, "before_run", &first, "none", false),
            discover_refusal(&gateway, A, &first, "not_proved", None),
            discover_outcome(&first, "completed", A, true),
            detail(&no_run),
            proof_line(A, "daily", &second, "token", false),
            refusal_line(&gateway, B, &second, "no_token", None),
            outcome_line(&second, "completed", &[A, B]),
        ]
    );
    gateway.verify();
}

#[test]
fn a_stop_ends_a_passive_run() {
    for during_proof in [true, false] {
        let gateway = Gateway::start(&[A]);
        gateway.add(A);
        let mut service = gateway.service();
        let run = start_discover(&gateway, &mut service, A);
        let call = service.proof(&run, A);
        let mut open = Vec::new();
        if during_proof {
            open.push(call);
        } else {
            service.answer(call, &good(A));
            let (call, (name, record, _)) = service.resolve(&run);
            service.answer(call, &no_record(&name, Rcode::Noerror, record));
            open.extend((0..8).map(|_| service.resolve(&run).0));
        }
        gateway.send(&control("stop"));
        for call in &mut open {
            service.closed(call);
        }
        let lines = gateway.after_outcomes(1);
        let proofs = usize::from(!during_proof);
        assert_eq!(lines[2 + proofs]["kind"], "control");
        assert_eq!(
            lines[3 + proofs..],
            [
                stopped_checks(&run, A),
                vec![discover_outcome(&run, "stopped", A, !during_proof)],
            ]
            .concat()
        );
        service.quiet();
        gateway.verify();
    }
}

#[test]
fn a_restart_ends_a_passive_run_as_unknown() {
    let mut gateway = Gateway::start(&[A]);
    gateway.add(A);
    let mut service = gateway.service();
    let run = start_discover(&gateway, &mut service, A);
    let call = service.proof(&run, A);
    service.answer(call, &good(A));
    let (mut call, ..) = service.resolve(&run);
    gateway.restart();
    service.closed(&mut call);
    let lines = gateway.bare_lines();
    assert_eq!(
        lines[1..],
        [
            discover_intent(&run, A, &[A]),
            proof_line(A, "before_run", &run, "token", false),
            discover_outcome(&run, "unknown", A, true),
        ]
    );
    gateway.restart();
    assert_eq!(gateway.bare_lines(), lines);
    start_discover(&gateway, &mut service, A);
    gateway.verify();
}

#[test]
fn a_caller_that_is_gone_does_not_end_a_passive_run() {
    let gateway = Gateway::start(&[A]);
    gateway.add(A);
    let mut service = gateway.service();
    service.hang_up(&gateway, &discover(A));
    let call = service.lookup();
    let lines = gateway.lines();
    let run = &lines.last().expect("a line")["corr"];
    assert!(matches!(&call.request, Request::ProofDns { run: Some(of), .. } if json!(of) == *run));
    service.answer(call, &bad(A));
    gateway.after_outcomes(1);
    gateway.verify();
}

#[test]
fn a_domain_that_is_not_proved_gets_no_check() {
    let gateway = Gateway::start(&[A]);
    gateway.add(A);
    let mut service = gateway.service();
    let first = start_discover(&gateway, &mut service, A);
    let call = service.proof(&first, A);
    service.answer(call, &bad(A));
    gateway.after_outcomes(1);
    let second = start_discover(&gateway, &mut service, A);
    drop(service.proof(&second, A));
    let lines = gateway.after_outcomes(2);
    service.no_lookup();
    let closed = "the service closed the connection without a response";
    assert_eq!(
        lines[1..],
        [
            discover_intent(&first, A, &[A]),
            proof_line(A, "before_run", &first, "none", false),
            discover_refusal(&gateway, A, &first, "not_proved", None),
            discover_outcome(&first, "completed", A, true),
            discover_intent(&second, A, &[A]),
            discover_refusal(&gateway, A, &second, "lookup_unavailable", Some(closed)),
            discover_outcome(&second, "completed", A, true),
        ]
    );
    gateway.verify();
}

const ONE: &str = "8.8.8.8";
const TWO: &str = "8.8.4.4";
const SIX: &str = "2001:4860:4860::8888";

/// The records of a domain with three hosts. Only a certificate names `signup`, and only the list of labels
/// names `www`.
fn three_hosts() -> World {
    let six = "8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2.ip6.arpa";
    World {
        logged: vec![A, "signup.a.example"],
        ..World::new(&[
            (A, RecordType::A, ONE),
            ("www.a.example", RecordType::A, TWO),
            ("www.a.example", RecordType::Aaaa, SIX),
            ("signup.a.example", RecordType::Cname, "d1.cloudfront.net"),
            ("signup.a.example", RecordType::A, ONE),
            ("8.8.8.8.in-addr.arpa", RecordType::Ptr, "one.example"),
            (six, RecordType::Ptr, "six.example"),
        ])
    }
}

#[test]
fn a_run_records_each_host_of_the_domain() {
    let gateway = Gateway::start(&[]);
    gateway.write_scope(&format!("{}ranges = [\"8.8.4.0/24\"]\n", scope(&[A])));
    gateway.add(A);
    let mut service = gateway.service();
    let world = three_hosts();
    let (run, lines, _) = search(&gateway, &mut service, 1, |request| world.answer(request));
    let owner = json!("Example Net, Inc.");
    let address = |address: &str, class: &str, owner: &Value, reverse: Option<&str>| {
        json!({
            "address": address,
            "class": class,
            "provider": (class == "third_party").then_some("aws"),
            "rdap_owner": owner,
            "rdap_reason": null,
            "reverse": reverse,
            "reverse_reason": null,
        })
    };
    let host = |names: &[&str], addresses: Value, sources: &[&str], covered: bool| {
        json!({
            "kind": "discovery",
            "action": "discover",
            "target": format!("{A}/{}", names[0]),
            "corr": run,
            "inputs": {},
            "outputs": {
                "names": names,
                "cname": names.get(1),
                "addresses": addresses,
                "sources": sources,
                "wildcard_certificate": covered,
                "new": true,
                "gone": false,
            },
            "state": null,
        })
    };
    let one = Some("one.example");
    let signup = ["signup.a.example", "d1.cloudfront.net"];
    let mut check = check_line(
        &run,
        &format!("{A}/{}", signup[0]),
        ["cname-dangling", "cname_target"],
        "clean",
        &Value::Null,
    );
    check["outputs"]["results"] = lines[1]["outputs"]["results"].clone();
    assert_eq!(check["outputs"]["results"][0]["value"], "resolves");
    let www = json!([
        address(TWO, "declared", &owner, None),
        address(SIX, "unconfirmed", &Value::Null, Some("six.example")),
    ]);
    assert_eq!(
        lines,
        [
            host(
                &[A],
                json!([address(ONE, "unconfirmed", &owner, one)]),
                &["crt.sh", "dns"],
                false
            ),
            check,
            host(
                &signup,
                json!([address(ONE, "third_party", &owner, one)]),
                &["crt.sh", "dns"],
                true
            ),
            host(&["www.a.example"], www, &["dns", "label"], true),
            search_outcome(&run, A, 2, [3, 3, 0, 0, 0]),
        ]
    );
    gateway.verify();
}

#[test]
fn a_second_run_writes_only_what_changed() {
    let gateway = Gateway::start(&[A]);
    gateway.add(A);
    let mut service = gateway.service();
    let mut world = three_hosts();
    search(&gateway, &mut service, 1, |request| world.answer(request));
    let facts = |asked: &[Request]| {
        let is_fact = |request: &&Request| match request {
            Request::Rdap { .. } => true,
            Request::Resolve { types, .. } => types[..] == [RecordType::Ptr],
            _ => false,
        };
        asked.iter().filter(is_fact).count()
    };
    let (run, lines, asked) = search(&gateway, &mut service, 2, |request| world.answer(request));
    let signup = "check a.example/signup.a.example clean";
    assert_eq!(told(&lines[..1]), [signup]);
    assert_eq!(lines[1..], [search_outcome(&run, A, 2, [3, 0, 0, 0, 0])]);
    assert_eq!(facts(&asked), 0);

    // `www` ends, the domain gets a new address, and crt.sh names `mail`, which is a label too.
    world.records.retain(|(name, ..)| *name != "www.a.example");
    world.records[0].2 = "8.8.4.4 8.8.8.8";
    world.records.push(("mail.a.example", RecordType::A, ONE));
    let (run, lines, asked) = search(&gateway, &mut service, 3, |request| world.answer(request));
    assert_eq!(
        told(&lines),
        [
            "discovery a.example/a.example",
            "discovery a.example/mail.a.example",
            signup,
            "discovery a.example/www.a.example",
            "outcome a.example completed",
        ]
    );
    // The record has the facts of the address from the line of `www`.
    assert_eq!(facts(&asked), 0);
    assert_eq!(lines[3]["outputs"]["gone"], true);
    assert_eq!(lines[4], search_outcome(&run, A, 2, [3, 1, 1, 1, 0]));

    // The first certificate source of a host gives one line and no second one.
    world.logged.insert(1, "mail.a.example");
    for (count, changed) in [(4, 1), (5, 0)] {
        let (run, lines, _) = search(&gateway, &mut service, count, |request| {
            world.answer(request)
        });
        let hosts = [3, 0, changed, 0, 0];
        assert_eq!(lines.last(), Some(&search_outcome(&run, A, 3, hosts)));
        assert_eq!(lines.len(), 2 + changed);
    }
    gateway.verify();
}

#[test]
fn a_failed_certificate_source_keeps_its_reason() {
    let ok = SourceState::Ok { truncated: None };
    let whole = source_entry("ok", None, 2);
    let mut cut = whole.clone();
    cut["truncated"] = json!("pages");
    let failed = |reason| source_entry("failed", Some(reason), 0);
    let pages = SourceState::Ok {
        truncated: Some(Cut::Pages),
    };
    let sources = |crtsh, certspotter| Some(Sources { crtsh, certspotter });
    let http = SourceState::Failed(SourceError::Http(503));
    let timeout = SourceState::Failed(SourceError::Timeout);
    // Without sources, the service refuses the request.
    for (sources, crtsh, certspotter, hosts) in [
        (sources(http, ok), failed("http_503"), whole, 3),
        (sources(timeout, pages), failed("timeout"), cut, 3),
        (
            None,
            failed("lookup_unavailable"),
            failed("lookup_unavailable"),
            2,
        ),
    ] {
        let gateway = Gateway::start(&[A]);
        gateway.add(A);
        let mut service = gateway.service();
        let mut world = three_hosts();
        let is_refused = sources.is_none();
        world.sources = sources.unwrap_or(world.sources);
        let answer = |request: &Request| match request {
            Request::Ct { .. } if is_refused => Response::refused(Refusal::BadRequest, None),
            _ => world.answer(request),
        };
        let (run, lines, _) = search(&gateway, &mut service, 1, answer);
        let mut expected = search_outcome(&run, A, 0, [hosts, hosts, 0, 0, 0]);
        let entry = &mut expected["outputs"]["domains"][0];
        entry["ct"] = json!({ "crt.sh": crtsh, "certspotter": certspotter });
        assert_eq!(lines.last(), Some(&expected));
        gateway.verify();
    }
}

#[test]
fn a_stop_ends_the_search_for_hosts() {
    let gateway = Gateway::start(&[A]);
    gateway.add(A);
    let mut service = gateway.service();
    let world = three_hosts();
    search(&gateway, &mut service, 1, |request| world.answer(request));
    let run = start_discover(&gateway, &mut service, A);
    // Every request before the names of the search gets its answer.
    let mut open = Vec::new();
    let mut searched = false;
    while open.len() < 8 {
        let call = service.lookup();
        if searched {
            open.push(call);
        } else {
            searched = matches!(call.request, Request::Ct { .. });
            let response = world.answer(&call.request);
            service.answer(call, &response);
        }
    }
    gateway.send(&control("stop"));
    for call in &mut open {
        service.closed(call);
    }
    let lines = gateway.after_outcomes(2);
    let at = lines.iter().position(|line| line["kind"] == "control");
    let at = at.expect("the stop");
    let before = lines[..at].iter().filter(|line| line["corr"] == run);
    assert_eq!(before.count(), 2 + CHECKS.len());
    let signup = "a.example/signup.a.example";
    let check = ["cname-dangling", "cname_target"];
    assert_eq!(
        lines[at + 1..],
        [
            check_line(&run, signup, check, "not_checked", &json!("stopped")),
            discover_outcome(&run, "stopped", A, true),
        ]
    );
    service.quiet();
    gateway.verify();
}

#[test]
fn a_host_line_that_is_not_known_fails_the_run_after_the_checks() {
    let mut gateway = Gateway::start(&[A]);
    gateway.add(A);
    gateway.kill();
    let mut writer = Writer::open(gateway.record(), 1024 * 1024).expect("the record");
    let event = Event {
        version: VERSION,
        installation: "test-install".into(),
        time: "2026-12-23T09:00:00Z".into(),
        corr: None,
        kind: Kind::Discovery,
        component: Some("gateway".into()),
        target: Some("a.example/www.a.example".into()),
        action: Some("discover".into()),
        inputs: json!({}),
        outputs: json!({ "names": [] }),
        state: None,
    };
    writer.append(&event).expect("a line");
    drop(writer);
    gateway.restart();
    let mut service = gateway.service();
    let world = three_hosts();
    let (run, lines, _) = search(&gateway, &mut service, 1, |request| world.answer(request));
    assert_eq!(lines, [discover_outcome(&run, "failed", A, true)]);
    gateway.verify();
}
