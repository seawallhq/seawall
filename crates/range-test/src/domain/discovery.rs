//! The cases of the stage `discovery`: the name servers give the planted records of every test domain,
//! the switches reach the stubs, and `seawall discover` finds what is wrong with the mail and DNS
//! settings of three domains, and their hosts. No request of these passive runs reaches `web-planted`:
//! its whole log has only the requests that start inside its own container.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::time::Duration;

use domain::lookup::{
    Answer, Answers, DnsProof, Rcode, RecordType, Request, Resolved, Response, parse_response,
};
use serde_json::{Value, json};
use tokio::time::{Instant, sleep};

use super::lookup::{ask, case, record};
use super::{Case, Suite};

pub const CASES: [Case; 3] = [
    case("discovery-zones", &[]),
    case("discovery-stubs", &[]),
    case("discovery-run", &[]),
];

/// The socket of the gateway in `tool`.
const GATEWAY: &str = "/run/seawall/gateway.sock";
/// The name servers that hold the zones of the domains.
const ZONE_SERVERS: [&str; 2] = ["ns-a", "ns-b"];
/// The start of the line of the proof record in a zone file.
const PROOF_LINE: &str = "_seawall-proof IN TXT \"";
/// The checks of a domain in the order of their lines.
const CHECKS: [&str; 9] = [
    "caa-missing",
    "dkim-weak",
    "dmarc-missing",
    "dmarc-weak",
    "mta-sts-missing",
    "spf-lookup-limit",
    "spf-missing",
    "spf-permissive",
    "spoofing-risk",
];
/// Three domains, and for each of [`CHECKS`] the reason of its line, or its state when it has none.
const RUNS: [(&str, [&str; 9]); 3] = [
    (
        "range.test",
        [
            "finding", "finding", "clean", "finding", "finding", "clean", "clean", "finding",
            "finding",
        ],
    ),
    ("clean.test", ["clean"; 9]),
    (
        "bare.test",
        [
            "finding",
            "no_selector",
            "finding",
            "no_dmarc",
            "no_mx",
            "no_spf",
            "finding",
            "no_spf",
            "finding",
        ],
    ),
];

/// The host of `range.test` that is an alias of a missing name, and its check.
const DANGLING: [&str; 2] = ["range.test/old.range.test", "cname-dangling"];

/// What `seawall domain hosts range.test` prints before the fingerprint. Only the certificates name
/// `ssh`.
const HOSTS: &str = r#"intranet.range.test 10.89.0.99 unconfirmed - "Range Test Network" - wildcard_certificate
mail.range.test 10.89.0.22 declared - "Range Test Network" mail.range.test wildcard_certificate
mail.range.test 2001:db8:89::22 unconfirmed - "Range Test Network" mail.range.test wildcard_certificate
old.range.test - - - - - wildcard_certificate
shop.range.test 10.89.0.24 declared - "Range Test CDN" shop.range.test wildcard_certificate
shop.range.test 2001:db8:89::24 unconfirmed - "Range Test CDN" shop.range.test wildcard_certificate
ssh.range.test 10.89.0.25 declared - "Range Test Network" ssh.range.test wildcard_certificate
ssh.range.test 2001:db8:89::25 unconfirmed - "Range Test Network" ssh.range.test wildcard_certificate
www.range.test 10.89.0.20 declared - "Range Test Network" www.range.test wildcard_certificate
www.range.test 2001:db8:89::20 unconfirmed - "Range Test Network" www.range.test wildcard_certificate
"#;

/// The domains of the scope file. Each has a proof record.
const DOMAINS: [&str; 5] = [
    "range.test",
    "clean.test",
    "bare.test",
    "multi.test",
    "lookups.test",
];
/// Each address of the two name servers.
const SERVERS: [(&str, &str); 4] = [
    ("ns-a.range.test", "10.89.0.3"),
    ("ns-a.range.test", "2001:db8:89::3"),
    ("ns-b.range.test", "10.89.0.4"),
    ("ns-b.range.test", "2001:db8:89::4"),
];

/// Each service of `stub-ct` with a request that it answers with 200.
const SERVICES: [(&str, &str); 3] = [
    (
        "crtsh",
        "https://10.89.0.5:8441/?q=%25.lookups.test&output=json",
    ),
    ("certspotter", CERTSPOTTER),
    ("rdap", "https://10.89.0.5:8443/ip/10.89.0.24"),
];
const CERTSPOTTER: &str = "https://10.89.0.5:8442/v1/issuances?domain=lookups.test";
/// The entries of `lookups.test` in one answer of Cert Spotter: with `paged`, and all of them.
const PAGE: usize = 125;
const ALL: usize = 1000;

/// The requests that the case sends to `web-planted` from inside it: the server, its address, which is
/// also the client in the log, and the path.
const LOGGED: [(&str, &str, &str); 2] = [
    ("http://10.89.0.20", "10.89.0.20", "/range-log-ipv4"),
    (
        "http://[2001:db8:89::20]",
        "2001:db8:89::20",
        "/range-log-ipv6",
    ),
];

/// How long a changed switch or a line of a log may take to show.
const SHOW_TIME: Duration = Duration::from_secs(10);
const PAUSE: Duration = Duration::from_millis(500);

pub async fn run_case(suite: &Suite, name: &str) -> Result<(), String> {
    match name {
        "discovery-zones" => zones(suite).await,
        "discovery-stubs" => stubs(suite).await,
        "discovery-run" => run(suite).await,
        _ => Err("the case has no code".to_owned()),
    }
}

/// The SPF record of `lookups.test`: 11 terms that each cost a lookup, one over the limit.
pub(super) fn lookups_spf() -> String {
    let terms: String = (1..=11)
        .map(|n| format!("include:spf-{n:02}.lookups.test "))
        .collect();
    format!("v=spf1 {terms}-all")
}

/// What the servers must say about one name.
pub(super) struct Planted {
    pub name: String,
    pub rcode: Rcode,
    pub types: Vec<RecordType>,
    /// The records, each list sorted.
    pub answers: Answers,
}

fn texts(name: &str, texts: &[&str]) -> Planted {
    Planted {
        name: name.to_owned(),
        rcode: Rcode::Noerror,
        types: vec![RecordType::Txt],
        answers: Answers {
            txt: Some(texts.iter().map(ToString::to_string).collect()),
            ..Answers::default()
        },
    }
}

fn addresses(name: &str, rcode: Rcode, ipv4: &[u8], ipv6: &[u16]) -> Planted {
    let ipv4 = ipv4.iter().map(|&last| Ipv4Addr::new(10, 89, 0, last));
    let ipv6 = ipv6
        .iter()
        .map(|&last| Ipv6Addr::new(0x2001, 0xdb8, 0x89, 0, 0, 0, 0, last));
    Planted {
        name: name.to_owned(),
        rcode,
        types: vec![RecordType::A, RecordType::Aaaa],
        answers: Answers {
            a: Some(ipv4.collect()),
            aaaa: Some(ipv6.collect()),
            ..Answers::default()
        },
    }
}

/// The planted records of `bare.test`, `multi.test` and `lookups.test`.
pub(super) fn planted() -> Vec<Planted> {
    let mut all = vec![
        Planted {
            types: vec![RecordType::Txt, RecordType::Mx, RecordType::Caa],
            answers: Answers {
                txt: Some(Vec::new()),
                mx: Some(Vec::new()),
                caa: Some(Vec::new()),
                ..Answers::default()
            },
            ..texts("bare.test", &[])
        },
        addresses("www.bare.test", Rcode::Nxdomain, &[], &[]),
        texts(
            "multi.test",
            &[
                "v=spf1 include:loop-a.multi.test -all",
                "v=spf1 include:loop-a.multi.test ~all",
            ],
        ),
        texts(
            "_dmarc.multi.test",
            &["v=DMARC1; p=none", "v=DMARC1; p=reject"],
        ),
        texts(
            "loop-a.multi.test",
            &["v=spf1 include:loop-b.multi.test -all"],
        ),
        texts(
            "loop-b.multi.test",
            &["v=spf1 include:loop-a.multi.test -all"],
        ),
        addresses(
            "many.multi.test",
            Rcode::Noerror,
            &[20, 21, 22, 25],
            &[0x20, 0x21],
        ),
        texts("lookups.test", &[&lookups_spf()]),
        // The wildcard has addresses only, so this name exists without a TXT record.
        texts("_dmarc.lookups.test", &[]),
        addresses(
            "only-the-wildcard.lookups.test",
            Rcode::Noerror,
            &[20],
            &[0x20],
        ),
    ];
    all.extend((1..=11).map(|n| {
        texts(
            &format!("spf-{n:02}.lookups.test"),
            &["v=spf1 ip4:10.89.0.22 -all"],
        )
    }));
    all
}

async fn zones(suite: &Suite) -> Result<(), String> {
    for domain in DOMAINS {
        proved(suite, domain).await?;
    }
    for planted in planted() {
        let request = Request::Resolve {
            run: None,
            name: planted.name.clone(),
            types: planted.types.clone(),
        };
        let answer = send(suite, &request).await?;
        let same = match parse_response(&request, answer.as_bytes()) {
            Ok(Response::Resolved(resolved)) => says(resolved, &planted),
            _ => false,
        };
        if !same {
            return Err(format!(
                "{}: not the planted records: {answer}",
                planted.name
            ));
        }
    }
    Ok(())
}

/// Whether each address of both servers gives the token that stands in the zone file of the domain. An
/// error is the answer.
async fn proved(suite: &Suite, domain: &str) -> Result<(), String> {
    let request = Request::ProofDns {
        run: None,
        domain: domain.to_owned(),
        token: token(suite, domain)?,
    };
    let answer = send(suite, &request).await?;
    match parse_response(&request, answer.as_bytes()) {
        Ok(Response::Proof(proof)) if proved_everywhere(&proof) => Ok(()),
        _ => Err(format!(
            "{domain}: not the token from each address of both servers: {answer}"
        )),
    }
}

/// Adds each domain, puts its token into its zone, and checks it with `seawall discover`. Then checks
/// the hosts of `range.test`, a second run without crt.sh, and that no run sent `web-planted` a request.
async fn run(suite: &Suite) -> Result<(), String> {
    for (domain, expected) in RUNS {
        add(suite, domain).await?;
        let result = discover(suite, domain, expected).await?;
        if ["crt.sh", "certspotter"]
            .iter()
            .any(|source| result["ct"][source]["state"] != "ok")
        {
            return Err(format!("{domain}: a certificate search failed: {result}"));
        }
        let hosts = &result["hosts"];
        if domain == "range.test"
            && *hosts != json!({"found": 6, "new": 6, "changed": 0, "gone": 0, "unanswered": 0})
        {
            return Err(format!("{domain}: not the counts of a first run: {result}"));
        }
    }
    let words = ["seawall", "domain", "hosts", "range.test"];
    let listed = suite.operator(&words, None).await?.success()?;
    if !listed.starts_with(&format!("{HOSTS}fingerprint: ")) {
        return Err(format!("not the hosts of range.test: {listed}"));
    }

    suite.set_switch("crtsh", "fail")?;
    let (domain, expected) = RUNS[0];
    let result = discover(suite, domain, expected).await?;
    suite.set_switch("crtsh", "ok")?;
    let crtsh = &result["ct"]["crt.sh"];
    if (&crtsh["state"], &crtsh["reason"]) != (&json!("failed"), &json!("http_503")) {
        return Err(format!("{domain}: not the reason of crt.sh: {result}"));
    }
    if result["hosts"] != json!({"found": 6, "new": 0, "changed": 0, "gone": 0, "unanswered": 0}) {
        return Err(format!("{domain}: the second run changed a host: {result}"));
    }
    web_log(suite).await?;
    record(suite, "discovery-record").await
}

/// Runs `seawall discover` on a domain and checks the results of its checks. It gives the entry of the
/// domain in the `outcome` line.
async fn discover(suite: &Suite, domain: &str, expected: [&str; 9]) -> Result<Value, String> {
    let words = ["seawall", "--json", "discover", domain, "--wait"];
    let ended = suite.operator(&words, None).await?;
    let shown = format!(
        "{domain}: {} {} {}",
        ended.status, ended.stdout, ended.stderr
    );
    let mut answer: Value =
        serde_json::from_str(&ended.stdout).map_err(|error| format!("{error}: {shown}"))?;
    let clean = expected == ["clean"; 9];
    let checks = CHECKS.into_iter().zip(expected);
    let mut expected: Vec<_> = checks
        .map(|(check, result)| (domain, check, result))
        .collect();
    if domain == "range.test" {
        expected.push((DANGLING[0], DANGLING[1], "finding"));
    }
    if results(&answer) != Some(expected)
        || answer["outcome"] != "completed"
        || ended.status.code() != Some(if clean { 0 } else { 1 })
    {
        return Err(format!("not the expected results: {shown}"));
    }
    Ok(answer["result"].take())
}

/// The target and the id of each check in the answer of `discover`, with its reason, or its state when it
/// has none.
fn results(answer: &Value) -> Option<Vec<(&str, &str, &str)>> {
    let checks = answer["checks"].as_array()?.iter();
    checks
        .map(|check| {
            let reason = check["reason"].as_str().or(check["state"].as_str());
            Some((check["target"].as_str()?, check["check"].as_str()?, reason?))
        })
        .collect()
}

/// Adds the domain in the gateway, writes its new proof record into its zone file, and waits until both
/// servers give it.
async fn add(suite: &Suite, domain: &str) -> Result<(), String> {
    let request = json!({ "op": "domain_add", "domain": domain, "proof": "dns" });
    let words = ["seawall-range-test", "--lookup-request", GATEWAY];
    let line = format!("{request}\n");
    let answer = suite.operator(&words, Some(&line)).await?.success()?;
    let added: Value =
        serde_json::from_str(&answer).map_err(|error| format!("{error}: {answer}"))?;
    let value = added["value"].as_str();
    let value = value.ok_or_else(|| format!("{domain} was not added: {answer}"))?;

    let (path, zone) = zone_file(suite, domain)?;
    let lines = zone.lines().map(|line| {
        if line.starts_with(PROOF_LINE) {
            format!("{PROOF_LINE}{value}\"\n")
        } else {
            format!("{line}\n")
        }
    });
    // The rename shows a name server the old zone or the new one, never a part.
    let new = path.with_extension("new");
    std::fs::write(&new, lines.collect::<String>())
        .and_then(|()| std::fs::rename(&new, &path))
        .map_err(|error| format!("{}: {error}", path.display()))?;
    for server in ZONE_SERVERS {
        let config = format!("/etc/nsd/{server}.conf");
        let words = [
            "exec",
            "-T",
            server,
            "nsd-control",
            "-c",
            &config,
            "reload",
            domain,
        ];
        suite.compose(&words, None).await?.success()?;
    }
    let deadline = Instant::now() + SHOW_TIME;
    loop {
        match proved(suite, domain).await {
            Err(why) if Instant::now() >= deadline => return Err(why),
            Err(_) => sleep(PAUSE).await,
            Ok(()) => return Ok(()),
        }
    }
}

async fn send(suite: &Suite, request: &Request) -> Result<String, String> {
    let line = request.to_line().map_err(|error| error.to_string())?;
    ask(suite, &line).await
}

/// The zone file of a domain in the run folder, and its text.
fn zone_file(suite: &Suite, domain: &str) -> Result<(PathBuf, String), String> {
    let path = suite.run_folder().join(format!("zones/{domain}.zone"));
    let zone =
        std::fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok((path, zone))
}

/// The token in the zone of the domain.
fn token(suite: &Suite, domain: &str) -> Result<String, String> {
    let (path, zone) = zone_file(suite, domain)?;
    zone.lines()
        .find_map(|line| {
            let text = line.strip_prefix(PROOF_LINE)?;
            text.strip_prefix("seawall-proof=")?.strip_suffix('"')
        })
        .map(str::to_owned)
        .ok_or_else(|| format!("{} has no proof record", path.display()))
}

/// Whether each address of both servers, and nothing else, gave the token.
fn proved_everywhere(proof: &DnsProof) -> bool {
    let seen: BTreeSet<(&str, String)> = proof
        .servers
        .iter()
        .filter(|server| server.answer == Answer::Token)
        .filter_map(|server| Some((server.name.as_str(), server.address?.to_string())))
        .collect();
    let wanted = SERVERS.map(|(name, address)| (name, address.to_owned()));
    proof.error.is_none()
        && proof.cname.is_none()
        && proof.servers.len() == SERVERS.len()
        && seen == BTreeSet::from(wanted)
}

/// Whether the answer holds the planted records and no other, in any order.
fn says(mut resolved: Resolved, planted: &Planted) -> bool {
    let answers = &mut resolved.answers;
    if let Some(list) = &mut answers.a {
        list.sort();
    }
    if let Some(list) = &mut answers.aaaa {
        list.sort();
    }
    if let Some(list) = &mut answers.txt {
        list.sort();
    }
    resolved.error.is_none()
        && resolved.rcode == planted.rcode
        && resolved.answers == planted.answers
}

async fn stubs(suite: &Suite) -> Result<(), String> {
    for (service, url) in SERVICES {
        for (word, status) in [("fail", 503), ("ok", 200)] {
            suite.set_switch(service, word)?;
            let what = format!("{service} gives {status} with the switch {word}");
            shows(suite, url, &what, |reply| reply.status == status).await?;
        }
    }
    for (word, count) in [("paged", PAGE), ("ok", ALL)] {
        suite.set_switch("certspotter", word)?;
        let what = format!("certspotter gives {count} entries with the switch {word}");
        shows(suite, CERTSPOTTER, &what, |reply| {
            reply.json().as_array().map(Vec::len) == Some(count)
        })
        .await?;
    }
    for address in ["10.89.0.24", "2001:db8:89::24"] {
        let url = format!("https://10.89.0.5:8443/ip/{address}");
        let what = format!("rdap gives the network of shop for {address}");
        shows(suite, &url, &what, |reply| {
            let network = reply.json();
            network["startAddress"] == address && network["endAddress"] == address
        })
        .await?;
    }
    Ok(())
}

struct Reply {
    status: u16,
    body: String,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_default()
    }
}

/// One request with `curl` in `tool`.
async fn fetch(suite: &Suite, url: &str) -> Result<Reply, String> {
    let words = [
        "curl",
        "-sS",
        "--max-time",
        "5",
        "-w",
        "\n%{http_code}",
        url,
    ];
    let out = suite.tool(&words, None).await?.success()?;
    let (body, status) = out.rsplit_once('\n').ok_or("curl gave no status")?;
    let status = status.parse().map_err(|_| "curl gave no status")?;
    Ok(Reply {
        status,
        body: body.to_owned(),
    })
}

/// Asks again until the answer shows what the case waits for.
async fn shows(
    suite: &Suite,
    url: &str,
    what: &str,
    done: impl Fn(&Reply) -> bool,
) -> Result<(), String> {
    let deadline = Instant::now() + SHOW_TIME;
    loop {
        let seen = match fetch(suite, url).await {
            Ok(reply) if done(&reply) => return Ok(()),
            Ok(reply) => format!("{} with {} bytes", reply.status, reply.body.len()),
            Err(why) => why,
        };
        if Instant::now() >= deadline {
            return Err(format!("it did not show that {what}: {seen}"));
        }
        sleep(PAUSE).await;
    }
}

/// Asks `web-planted` over both families, waits for the two lines in its log, and refuses every line of
/// another request. The requests start in its own container, because nothing in `tool` may send it a
/// packet.
///
/// The two lines mark the end of what the runs before them can have logged. That needs one nginx worker
/// and an access log without a buffer, as `range/domain/images/web/planted.conf` has them.
async fn web_log(suite: &Suite) -> Result<(), String> {
    for (server, _, path) in LOGGED {
        let url = format!("{server}{path}");
        let words = [
            "exec",
            "-T",
            "web-planted",
            "curl",
            "-fsS",
            "--max-time",
            "5",
            &url,
        ];
        suite.compose(&words, None).await?.success()?;
    }
    let deadline = Instant::now() + SHOW_TIME;
    loop {
        let log = suite.compose(&["logs", "--no-color", "web-planted"], None);
        let missing = not_logged(&log.await?.success()?)?;
        if missing.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "web-planted did not log the request for {}",
                missing.join(" and ")
            ));
        }
        sleep(PAUSE).await;
    }
}

/// The paths of [`LOGGED`] with no request in the log of `web-planted`. A line that is neither one of
/// these requests nor one of the readiness check of `up.sh`, which asks for `/`, is an error.
fn not_logged(log: &str) -> Result<Vec<&'static str>, String> {
    let mut missing = LOGGED.map(|(_, _, path)| path).to_vec();
    for line in log.lines() {
        // Compose puts the name of the container before each line.
        let text = line.split_once("| ").map_or(line, |(_, text)| text);
        if text.trim().is_empty() {
            continue;
        }
        let asks = |client: &str, path: &str| {
            text.strip_prefix(client)
                .and_then(|rest| rest.strip_prefix(" - - [")?.split_once("] \""))
                .is_some_and(|(_, rest)| rest.starts_with(&format!("GET {path} HTTP/1.1\" ")))
        };
        if let Some((_, _, path)) = LOGGED.iter().find(|(_, client, path)| asks(client, path)) {
            missing.retain(|other| other != path);
        } else if !LOGGED.iter().any(|(_, client, _)| asks(client, "/")) {
            return Err(format!(
                "web-planted logged a request that nothing may send: {line}"
            ));
        }
    }
    Ok(missing)
}

#[cfg(test)]
mod tests {
    use domain::lookup::ServerAnswer;

    use super::*;

    #[test]
    fn the_log_of_web_planted_has_both_requests_and_no_other() {
        let line = |address: &str, request: &str| {
            format!(
                "web-planted-1  | {address} - - [24/Dec/2026:10:00:00 +0000] \"{request}\" 200 12 \"-\" \"curl/8.14.1\"\n"
            )
        };
        let ready = [
            line("10.89.0.20", "GET / HTTP/1.1"),
            line("2001:db8:89::20", "GET / HTTP/1.1"),
        ]
        .concat();
        let ipv4 = line("10.89.0.20", "GET /range-log-ipv4 HTTP/1.1");
        let ipv6 = line("2001:db8:89::20", "GET /range-log-ipv6 HTTP/1.1");
        let both = format!("{ready}{ipv4}{ipv6}");
        for (log, missing) in [
            (both.as_str(), &[][..]),
            (&ipv4, &["/range-log-ipv6"]),
            (&ipv6, &["/range-log-ipv4"]),
            ("", &["/range-log-ipv4", "/range-log-ipv6"]),
            // The readiness check asks for another path.
            (&ready, &["/range-log-ipv4", "/range-log-ipv6"]),
        ] {
            assert_eq!(not_logged(log).as_deref(), Ok(missing), "{log}");
        }
        for foreign in [
            // The planted request: another client asks for the path of the readiness check.
            line("10.89.0.10", "GET / HTTP/1.1"),
            line("10.89.0.20", "GET /.env HTTP/1.1"),
            line("10.89.0.10", "junk"),
        ] {
            let log = format!("{ready}{foreign}{ipv4}{ipv6}");
            let why = not_logged(&log).expect_err(&foreign);
            assert!(why.contains(foreign.trim_end()), "{why}");
        }
    }

    #[test]
    fn a_proof_needs_the_token_from_each_address() {
        let whole = DnsProof {
            domain: "bare.test".to_owned(),
            error: None,
            servers: SERVERS
                .iter()
                .map(|(name, address)| ServerAnswer {
                    name: (*name).to_owned(),
                    address: Some(address.parse().expect("an address")),
                    answer: Answer::Token,
                })
                .collect(),
            cname: None,
        };
        assert!(proved_everywhere(&whole));
        let mut other = whole.clone();
        other.servers[3].answer = Answer::NoAnswer;
        assert!(!proved_everywhere(&other));
        let mut fewer = whole.clone();
        fewer.servers.pop();
        assert!(!proved_everywhere(&fewer));
        let mut more = whole;
        let mut entry = more.servers[0].clone();
        entry.answer = Answer::Other;
        more.servers.push(entry);
        assert!(!proved_everywhere(&more));
    }

    #[test]
    fn an_answer_must_hold_the_planted_records_in_any_order() {
        let planted = texts("multi.test", &["a", "b"]);
        let resolved = |rcode, list: &[&str]| Resolved {
            name: "multi.test".to_owned(),
            rcode,
            error: None,
            answers: texts("multi.test", list).answers,
        };
        assert!(says(resolved(Rcode::Noerror, &["b", "a"]), &planted));
        for list in [&["a"][..], &["a", "b", "c"], &["a", "a"], &[]] {
            assert!(!says(resolved(Rcode::Noerror, list), &planted), "{list:?}");
        }
        assert!(!says(resolved(Rcode::Nxdomain, &["a", "b"]), &planted));
    }
}
