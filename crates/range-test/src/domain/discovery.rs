//! The cases of the stage `discovery`: the name servers give the planted records of every test domain,
//! the switches reach the stubs, and `web-planted` logs each request. No case runs a discovery yet.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use domain::lookup::{
    Answer, Answers, DnsProof, Rcode, RecordType, Request, Resolved, Response, parse_response,
};
use serde_json::Value;
use tokio::time::{Instant, sleep};

use super::lookup::{ask, case};
use super::{Case, Suite};

pub const CASES: [Case; 2] = [case("discovery-zones", &[]), case("discovery-stubs", &[])];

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

/// The requests that the case sends to `web-planted` from inside it, with their paths.
const LOGGED: [(&str, &str); 2] = [
    ("http://10.89.0.20", "/range-log-ipv4"),
    ("http://[2001:db8:89::20]", "/range-log-ipv6"),
];

/// How long a changed switch or a line of a log may take to show.
const SHOW_TIME: Duration = Duration::from_secs(10);
const PAUSE: Duration = Duration::from_millis(500);

pub async fn run_case(suite: &Suite, name: &str) -> Result<(), String> {
    match name {
        "discovery-zones" => zones(suite).await,
        "discovery-stubs" => stubs(suite).await,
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
        let request = Request::ProofDns {
            run: None,
            domain: domain.to_owned(),
            token: token(suite, domain)?,
        };
        let answer = send(suite, &request).await?;
        let proved = match parse_response(&request, answer.as_bytes()) {
            Ok(Response::Proof(proof)) => proved_everywhere(&proof),
            _ => false,
        };
        if !proved {
            return Err(format!(
                "{domain}: not the token from each address of both servers: {answer}"
            ));
        }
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

async fn send(suite: &Suite, request: &Request) -> Result<String, String> {
    let line = request.to_line().map_err(|error| error.to_string())?;
    ask(suite, &line).await
}

/// The token that `up.sh` wrote into the zone of the domain.
fn token(suite: &Suite, domain: &str) -> Result<String, String> {
    let path = suite.run_folder().join(format!("zones/{domain}.zone"));
    let zone =
        std::fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    zone.lines()
        .find_map(|line| {
            let text = line.strip_prefix("_seawall-proof IN TXT \"seawall-proof=")?;
            text.strip_suffix('"')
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
    web_log(suite).await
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

/// Asks `web-planted` over both families and waits for the two lines in its log. The requests start in
/// its own container, because nothing in `tool` may send it a packet.
async fn web_log(suite: &Suite) -> Result<(), String> {
    for (server, path) in LOGGED {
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
        let missing = not_logged(&log.await?.success()?);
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

/// The paths of [`LOGGED`] with no request in the log of `web-planted`.
fn not_logged(log: &str) -> Vec<&'static str> {
    let seen = |path: &str| log.contains(&format!("\"GET {path} HTTP/"));
    LOGGED
        .iter()
        .map(|(_, path)| *path)
        .filter(|path| !seen(path))
        .collect()
}

#[cfg(test)]
mod tests {
    use domain::lookup::ServerAnswer;

    use super::*;

    #[test]
    fn the_log_of_web_planted_must_name_both_requests() {
        let line = |address: &str, path: &str| {
            format!(
                "web-planted-1  | {address} - - [24/Dec/2026:10:00:00 +0000] \"GET {path} HTTP/1.1\" 200 12 \"-\" \"curl/8.14.1\"\n"
            )
        };
        let ipv4 = line("10.89.0.20", "/range-log-ipv4");
        let ipv6 = line("2001:db8:89::20", "/range-log-ipv6");
        assert!(not_logged(&format!("{ipv4}{ipv6}")).is_empty());
        assert_eq!(not_logged(&ipv4), ["/range-log-ipv6"]);
        assert_eq!(not_logged(&ipv6), ["/range-log-ipv4"]);
        assert_eq!(not_logged(""), ["/range-log-ipv4", "/range-log-ipv6"]);
        // The readiness check asks for another path.
        assert_eq!(not_logged(&line("10.89.0.20", "/")).len(), 2);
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
