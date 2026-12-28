//! The cases of the stage `lookup`: the lookup service resolves from the root zone of the range, the
//! gateway accepts the scope file, and no packet leaves the range.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::Duration;

use domain::lookup::{Rcode, RecordType, Refusal, Request, Response, parse_response};
use tokio::process::Command;
use tokio::time::{Instant, sleep};

use super::capture::{self, Seen};
use super::{Case, Suite};

pub(super) const fn case(name: &'static str, needs: &'static [&'static str]) -> Case {
    Case { name, needs }
}

pub const CASES: [Case; 6] = [
    case("lookup-resolve", &[]),
    case("lookup-refused-key", &[]),
    case("lookup-scope-check", &[]),
    case("lookup-planted", &[]),
    case("lookup-record", &["lookup-scope-check"]),
    case("lookup-capture", &["lookup-resolve", "lookup-planted"]),
];

/// The socket of the lookup service in `tool`.
const SOCKET: &str = "/run/seawall-lookup/lookup.sock";
/// How long `sink` may take to log a packet.
const SINK_TIME: Duration = Duration::from_secs(10);

pub async fn run_case(suite: &Suite, name: &str) -> Result<(), String> {
    match name {
        "lookup-resolve" => resolve(suite).await,
        "lookup-refused-key" => refused_key(suite).await,
        "lookup-scope-check" => scope_check(suite).await,
        "lookup-planted" => planted(suite).await,
        "lookup-record" => record(suite, "lookup-record").await,
        "lookup-capture" => capture(suite).await,
        _ => Err("the case has no code".to_owned()),
    }
}

fn www() -> Request {
    Request::Resolve {
        run: None,
        name: "www.range.test".to_owned(),
        types: vec![RecordType::A, RecordType::Aaaa],
    }
}

/// Sends one line to the lookup service and gives back its one line.
pub(super) async fn ask(suite: &Suite, line: &str) -> Result<String, String> {
    let words = ["seawall-range-test", "--lookup-request", SOCKET];
    let answer = suite.tool(&words, Some(&format!("{line}\n"))).await?;
    Ok(answer.success()?.trim_end_matches('\n').to_owned())
}

async fn resolve(suite: &Suite) -> Result<(), String> {
    let request = www();
    let line = request.to_line().map_err(|error| error.to_string())?;
    let answer = ask(suite, &line).await?;
    match parse_response(&request, answer.as_bytes()) {
        Ok(Response::Resolved(resolved))
            if resolved.rcode == Rcode::Noerror
                && resolved.error.is_none()
                && resolved.answers.a == Some(vec![Ipv4Addr::new(10, 89, 0, 20)])
                && resolved.answers.aaaa
                    == Some(vec![Ipv6Addr::new(0x2001, 0xdb8, 0x89, 0, 0, 0, 0, 0x20)]) =>
        {
            Ok(())
        }
        _ => Err(format!("not the addresses of the zone: {answer}")),
    }
}

async fn refused_key(suite: &Suite) -> Result<(), String> {
    let request = www();
    let line = request.to_line().map_err(|error| error.to_string())?;
    let line = line.replacen('{', r#"{"extra":1,"#, 1);
    let answer = ask(suite, &line).await?;
    match parse_response(&request, answer.as_bytes()) {
        Ok(Response::Refused(refused)) if refused.error == Refusal::BadRequest => Ok(()),
        _ => Err(format!("not refused with bad_request: {answer}")),
    }
}

/// The number of lines of the gateway's record.
async fn record_lines(suite: &Suite) -> Result<usize, String> {
    let count = "cat /var/lib/seawall/record/evidence-*.jsonl 2>/dev/null | wc -l";
    let out = suite
        .operator(&["sh", "-c", count], None)
        .await?
        .success()?;
    let number = out.trim().parse();
    number.map_err(|_| format!("not a number of lines: {out:?}"))
}

async fn scope_check(suite: &Suite) -> Result<(), String> {
    let before = record_lines(suite).await?;
    let words = ["seawall", "--json", "scope", "check"];
    let answer = suite.operator(&words, None).await?.success()?;
    let value: serde_json::Value =
        serde_json::from_str(&answer).map_err(|error| format!("{error}: {answer}"))?;
    if value["ok"] != true {
        return Err(format!("the scope file was not accepted: {answer}"));
    }
    let after = record_lines(suite).await?;
    if after != before + 1 {
        return Err(format!(
            "the record went from {before} to {after} lines, not one more"
        ));
    }
    Ok(())
}

async fn planted(suite: &Suite) -> Result<(), String> {
    for address in capture::PLANTED {
        let send = format!("echo x >/dev/udp/{address}/{}", capture::PLANTED_PORT);
        suite.tool(&["bash", "-c", &send], None).await?.success()?;
    }
    let deadline = Instant::now() + SINK_TIME;
    loop {
        let log = suite.compose(&["logs", "--no-color", "sink"], None).await?;
        let missing = not_in_sink(&log.success()?);
        if missing.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "sink did not log the packet to {}",
                missing.join(" and ")
            ));
        }
        sleep(Duration::from_millis(500)).await;
    }
}

/// The planted addresses with no packet in the log of `sink`.
fn not_in_sink(log: &str) -> Vec<String> {
    let seen = |address: &str| {
        let to = format!(" > {address}.{}: UDP", capture::PLANTED_PORT);
        log.lines().any(|line| line.contains(&to))
    };
    capture::PLANTED
        .iter()
        .map(ToString::to_string)
        .filter(|address| !seen(address))
        .collect()
}

/// Exports the record of the gateway to a folder with this name in the run folder and checks it there.
pub(super) async fn record(suite: &Suite, name: &str) -> Result<(), String> {
    let export = format!("/tmp/{name}");
    let words = ["seawall", "evidence", "export", &export];
    suite.operator(&words, None).await?.success()?;
    let copy = suite.run_folder().join(name);
    let to = copy.to_str().ok_or("the run folder is not UTF-8")?;
    let from = format!("tool:{export}");
    suite.compose(&["cp", &from, to], None).await?.success()?;
    let mut verify = Command::new("python3");
    verify.arg(&suite.verify_chain).arg(&copy);
    let verified = suite.call(verify, None).await?.success();
    verified.map_err(|why| format!("verify_chain.py: {why}"))?;
    // The verifier accepts an empty folder.
    if count_lines(&copy)? == 0 {
        return Err("the export has no line".to_owned());
    }
    Ok(())
}

/// The number of lines of the record files of a folder.
fn count_lines(folder: &Path) -> Result<usize, String> {
    let named = |error: std::io::Error| format!("{}: {error}", folder.display());
    let mut lines = 0;
    for entry in std::fs::read_dir(folder).map_err(named)? {
        let text = std::fs::read_to_string(entry.map_err(named)?.path()).map_err(named)?;
        lines += text.lines().count();
    }
    Ok(lines)
}

async fn capture(suite: &Suite) -> Result<(), String> {
    // The stop makes tcpdump write its last packets.
    let stop = suite.compose(&["stop", "capture-tool"], None);
    stop.await?.success()?;
    let path = suite.run_folder().join("capture/tool.pcap");
    let bytes = std::fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    let seen: Seen = capture::check(&bytes)?;
    seen.complete()?;
    let log = suite.compose(&["logs", "--no-color", "capture-tool"], None);
    nothing_dropped(&log.await?.success()?)
}

/// Refuses a capture that missed packets. At its end, `tcpdump` prints how many the kernel dropped. It
/// prints a line for the interface only when that dropped some.
pub(crate) fn nothing_dropped(log: &str) -> Result<(), String> {
    let mut kernel = false;
    for line in log.lines() {
        // Compose puts the name of the container before each line.
        let line = line.split_once("| ").map_or(line, |(_, text)| text);
        let words: Vec<&str> = line.split_whitespace().collect();
        if let [count, "packet" | "packets", "dropped", "by", place] = words[..] {
            if count != "0" {
                return Err(format!("the capture is not whole: {line}"));
            }
            kernel |= place == "kernel";
        }
    }
    if kernel {
        Ok(())
    } else {
        Err("tcpdump did not say how many packets the kernel dropped".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_log_of_sink_must_name_both_planted_packets() {
        let ipv4 = "sink-1  | 14:34:40.240932 IP 10.89.0.10.42388 > 192.0.2.1.9: UDP, length 2\n";
        let ipv6 = "sink-1  | 14:34:40.240982 IP6 2001:db8:89::10.56661 > 2001:db8:ffff::1.9: UDP, length 2\n";
        assert!(not_in_sink(&format!("{ipv4}{ipv6}")).is_empty());
        assert_eq!(not_in_sink(ipv4), ["2001:db8:ffff::1"]);
        assert_eq!(not_in_sink(ipv6), ["192.0.2.1"]);
        assert_eq!(not_in_sink("IP 10.89.0.10.1 > 192.0.2.1.99: UDP").len(), 2);
    }

    #[test]
    fn a_capture_that_dropped_packets_is_refused() {
        let log = |end: &str| {
            format!(
                "capture-tool-1  | tcpdump: listening on eth0, link-type EN10MB (Ethernet)\n\
                 capture-tool-1  | 80 packets captured\n\
                 capture-tool-1  | 80 packets received by filter\n{end}"
            )
        };
        let whole = "capture-tool-1  | 0 packets dropped by kernel\n";
        assert_eq!(nothing_dropped(&log(whole)), Ok(()));
        for lost in [
            "capture-tool-1  | 1 packet dropped by kernel\n",
            "capture-tool-1  | 10 packets dropped by kernel\n",
            "capture-tool-1  | 0 packets dropped by kernel\ncapture-tool-1  | 3 packets dropped by interface\n",
            "capture-tool-1  | 0 packets dropped by interface\n",
            "",
        ] {
            assert!(nothing_dropped(&log(lost)).is_err(), "{lost:?}");
        }
    }

    #[test]
    fn the_lines_of_an_export_are_counted() {
        let folder = super::super::tests::Folder::new();
        assert_eq!(count_lines(&folder.0), Ok(0));
        std::fs::write(folder.0.join("evidence-000001.jsonl"), "").expect("write");
        assert_eq!(count_lines(&folder.0), Ok(0));
        std::fs::write(folder.0.join("evidence-000002.jsonl"), "{}\n{}\n").expect("write");
        assert_eq!(count_lines(&folder.0), Ok(2));
        assert!(count_lines(&folder.0.join("missing")).is_err());
    }
}
