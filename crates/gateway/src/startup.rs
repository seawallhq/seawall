//! The read of the record at start: one pass for everything that the gateway takes from it.
//!
//! See docs/designs/models_local_operation.md, "Loading approved files in a check",
//! docs/designs/seawall.md, "Unfinished actions", and docs/designs/domain_assessment.md, "Record".

use std::path::Path;

use checks::Library;
use domain::state::Domains;

use crate::advisories::Recorded;
use crate::declines::Declines;
use crate::drafts::Approvals;
use crate::recover::{Scan, Scanner};

/// What the record says at start.
#[derive(Debug, Default)]
pub struct Found {
    /// The unfinished fix actions, the open runs of domains and the stop state.
    pub scan: Scan,
    /// The drafts, the approved files and the taken ids.
    pub approvals: Approvals,
    /// The imports of security data.
    pub recorded: Recorded,
    /// The proof state of the domains.
    pub domains: Domains,
    /// The declined findings, for the texts of later plans and checks. No plan comes back from them.
    pub declines: Declines,
    /// The fingerprint of the last line, or 64 zeros for a record with no lines. The start compares
    /// it with that of the writer, which opened the record before this read.
    pub last: String,
}

/// Reads the whole record and checks its chain. `domains` holds no domain and gives the lapse
/// interval, and `library` tells the items of a declined finding. A `proof` line that the fold does not
/// accept is an error. Only the start calls it,
/// before any append, so the read needs no fixed end.
pub fn read(record: &Path, mut domains: Domains, library: &Library) -> Result<Found, String> {
    let mut scanner = Scanner::default();
    let mut approvals = Approvals::default();
    let mut recorded = Recorded::default();
    let mut declines = Declines::default();
    let mut folded = Ok(());
    let last = evidence::read_chain(record, |line| {
        scanner.line(&line);
        approvals.line(&line);
        recorded.line(&line);
        declines.line(&line, library);
        if folded.is_ok() {
            folded = domains.add(&line);
        }
    })
    .map_err(|e| e.to_string())?;
    folded.map_err(|e| e.to_string())?;
    Ok(Found {
        scan: scanner.finish(),
        approvals,
        recorded,
        domains,
        declines,
        last,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs;
    use std::path::PathBuf;

    use evidence::{Event, Kind, VERSION, Writer};
    use serde_json::{Value, json};

    /// The version, the kind, the action, the `corr`, the inputs and the outputs of a line.
    type Line = (u64, Kind, &'static str, Option<&'static str>, Value, Value);

    /// A record of these lines in a new temporary folder, which the caller removes.
    fn record(name: &str, lines: &[Line]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("gws-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut writer = Writer::open(&dir, 1 << 20).unwrap();
        for (version, kind, action, corr, inputs, outputs) in lines {
            let event = Event {
                version: *version,
                installation: "test-install".into(),
                time: "2026-12-18T09:00:00Z".into(),
                corr: corr.map(str::to_owned),
                kind: *kind,
                component: Some("gateway".into()),
                target: corr.map(|_| "web-1".into()),
                action: Some((*action).into()),
                inputs: inputs.clone(),
                outputs: outputs.clone(),
                state: None,
            };
            writer.append(&event).unwrap();
        }
        dir
    }

    fn read_test(record: &Path) -> Result<Found, String> {
        read(record, Domains::default(), &Library::built_in().unwrap())
    }

    fn plan_lines(version: u64) -> [Line; 3] {
        let plan = json!({ "plan_id": "p1" });
        [
            (version, Kind::Control, "stop", None, json!({}), json!({})),
            (
                version,
                Kind::Approval,
                "fix_approve",
                Some("p1"),
                json!({}),
                plan.clone(),
            ),
            (version, Kind::Intent, "apply", Some("p1"), json!({}), plan),
        ]
    }

    fn file_lines() -> [Line; 2] {
        let digest = "a".repeat(64);
        [
            (
                VERSION,
                Kind::Draft,
                "draft_add",
                None,
                json!({ "id": "a", "origin": "person", "source": null }),
                json!({ "digest": digest, "valid": true }),
            ),
            (
                VERSION,
                Kind::Approval,
                "check_approve",
                None,
                json!({ "digest": digest }),
                json!({ "id": "a", "class": "human-only", "origin": "person" }),
            ),
        ]
    }

    #[test]
    fn one_pass_gives_the_plans_and_the_check_files() {
        let plans = record("plans", &plan_lines(VERSION));
        let files = record("files", &file_lines());
        let mut lines = plan_lines(VERSION).to_vec();
        lines.splice(1..1, file_lines());
        let both = record("both", &lines);
        let [plans_found, files_found, both_found] =
            [&plans, &files, &both].map(|d| read_test(d).unwrap());

        assert!(plans_found.scan.stopped);
        assert_eq!(plans_found.scan.open.len(), 1);
        assert_eq!(plans_found.approvals, Approvals::default());
        // The approval of a check file opens no plan.
        assert_eq!(files_found.scan, Scan::default());
        assert_ne!(files_found.approvals, Approvals::default());
        // Neither kind of line changes what the other gives.
        assert_eq!(both_found.scan, plans_found.scan);
        assert_eq!(both_found.approvals, files_found.approvals);
        for dir in [plans, files, both] {
            fs::remove_dir_all(dir).unwrap();
        }
    }

    /// The line of a new token, with this proof method.
    fn token_line(method: &str) -> Line {
        let inputs = json!({ "method": method });
        let outputs = json!({ "token": "b".repeat(64) });
        // A `corr` makes the target of the line, which must be a domain.
        (
            VERSION,
            Kind::Proof,
            "domain_add",
            Some("r1"),
            inputs,
            outputs,
        )
    }

    #[test]
    fn the_same_pass_gives_the_domains() {
        let mut lines = file_lines().to_vec();
        lines.insert(1, token_line("dns"));
        let dir = record("domains", &lines);
        let found = read_test(&dir).unwrap();
        assert_eq!(found.domains.get("web-1").unwrap().token, "b".repeat(64));
        assert_ne!(found.approvals, Approvals::default());
        assert_eq!(found.scan, Scan::default());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_proof_line_that_is_not_known_is_an_error() {
        let mut lines = file_lines().to_vec();
        lines.insert(1, token_line("other"));
        let dir = record("bad-proof", &lines);
        let error = read_test(&dir).unwrap_err();
        assert!(error.starts_with("record line 2: "), "{error}");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_record_of_an_earlier_version_has_no_check_file() {
        let dir = record("old", &plan_lines(1));
        let found = read_test(&dir).unwrap();
        assert_eq!(found.scan.open.len(), 1);
        assert_eq!(found.approvals, Approvals::default());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_broken_chain_is_an_error() {
        let dir = record("broken", &file_lines());
        let file = dir.join("evidence-000001.jsonl");
        let text = fs::read_to_string(&file).unwrap();
        fs::write(&file, text.replacen("person", "nobody", 1)).unwrap();
        assert!(read_test(&dir).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
