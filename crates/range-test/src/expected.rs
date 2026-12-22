//! The default machines: the expected file `checks-library/expected/<distribution>.toml`, the
//! case `default-expected`, which compares every check on each `default` machine with it, the
//! case `one-sudo`, which counts the `sudo` entries of one check run, and `--bless-expected`,
//! which writes the expected files from a range run. The case `time`, which limits a strict run of
//! the planted machine, is here too, because it counts the `sudo` entries in the same way. The
//! file format, the comparison, the count and the limit are portable, with unit tests. The cases
//! are Linux only, as the range is.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use checks::Library;
use serde::Deserialize;
use serde_json::Value;

use crate::tools::{Distribution, toml_string};

/// The states that a check line of a default machine can have.
pub const STATES: [&str; 4] = ["clean", "finding", "check_failed", "not_checked"];

/// The expected file of the distribution, relative to the tree.
pub fn file_of(distribution: Distribution) -> String {
    format!("checks-library/expected/{}.toml", distribution.flag())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedFile {
    expected: BTreeMap<String, String>,
}

/// The states of an expected file: its one `[expected]` table of check id to state. Another
/// table or key, a state outside [`STATES`] or an empty table is an error.
pub fn parse(text: &str) -> Result<BTreeMap<String, String>, String> {
    let file: ExpectedFile =
        toml::from_str(text).map_err(|e| format!("the expected file does not parse: {e}"))?;
    if file.expected.is_empty() {
        return Err("the expected file has no check".to_string());
    }
    for (id, state) in &file.expected {
        if !STATES.contains(&state.as_str()) {
            return Err(format!(
                "the expected state of {id} is {state:?}, not one of {STATES:?}"
            ));
        }
    }
    Ok(file.expected)
}

/// The text of an expected file: the fixed header, then the `[expected]` table, one line per
/// check, sorted by id.
pub fn write(distribution: Distribution, states: &BTreeMap<String, String>) -> String {
    let machine = match distribution {
        Distribution::Debian13 => "debian-default",
        Distribution::Ubuntu2404 => "ubuntu-default",
        Distribution::Debian12 => "debian12-default",
        Distribution::Ubuntu2204 => "ubuntu2204-default",
    };
    let mut out = format!(
        "# The expected state of each check on {machine}, the default machine of {}.
# seawall-range-test --bless-expected writes this file from a range run, and the case
# default-expected compares each check of a run with it. A change of a state shows in the diff
# of the pull request that makes it.
#
# A default machine is the pinned cloud image with only these changes (range/README.md, \"The
# default role\"): the accounts seawall-read and seawall-write, the helper, its sudoers file, the
# forced-command keys, the approvers file, the guest agent of the admin channel and the packages
# openssh-server iproute2 nftables sudo, from apt folders of its own.

[expected]
",
        distribution.machines_value()
    );
    for (id, state) in states {
        out.push_str(&format!("{} = {}\n", toml_string(id), toml_string(state)));
    }
    out
}

/// The state of each check of the target in a `check` response: one line per check, each for
/// the target, with a state of [`STATES`].
pub fn states_of(out: &Value, target: &str) -> Result<BTreeMap<String, String>, String> {
    crate::inspect::response_ok(out)?;
    let mut states = BTreeMap::new();
    for line in crate::inspect::lines(out)? {
        let got = line.get("target").and_then(Value::as_str);
        if got != Some(target) {
            return Err(format!("a line for {got:?}, not {target}: {line}"));
        }
        let Some(check) = line.get("check").and_then(Value::as_str) else {
            return Err(format!("a line with no check: {line}"));
        };
        let state = line.get("state").and_then(Value::as_str).unwrap_or("");
        if !STATES.contains(&state) {
            return Err(format!("{target} {check} is {state:?}, not a check state"));
        }
        if states
            .insert(check.to_string(), state.to_string())
            .is_some()
        {
            return Err(format!("a second line for {target} {check}"));
        }
    }
    if states.is_empty() {
        return Err(format!("no check line for {target}"));
    }
    Ok(states)
}

/// Compares the states of a run with the expected file, both ways. A difference names each
/// check id with the expected and the read state.
pub fn compare(
    file: &str,
    want: &BTreeMap<String, String>,
    got: &BTreeMap<String, String>,
) -> Result<(), String> {
    let mut differences = Vec::new();
    for (id, state) in want {
        match got.get(id) {
            None => differences.push(format!("{id}: {state} in {file}, not in the run")),
            Some(read) if read != state => {
                differences.push(format!("{id}: {state} in {file}, {read} in the run"));
            }
            Some(_) => {}
        }
    }
    for (id, read) in got {
        if !want.contains_key(id) {
            differences.push(format!("{id}: {read} in the run, not in {file}"));
        }
    }
    if differences.is_empty() {
        Ok(())
    } else {
        Err(differences.join("; "))
    }
}

/// The program of the helper, as the `COMMAND=` field of a `sudo` entry names it.
pub const HELPER_COMMAND: &str = "COMMAND=/usr/local/sbin/seawall-helper";

/// How long `one-sudo` and `time` read the journal again while it shows no new entry.
const JOURNAL_WAIT: Duration = Duration::from_secs(10);

/// How long the count must stay the same after it changed before a case compares it.
const JOURNAL_SETTLE: Duration = Duration::from_secs(3);

/// Whether a case stops reading the journal. `changed` is the time since the count last
/// changed, `None` while it equals the count before the run. With no change, the reads stop
/// after `JOURNAL_WAIT`. After a change, they stop once the count has stayed the same for
/// `JOURNAL_SETTLE`, or at twice `JOURNAL_WAIT` when it keeps changing.
pub fn journal_read_done(elapsed: Duration, changed: Option<Duration>) -> bool {
    match changed {
        None => elapsed >= JOURNAL_WAIT,
        Some(since) => since >= JOURNAL_SETTLE || elapsed >= 2 * JOURNAL_WAIT,
    }
}

/// The `sudo` entries of the helper in the output of
/// `journalctl -q -o cat SYSLOG_IDENTIFIER=sudo`: the lines that hold [`HELPER_COMMAND`].
pub fn sudo_count(journal: &[u8]) -> usize {
    journal
        .split(|&c| c == b'\n')
        .filter(|line| {
            line.windows(HELPER_COMMAND.len())
                .any(|w| w == HELPER_COMMAND.as_bytes())
        })
        .count()
}

/// The `COMMAND=` words of the helper's entries after the first `skip`, for a message: never
/// the rest of a line.
pub fn sudo_commands(journal: &[u8], skip: usize) -> Vec<String> {
    let text = String::from_utf8_lossy(journal);
    text.lines()
        .filter_map(|line| line.find(HELPER_COMMAND).map(|at| line[at..].to_string()))
        .skip(skip)
        .collect()
}

/// The helper's `sudo` entries that a check run added to a machine's journal.
#[derive(Debug)]
pub struct Added {
    pub count: usize,
    /// The `COMMAND=` words of the entries.
    pub commands: Vec<String>,
}

/// One check run of a machine adds exactly one entry.
pub fn one_entry(machine: &str, added: &Added) -> Result<(), String> {
    if added.count != 1 {
        return Err(format!(
            "{machine}: one check run added {} sudo entries of the helper, not 1: {:?}",
            added.count, added.commands
        ));
    }
    Ok(())
}

/// The longest that a strict run of one machine can take.
pub const TIME_LIMIT: Duration = Duration::from_secs(120);

/// The checks of the profile `strict` that run on the distribution.
pub fn strict_checks(library: &Library, distribution: Distribution) -> BTreeSet<String> {
    library
        .profile("strict")
        .unwrap_or_default()
        .into_iter()
        .filter(|c| c.runs_on(distribution.machines_value()))
        .map(|c| c.id().to_string())
        .collect()
}

/// `time`: the run took at most [`TIME_LIMIT`], added one entry and checked everything: each of
/// `checks` has a line that is not `check_failed`. A target that the gate stopped would pass as
/// fast otherwise.
pub fn time(
    out: &Value,
    machine: &str,
    checks: &BTreeSet<String>,
    elapsed: Duration,
    added: &Added,
) -> Result<(), String> {
    let states = states_of(out, machine)?;
    if checks.is_empty() {
        return Err("the profile strict has no check".to_string());
    }
    for id in checks {
        match states.get(id).map(String::as_str) {
            None => return Err(format!("no line for {machine} {id}")),
            Some("check_failed") => return Err(format!("{machine} {id} is check_failed")),
            Some(_) => {}
        }
    }
    if elapsed > TIME_LIMIT {
        return Err(format!(
            "the strict run of {machine} took {:.1} seconds, more than {}",
            elapsed.as_secs_f64(),
            TIME_LIMIT.as_secs()
        ));
    }
    one_entry(machine, added)
}

#[cfg(target_os = "linux")]
pub mod linux {
    //! The cases of the default machines on the range.

    use std::collections::BTreeMap;
    use std::os::unix::fs::FileTypeExt;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    use checks::Library;
    use serde_json::Value;

    use super::{
        Added, compare, file_of, journal_read_done, one_entry, parse, states_of, strict_checks,
        sudo_commands, sudo_count, write,
    };
    use crate::agent::Agent;
    use crate::inspect::{DEBIAN_PLANTED, runs_on_debian_planted};
    use crate::tools::{Ctx, Distribution, GatewaySpec, Outcome, Record, Role};

    /// The default machine of each chosen distribution.
    fn defaults(ctx: &Ctx) -> Result<Vec<(Distribution, String)>, String> {
        ctx.chosen
            .iter()
            .map(|d| {
                crate::tools::machine_of(&ctx.machines, Role::Default, *d)
                    .map(|m| (*d, m.name.clone()))
                    .ok_or_else(|| {
                        format!("the machines file has no default machine of {}", d.flag())
                    })
            })
            .collect()
    }

    /// Starts `gateway-main` on a scratch scope file of the default machines.
    fn default_gateway(ctx: &mut Ctx, case: &str) -> Result<Vec<(Distribution, String)>, String> {
        let machines = defaults(ctx)?;
        let host = ctx.target_host.clone();
        let picks: Vec<(&str, &str)> = machines
            .iter()
            .map(|(_, n)| (n.as_str(), host.as_str()))
            .collect();
        let scope = ctx.write_scope(case, &picks)?;
        ctx.gateway(GatewaySpec {
            gateway: "gateway-main",
            scope,
            record: Record::Inspect,
        })?;
        Ok(machines)
    }

    /// `seawall check --target` of a machine, with more arguments: it exits 0 or 1, the `exit` of
    /// its JSON. Returns the JSON.
    fn check_machine(ctx: &Ctx, machine: &str, more: &[&str]) -> Result<Value, String> {
        let mut args = vec!["check", "--target", machine];
        args.extend_from_slice(more);
        let out = ctx.seawall(&args)?;
        out.expect_exit(&[0, 1])?;
        let exit = out.json.get("exit").and_then(Value::as_i64);
        if exit != Some(i64::from(out.exit)) {
            return Err(format!(
                "seawall check --target {machine} exited {}, and its JSON says exit {exit:?}",
                out.exit
            ));
        }
        Ok(out.json)
    }

    /// The state of each check of one `seawall check --target` of a default machine.
    fn check_states(ctx: &Ctx, machine: &str) -> Result<BTreeMap<String, String>, String> {
        states_of(&check_machine(ctx, machine, &[])?, machine)
    }

    /// `default-expected`: every check on each chosen default machine has the state of
    /// `checks-library/expected/<distribution>.toml`.
    pub fn default_expected(ctx: &mut Ctx) -> Result<Outcome, String> {
        let machines = default_gateway(ctx, "default-expected")?;
        for (distribution, machine) in machines {
            let file = file_of(distribution);
            let path = ctx.places.tree.join(&file);
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            let want = parse(&text).map_err(|e| format!("{file}: {e}"))?;
            let got = check_states(ctx, &machine)?;
            compare(&file, &want, &got).map_err(|e| format!("{machine}: {e}"))?;
        }
        Ok(Outcome::Done)
    }

    /// `--bless-expected`: writes `checks-library/expected/<distribution>.toml` of each chosen
    /// default machine from its check states, and returns the paths.
    pub fn bless(ctx: &mut Ctx) -> Result<Vec<PathBuf>, String> {
        let machines = default_gateway(ctx, "bless-expected")?;
        let mut paths = Vec::new();
        for (distribution, machine) in machines {
            let states = check_states(ctx, &machine)?;
            let path = ctx.places.tree.join(file_of(distribution));
            std::fs::write(&path, write(distribution, &states))
                .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
            paths.push(path);
        }
        Ok(paths)
    }

    /// The `sudo` entries of the journal, through the admin channel.
    async fn journal(agent: &mut Agent, machine: &str) -> Result<Vec<u8>, String> {
        let out = agent
            .exec(
                "/usr/bin/journalctl",
                &["-q", "-o", "cat", "SYSLOG_IDENTIFIER=sudo"],
            )
            .await?;
        if out.exit != 0 {
            return Err(format!(
                "{machine}: journalctl exited {}: {}",
                out.exit,
                crate::tools::head(&out.stderr, 300)
            ));
        }
        Ok(out.stdout)
    }

    /// Runs `run`, a check of the machine, and counts the `sudo` entries of the helper that it
    /// added to the machine's journal. Entries land late, so the count is read until it settles.
    async fn count_entries<T>(
        ctx: &Ctx,
        machine: &str,
        run: impl FnOnce() -> Result<T, String>,
    ) -> Result<(T, Added), String> {
        let socket = ctx.run.join(format!("{machine}.qga"));
        if !std::fs::metadata(&socket).is_ok_and(|m| m.file_type().is_socket()) {
            return Err(format!(
                "{} is not the socket of the admin channel of {machine}",
                socket.display()
            ));
        }
        let mut agent = Agent::connect(&socket, machine).await?;
        let before = sudo_count(&journal(&mut agent, machine).await?);
        let result = run()?;
        let start = Instant::now();
        let mut last = before;
        let mut changed_at: Option<Instant> = None;
        let (after, text) = loop {
            let text = journal(&mut agent, machine).await?;
            let after = sudo_count(&text);
            if after != last {
                last = after;
                changed_at = Some(Instant::now());
            }
            if journal_read_done(start.elapsed(), changed_at.map(|t| t.elapsed())) {
                break (after, text);
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        };
        let added = Added {
            count: after.saturating_sub(before),
            commands: sudo_commands(&text, before),
        };
        Ok((result, added))
    }

    /// `one-sudo`: one `seawall check --target` of each chosen default machine adds exactly one
    /// `sudo` entry of the helper to the machine's journal.
    pub async fn one_sudo(ctx: &mut Ctx) -> Result<Outcome, String> {
        let machines = default_gateway(ctx, "one-sudo")?;
        for (_, machine) in machines {
            let (_, added) = count_entries(ctx, &machine, || check_states(ctx, &machine)).await?;
            one_entry(&machine, &added)?;
        }
        Ok(Outcome::Done)
    }

    /// `time`: a run of the profile `strict` on [`DEBIAN_PLANTED`] takes at most
    /// [`TIME_LIMIT`](super::TIME_LIMIT) and adds one `sudo` entry of the helper. The time is that
    /// of the whole command, which asks for the end of the run every 2 seconds, so the measure is
    /// never too low.
    pub async fn time(ctx: &mut Ctx) -> Result<Outcome, String> {
        if !runs_on_debian_planted(&ctx.machines, &ctx.chosen)? {
            return Ok(ctx.skip(DEBIAN_PLANTED));
        }
        let library = Library::built_in().map_err(|e| format!("the library: {e:?}"))?;
        let checks = strict_checks(&library, Distribution::Debian13);
        let host = ctx.target_host.clone();
        let scope = ctx.write_scope("time", &[(DEBIAN_PLANTED, &host)])?;
        ctx.gateway(GatewaySpec {
            gateway: "gateway-main",
            scope,
            record: Record::Inspect,
        })?;
        let run = || {
            let start = Instant::now();
            let out = check_machine(ctx, DEBIAN_PLANTED, &["--profile", "strict"])?;
            Ok((out, start.elapsed()))
        };
        let ((out, elapsed), added) = count_entries(ctx, DEBIAN_PLANTED, run).await?;
        println!(
            "range-test: time: the strict run of {DEBIAN_PLANTED} took {:.1} seconds, with {} sudo entries",
            elapsed.as_secs_f64(),
            added.count
        );
        super::time(&out, DEBIAN_PLANTED, &checks, elapsed, &added)?;
        Ok(Outcome::Done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_journal_reads_wait_for_a_settled_count() {
        let s = Duration::from_secs;
        // No new entry: the reads go on until the wait ends.
        assert!(!journal_read_done(s(9), None));
        assert!(journal_read_done(s(10), None));
        // A new entry: the reads go on until the count has stayed the same for the settle time,
        // so a second entry that lands a second later is still counted.
        assert!(!journal_read_done(s(1), Some(s(0))));
        assert!(!journal_read_done(s(3), Some(s(2))));
        assert!(journal_read_done(s(4), Some(s(3))));
        // A change near the end of the wait still settles, past the wait.
        assert!(!journal_read_done(s(11), Some(s(1))));
        // A count that keeps changing stops at twice the wait.
        assert!(journal_read_done(s(20), Some(s(0))));
    }

    const FP: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn states(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    #[test]
    fn a_file_round_trips() {
        let s = states(&[
            ("ssh-password-login", "finding"),
            ("default-account-unlocked", "clean"),
            ("package-below-fixed", "not_checked"),
        ]);
        let text = write(Distribution::Ubuntu2404, &s);
        assert!(text.starts_with("# The expected state of each check on ubuntu-default"));
        assert!(text.ends_with(
            "[expected]\n\"default-account-unlocked\" = \"clean\"\n\"package-below-fixed\" = \"not_checked\"\n\"ssh-password-login\" = \"finding\"\n"
        ));
        assert_eq!(parse(&text).unwrap(), s);
        assert_eq!(
            file_of(Distribution::Debian13),
            "checks-library/expected/debian-13.toml"
        );
    }

    #[test]
    fn a_file_refusals() {
        assert!(parse("").is_err());
        assert!(parse("[expected]\n").is_err());
        assert!(parse("[expected]\n\"a\" = \"refused\"\n").is_err());
        assert!(parse("[expected]\n\"a\" = \"clean\"\n[other]\n\"b\" = \"clean\"\n").is_err());
        assert!(parse("[expected]\n\"a\" = \"clean\"\n[expected]\n\"b\" = \"clean\"\n").is_err());
        assert!(parse("x = 1\n[expected]\n\"a\" = \"clean\"\n").is_err());
        assert!(parse("[expected]\n\"a\" = 1\n").is_err());
        assert!(parse("[expected]\n\"a\" = \"clean\"\n\"a\" = \"finding\"\n").is_err());
    }

    #[test]
    fn the_comparison_names_each_id() {
        let want = states(&[("a", "clean"), ("b", "finding"), ("c", "clean")]);
        assert!(compare("f.toml", &want, &want).is_ok());
        let got = states(&[("a", "clean"), ("b", "clean"), ("d", "finding")]);
        let err = compare("f.toml", &want, &got).unwrap_err();
        assert_eq!(
            err,
            "b: finding in f.toml, clean in the run; c: clean in f.toml, not in the run; d: finding in the run, not in f.toml"
        );
    }

    #[test]
    fn the_states_of_a_run() {
        let line = |t: &str, c: Value, s: &str| json!({"target": t, "check": c, "state": s, "reason": null, "fingerprint": FP});
        let out =
            |lines: Vec<Value>| json!({"ok": true, "exit": 1, "lines": lines, "fingerprint": FP});
        let ok = out(vec![
            line("debian-default", json!("a"), "finding"),
            line("debian-default", json!("b"), "check_failed"),
        ]);
        assert_eq!(
            states_of(&ok, "debian-default").unwrap(),
            states(&[("a", "finding"), ("b", "check_failed")])
        );
        assert!(states_of(&ok, "ubuntu-default").is_err());
        let refused = out(vec![line("debian-default", Value::Null, "refused")]);
        assert!(states_of(&refused, "debian-default").is_err());
        let twice = out(vec![
            line("debian-default", json!("a"), "finding"),
            line("debian-default", json!("a"), "clean"),
        ]);
        assert!(states_of(&twice, "debian-default").is_err());
        assert!(states_of(&out(vec![]), "debian-default").is_err());
    }

    #[test]
    fn the_journal_line_count() {
        let journal = b"seawall-read : PWD=/home/seawall-read ; USER=root ; COMMAND=/usr/local/sbin/seawall-helper inspect batch\npam_unix(sudo:session): session opened for user root(uid=0) by (uid=1001)\npam_unix(sudo:session): session closed for user root\nseawall-write : PWD=/ ; USER=root ; COMMAND=/usr/local/sbin/seawall-helper inspect helper_checksum\nadmin : COMMAND=/usr/bin/apt update\n";
        assert_eq!(sudo_count(journal), 2);
        assert_eq!(sudo_count(b""), 0);
        assert_eq!(
            sudo_commands(journal, 1),
            ["COMMAND=/usr/local/sbin/seawall-helper inspect helper_checksum"]
        );
    }

    #[test]
    fn the_limits_of_time() {
        let library = Library::built_in().unwrap();
        let checks = strict_checks(&library, Distribution::Debian13);
        assert_eq!(
            checks.iter().map(String::as_str).collect::<Vec<_>>(),
            crate::inspect::CHECKS
        );
        let machine = "debian-planted";
        let line = |check: Value, state: &str| json!({"target": machine, "check": check, "state": state, "reason": null, "fingerprint": FP});
        let out =
            |lines: Vec<Value>| json!({"ok": true, "exit": 1, "lines": lines, "fingerprint": FP});
        let all =
            |state: &str| -> Vec<Value> { checks.iter().map(|c| line(json!(c), state)).collect() };
        let entries = |count: usize| Added {
            count,
            commands: vec![HELPER_COMMAND.to_string(); count],
        };
        let good = out(all("finding"));
        let limit = Duration::from_secs(120);
        let over = limit + Duration::from_millis(1);
        assert_eq!(time(&good, machine, &checks, limit, &entries(1)), Ok(()));
        let error = |out: &Value, elapsed: Duration, count: usize| {
            time(out, machine, &checks, elapsed, &entries(count)).unwrap_err()
        };
        assert!(error(&good, over, 1).contains("more than 120"));
        assert!(error(&good, limit, 0).contains("added 0 sudo entries"));
        assert!(error(&good, limit, 2).contains("added 2 sudo entries"));
        // A fast run that checked nothing, or not everything.
        let fast = Duration::from_secs(1);
        let refused = out(vec![line(Value::Null, "refused")]);
        assert!(error(&refused, fast, 1).contains("a line with no check"));
        let mut lines = all("finding");
        lines.pop();
        assert!(error(&out(lines), fast, 1).contains("no line for"));
        let mut lines = all("finding");
        lines[0]["state"] = json!("check_failed");
        assert!(error(&out(lines), fast, 1).contains("is check_failed"));
        assert!(time(&good, machine, &BTreeSet::new(), fast, &entries(1)).is_err());
    }

    /// The committed expected file of each distribution is what `--bless-expected` writes for its
    /// states, and names every check.
    #[test]
    fn the_committed_files() {
        for distribution in Distribution::ALL {
            let path = format!(
                "{}/../../{}",
                env!("CARGO_MANIFEST_DIR"),
                file_of(distribution)
            );
            let text = std::fs::read_to_string(&path).unwrap();
            let states = parse(&text).unwrap();
            assert_eq!(write(distribution, &states), text, "{path}");
            let ids: Vec<String> = states.into_keys().collect();
            assert_eq!(ids, crate::inspect::CHECKS.map(str::to_string), "{path}");
        }
    }
}
