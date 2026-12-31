//! The default machines: the expected file `checks-library/expected/<distribution>.toml`, the
//! case `default-expected`, which compares every check on each `default` machine with it and counts
//! the calls of the check run, and `--bless-expected`, which writes the expected files from a range
//! run. The timed check of `fix-closes`, which limits a strict run of the planted machine, is here too,
//! because it counts the calls in the same way. The file format, the comparison, the count and the
//! limit are portable, with unit tests. The cases are Linux only, as the range is.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use checks::Library;
use serde::Deserialize;
use serde_json::Value;

use crate::inspect::DEBIAN_PLANTED;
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
# default role\"): the four accounts of Seawall, the helper, its units, the
# forced-command keys, the approvers file, the guest agent of the admin channel and the packages
# openssh-server iproute2 nftables sudo dbus, from apt folders of its own.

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

/// Runs `one` on every machine, also after an error. The error has one line per machine that failed,
/// `<machine>: <error>`, so that a difference on one machine never hides those of the others.
pub async fn on_each(
    machines: &[(Distribution, String)],
    mut one: impl AsyncFnMut(Distribution, &str) -> Result<(), String>,
) -> Result<(), String> {
    let mut errors = Vec::new();
    for (distribution, machine) in machines {
        if let Err(e) = one(*distribution, machine).await {
            errors.push(format!("{machine}: {e}"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}

/// The errors of two checks of one answer, with `between` between them, so that the first hides nothing of the second.
pub fn both(
    first: Result<(), String>,
    second: Result<(), String>,
    between: &str,
) -> Result<(), String> {
    match (first, second) {
        (Err(a), Err(b)) => Err(format!("{a}{between}{b}")),
        (first, second) => first.and(second),
    }
}

/// The result of a check run of `default-expected`: that of the comparison, and that of the calls, which `calls` gives from
/// what the machine said `before` the run. An admin channel that failed must not hide a state that differs, so the error
/// has both.
pub async fn with_calls<B>(
    before: Result<B, String>,
    compared: Result<(), String>,
    calls: impl AsyncFnOnce(B) -> Result<(), String>,
) -> Result<(), String> {
    let called = match before {
        Ok(before) => calls(before).await,
        Err(e) => Err(e),
    };
    both(compared, called, "; ")
}

/// The socket that takes the calls of a check run.
pub const CHECK_SOCKET: &str = "seawall-check.socket";

/// How long `default-expected` reads the journal again while the lines of the call are not all there.
pub const JOURNAL_WAIT: Duration = Duration::from_secs(10);

/// The number of connections that a socket has accepted, from the output of
/// `systemctl show -p NAccepted <socket>`.
pub fn accepted(show: &[u8]) -> Result<u64, String> {
    let text = String::from_utf8_lossy(show);
    text.strip_suffix('\n')
        .and_then(|line| line.strip_prefix("NAccepted="))
        .filter(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| format!("no count of accepted connections: {text:?}"))
}

/// The lines of the way in for one `inspect batch` of the account with this uid.
pub fn batch_lines(uid: &str) -> [String; 2] {
    [
        format!("call check uid={uid} inspect batch"),
        format!("exit check uid={uid} 0"),
    ]
}

/// The lines of the way in that the journal got after its first `skip` ones. systemd's own lines on
/// the start and the end of the instance are left out.
pub fn new_calls(journal: &[u8], skip: usize) -> Vec<String> {
    String::from_utf8_lossy(journal)
        .lines()
        .filter(|l| {
            ["call ", "exit ", "refused "]
                .iter()
                .any(|p| l.starts_with(p))
        })
        .skip(skip)
        .map(str::to_string)
        .collect()
}

/// One check run of a machine makes exactly one call.
pub fn one_call(calls: u64) -> Result<(), String> {
    if calls != 1 {
        return Err(format!(
            "one check run made {calls} connections to {CHECK_SOCKET}, not 1"
        ));
    }
    Ok(())
}

/// Whether the journal has the lines of the one call, `want`, and no other new line. `false` means that a line can still
/// come, because the `exit` line can be later than the answer. After [`JOURNAL_WAIT`], a missing line is an error.
pub fn call_is_logged(
    got: &[String],
    want: &[String; 2],
    waited: Duration,
) -> Result<bool, String> {
    if got == want {
        return Ok(true);
    }
    if got.len() >= want.len() || waited >= JOURNAL_WAIT {
        return Err(format!("the journal of the call is {got:?}, not {want:?}"));
    }
    Ok(false)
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

/// The timed check of `fix-closes`: the run took at most [`TIME_LIMIT`], made one call and checked everything: each of
/// `checks` has a line that is not `check_failed`. A target that the gate stopped would pass as
/// fast otherwise.
pub fn time(
    out: &Value,
    machine: &str,
    checks: &BTreeSet<String>,
    elapsed: Duration,
    calls: u64,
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
    one_call(calls).map_err(|e| format!("{machine}: {e}"))
}

/// Which check of `fix-closes` is the timed one: the first one on [`DEBIAN_PLANTED`], when the run has that machine.
pub struct ToTime(pub bool);

impl ToTime {
    /// Whether the next check, on this machine, is the timed one.
    pub fn takes(&mut self, machine: &str) -> bool {
        let takes = self.0 && machine == DEBIAN_PLANTED;
        self.0 &= !takes;
        takes
    }

    /// The end of the case: an error when a check had to be timed and none was.
    pub fn is_over(&self) -> Result<(), String> {
        if self.0 {
            return Err(format!(
                "no planted machine is {DEBIAN_PLANTED}, so no check was timed"
            ));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub mod linux {
    //! The cases of the default machines on the range.

    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    use checks::Library;
    use serde_json::Value;

    use super::{
        CHECK_SOCKET, accepted, batch_lines, call_is_logged, compare, file_of, new_calls, on_each,
        parse, states_of, strict_checks, with_calls, write,
    };
    use crate::agent::Agent;
    use crate::inspect::DEBIAN_PLANTED;
    use crate::linux::admin_socket;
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
    /// `checks-library/expected/<distribution>.toml`, and the check run makes one call of the helper
    /// ([`BeforeCall`]). The error names every machine that differs.
    pub async fn default_expected(ctx: &mut Ctx) -> Result<Outcome, String> {
        let machines = default_gateway(ctx, "default-expected")?;
        let ctx = &*ctx;
        on_each(&machines, async |distribution, machine| {
            let file = file_of(distribution);
            let path = ctx.places.tree.join(&file);
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            let want = parse(&text).map_err(|e| format!("{file}: {e}"))?;
            let before = BeforeCall::read(ctx, machine).await;
            let compared = compare(&file, &want, &check_states(ctx, machine)?);
            let calls = async |before: BeforeCall| before.made_one_call(machine).await;
            with_calls(before, compared, calls).await
        })
        .await?;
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

    /// The output of a program that must exit 0, through the admin channel.
    async fn root(
        agent: &mut Agent,
        machine: &str,
        path: &str,
        args: &[&str],
    ) -> Result<Vec<u8>, String> {
        let out = agent.exec(path, args).await?;
        if out.exit != 0 {
            return Err(format!(
                "{machine}: {path} exited {}: {}",
                out.exit,
                crate::tools::head(&out.stderr, 300)
            ));
        }
        Ok(out.stdout)
    }

    /// The connections that [`CHECK_SOCKET`] of the machine has accepted.
    async fn connections(agent: &mut Agent, machine: &str) -> Result<u64, String> {
        let args = ["show", "-p", "NAccepted", CHECK_SOCKET];
        accepted(&root(agent, machine, "/usr/bin/systemctl", &args).await?)
            .map_err(|e| format!("{machine}: {e}"))
    }

    /// The journal of the instances behind [`CHECK_SOCKET`]. Before the first call, `journalctl` knows
    /// no such unit and exits 1 with no line, so its exit code says nothing here.
    async fn journal(agent: &mut Agent, machine: &str) -> Result<Vec<u8>, String> {
        let args = ["-q", "-o", "cat", "-u", "seawall-check@*"];
        agent
            .exec("/usr/bin/journalctl", &args)
            .await
            .map(|out| out.stdout)
            .map_err(|e| format!("{machine}: {e}"))
    }

    /// Runs `run`, a check of the machine, and counts the connections that it made. systemd counts a
    /// connection before the call gets its answer, so the count is whole when the run ends.
    async fn count_calls<T>(
        agent: &mut Agent,
        machine: &str,
        run: impl FnOnce() -> Result<T, String>,
    ) -> Result<(T, u64), String> {
        let before = connections(agent, machine).await?;
        let result = run()?;
        let after = connections(agent, machine).await?;
        Ok((result, after.saturating_sub(before)))
    }

    /// The admin channel of the machine.
    async fn agent_of(ctx: &Ctx, machine: &str) -> Result<Agent, String> {
        Agent::connect(&admin_socket(&ctx.run, machine)?, machine).await
    }

    /// What a default machine says before the check run of `default-expected`.
    struct BeforeCall {
        agent: Agent,
        /// The two lines that the call must write.
        want: [String; 2],
        /// The number of the lines that the journal already has.
        old: usize,
        connections: u64,
    }

    impl BeforeCall {
        async fn read(ctx: &Ctx, machine: &str) -> Result<BeforeCall, String> {
            let mut agent = agent_of(ctx, machine).await?;
            let uid = root(&mut agent, machine, "/usr/bin/id", &["-u", "seawall-read"]).await?;
            let want = batch_lines(String::from_utf8_lossy(&uid).trim_end());
            let old = new_calls(&journal(&mut agent, machine).await?, 0).len();
            let connections = connections(&mut agent, machine).await?;
            Ok(BeforeCall {
                agent,
                want,
                old,
                connections,
            })
        }

        /// The check run since [`BeforeCall::read`] made exactly one connection to [`CHECK_SOCKET`]. Its
        /// instance wrote one `call` line with the uid of `seawall-read` and the words, and one `exit`
        /// line. The `exit` line can come after the answer, so the journal is read until both are there.
        async fn made_one_call(mut self, machine: &str) -> Result<(), String> {
            let after = connections(&mut self.agent, machine).await?;
            super::one_call(after.saturating_sub(self.connections))?;
            let start = Instant::now();
            loop {
                let got = new_calls(&journal(&mut self.agent, machine).await?, self.old);
                if call_is_logged(&got, &self.want, start.elapsed())? {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }

    /// The timed check of `fix-closes`: a run of the profile `strict` on [`DEBIAN_PLANTED`] takes at
    /// most [`TIME_LIMIT`](super::TIME_LIMIT) and makes one connection to [`CHECK_SOCKET`]. The time is that
    /// of the whole command, which asks for the end of the run every 2 seconds, so the measure is
    /// never too low. The gateway of the case must run. Returns the JSON of the check.
    pub async fn timed_check(ctx: &Ctx) -> Result<Value, String> {
        let library = Library::built_in().map_err(|e| format!("the library: {e:?}"))?;
        let checks = strict_checks(&library, Distribution::Debian13);
        let run = || {
            let start = Instant::now();
            let out = check_machine(ctx, DEBIAN_PLANTED, &["--profile", "strict"])?;
            Ok((out, start.elapsed()))
        };
        let mut agent = agent_of(ctx, DEBIAN_PLANTED).await?;
        let ((out, elapsed), calls) = count_calls(&mut agent, DEBIAN_PLANTED, run).await?;
        println!(
            "range-test: fix-closes: the strict run of {DEBIAN_PLANTED} took {:.1} seconds, with {calls} calls",
            elapsed.as_secs_f64()
        );
        super::time(&out, DEBIAN_PLANTED, &checks, elapsed, calls)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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

    #[tokio::test]
    async fn every_machine_that_differs_is_named() {
        let machines = [
            (Distribution::Debian13, "debian-default".to_string()),
            (Distribution::Debian12, "debian12-default".to_string()),
            (Distribution::Ubuntu2404, "ubuntu-default".to_string()),
        ];
        let got = on_each(&machines, async |distribution, _| match distribution {
            Distribution::Debian12 => Ok(()),
            other => Err(format!("a: clean in {}, finding in the run", other.flag())),
        })
        .await;
        assert_eq!(
            got.unwrap_err(),
            "debian-default: a: clean in debian-13, finding in the run\nubuntu-default: a: clean in ubuntu-24.04, finding in the run"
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
    fn the_count_of_accepted_connections() {
        assert_eq!(accepted(b"NAccepted=0\n"), Ok(0));
        assert_eq!(accepted(b"NAccepted=317\n"), Ok(317));
        // systemctl prints nothing for a property or a unit type that it does not know.
        for bad in [
            &b""[..],
            b"\n",
            b"NAccepted=\n",
            b"NAccepted=-1\n",
            b"NAccepted=+1\n",
            b"NAccepted=1 2\n",
            b"NAccepted=1\nNAccepted=2\n",
            b"NConnections=1\n",
            b"NAccepted=99999999999999999999\n",
        ] {
            assert!(accepted(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn the_new_lines_of_the_way_in() {
        let journal = b"Started seawall-check@0-1-997.service.\ncall check uid=997 inspect pending\nexit check uid=997 0\nseawall-check@0-1-997.service: Deactivated successfully.\ncall check uid=997 inspect batch\nexit check uid=997 0\nrefused check uid=0 the request is cut\n";
        let new = new_calls(journal, 2);
        assert_eq!(new[..2], batch_lines("997"));
        assert_eq!(new[2..], ["refused check uid=0 the request is cut"]);
        assert_eq!(new_calls(journal, 0).len(), 5);
        assert!(new_calls(b"", 0).is_empty());
    }

    /// Faults: a check run that made no call or two passes, and so does one whose journal lacks a line, has a line too
    /// many or names another account, other words or another exit code.
    #[test]
    fn one_check_run_is_one_logged_call() {
        assert_eq!(one_call(1), Ok(()));
        for calls in [0, 2] {
            let error = one_call(calls).unwrap_err();
            assert!(
                error.contains(&format!("made {calls} connections")),
                "{error}"
            );
        }
        let want = batch_lines("997");
        let [call, exit] = want.clone();
        let (early, late) = (Duration::ZERO, JOURNAL_WAIT);
        for waited in [early, late] {
            assert_eq!(call_is_logged(&want, &want, waited), Ok(true));
        }
        for short in [
            vec![],
            vec![call.clone()],
            vec!["refused check uid=0 x".to_string()],
        ] {
            assert_eq!(call_is_logged(&short, &want, early), Ok(false), "{short:?}");
            assert!(call_is_logged(&short, &want, late).is_err(), "{short:?}");
        }
        for wrong in [
            vec![exit.clone(), call.clone()],
            vec![call.clone(), call.clone()],
            vec![call.clone(), exit.clone(), call.clone()],
            vec![call.clone(), "exit check uid=997 4".to_string()],
            vec![
                "call check uid=997 inspect pending".to_string(),
                exit.clone(),
            ],
            batch_lines("0").to_vec(),
        ] {
            let error = call_is_logged(&wrong, &want, early).unwrap_err();
            assert!(error.contains("the journal of the call is"), "{error}");
        }
    }

    /// Fault: the first of two errors hides the second, or an error of one side passes.
    #[test]
    fn two_errors_are_both_named() {
        let error = |e: &str| Err(e.to_string());
        assert_eq!(both(Ok(()), Ok(()), "; "), Ok(()));
        assert_eq!(both(error("a"), Ok(()), "; "), error("a"));
        assert_eq!(both(Ok(()), error("b"), "; "), error("b"));
        assert_eq!(both(error("a"), error("b"), "; "), error("a; b"));
    }

    /// Faults: `default-expected` passes although the calls are wrong or the admin channel failed, or one of these errors
    /// hides a state that differs.
    #[tokio::test]
    async fn an_error_of_the_calls_fails_the_check_run() {
        let error = |e: &str| Err(e.to_string());
        for (before, compared, calls, want) in [
            (Ok(1), Ok(()), Ok(()), Ok(())),
            (Ok(1), Ok(()), error("calls"), error("calls")),
            (Ok(1), error("state"), Ok(()), error("state")),
            (Ok(1), error("state"), error("calls"), error("state; calls")),
            (Err("agent".to_string()), Ok(()), Ok(()), error("agent")),
            (
                Err("agent".to_string()),
                error("state"),
                Ok(()),
                error("state; agent"),
            ),
        ] {
            let got = with_calls(before, compared, async |before| {
                assert_eq!(before, 1);
                calls
            });
            assert_eq!(got.await, want);
        }
    }

    /// Faults: `fix-closes` times no check, or more than one, and passes.
    #[test]
    fn one_check_of_the_machine_is_timed() {
        let mut to_time = ToTime(true);
        assert!(!to_time.takes("ubuntu-planted"));
        assert!(
            to_time
                .is_over()
                .unwrap_err()
                .contains("no check was timed")
        );
        assert!(to_time.takes(DEBIAN_PLANTED));
        assert!(!to_time.takes(DEBIAN_PLANTED));
        assert_eq!(to_time.is_over(), Ok(()));
        // A run without Debian 13.
        let mut to_time = ToTime(false);
        assert!(!to_time.takes(DEBIAN_PLANTED));
        assert_eq!(to_time.is_over(), Ok(()));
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
        let good = out(all("finding"));
        let limit = Duration::from_secs(120);
        let over = limit + Duration::from_millis(1);
        assert_eq!(time(&good, machine, &checks, limit, 1), Ok(()));
        let error = |out: &Value, elapsed: Duration, count: u64| {
            time(out, machine, &checks, elapsed, count).unwrap_err()
        };
        assert!(error(&good, over, 1).contains("more than 120"));
        assert!(error(&good, limit, 0).contains("made 0 connections"));
        assert!(error(&good, limit, 2).contains("made 2 connections"));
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
        assert!(time(&good, machine, &BTreeSet::new(), fast, 1).is_err());
    }

    /// The committed expected file of each distribution is what `--bless-expected` writes for its
    /// states, and names every check that runs on the release.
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
            let ids: BTreeSet<String> = states.into_keys().collect();
            assert_eq!(
                ids,
                crate::inspect::checks_on(distribution).unwrap(),
                "{path}"
            );
        }
    }
}
