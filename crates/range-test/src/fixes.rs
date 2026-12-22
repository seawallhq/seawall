//! The fix cases: `check`, `fix-closes`, `reverse`, `health-fails` and `guard-reverse`. They plan,
//! approve and reverse the fixes of the three checks of [`REVERSIBLE`] on the planted machines, through
//! the gateway and the executor of the tree, and read each fact as `seawall-read` over SSH, as the
//! tool sees it. The assertions on the JSON and the guard plan blocks are portable, with unit
//! tests. The cases are Linux only, as the range is.

use protocol::plan_block::PlanBlock;
use protocol::steps::StepType;
use serde_json::Value;

/// A reversible check: its id, the `inspect` command of its fact, and the argument of its
/// finding for `fix plan`, if any.
pub struct Reversible {
    pub check: &'static str,
    pub fact: &'static str,
    pub argument: Option<&'static str>,
}

/// The three reversible checks whose step the helper performs, in the order that the cases fix
/// them. A reversible check whose step is not performed yet gets no plan, so no case fixes it.
pub const REVERSIBLE: [Reversible; 3] = [
    Reversible {
        check: "ssh-password-login",
        fact: "inspect ssh_password_login",
        argument: None,
    },
    Reversible {
        check: "default-account-unlocked",
        fact: "inspect account_state guest",
        argument: Some("guest"),
    },
    Reversible {
        check: "management-port-public",
        fact: "inspect listening 8080",
        argument: Some("8080"),
    },
];

/// The checks whose steps can cut the tool off, which `guard-reverse` applies with a guard delay.
pub const GUARDED: [&str; 2] = ["ssh-password-login", "management-port-public"];

/// The fact command of a reversible check.
pub fn fact_of(check: &str) -> &'static str {
    REVERSIBLE
        .iter()
        .find(|r| r.check == check)
        .map_or("inspect pending", |r| r.fact)
}

fn short(out: &Value) -> String {
    out.to_string().chars().take(2000).collect()
}

/// The state of the one line of the target and check.
pub fn line_state(out: &Value, target: &str, check: &str) -> Result<String, String> {
    let lines = crate::inspect::lines(out)?;
    let found: Vec<&Value> = lines
        .iter()
        .filter(|l| {
            l.get("target").and_then(Value::as_str) == Some(target)
                && l.get("check").and_then(Value::as_str) == Some(check)
        })
        .collect();
    let [line] = found.as_slice() else {
        return Err(format!("not one line for {target} {check}: {}", short(out)));
    };
    Ok(line
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string())
}

/// The plan id of a `fix plan` response for the check.
pub fn plan_id_of(out: &Value, check: &str) -> Result<String, String> {
    crate::inspect::has_fingerprint(out)?;
    if out.get("ok") != Some(&Value::Bool(true)) {
        return Err(format!("fix plan is not ok: {}", short(out)));
    }
    let plan = out.get("plan").cloned().unwrap_or(Value::Null);
    let got = plan.get("check").and_then(Value::as_str);
    if got != Some(check) {
        return Err(format!("the plan is for {got:?}, not {check}"));
    }
    plan.get("plan_id")
        .and_then(Value::as_str)
        .filter(|id| protocol::args::valid_plan_id(id))
        .map(str::to_string)
        .ok_or_else(|| format!("no plan id: {}", short(out)))
}

/// The plan state of a `fix approve` or `fix reverse` response.
pub fn ended(out: &Value, plan_id: &str, state: &str) -> Result<(), String> {
    crate::inspect::has_fingerprint(out)?;
    let got = out.get("plan_id").and_then(Value::as_str);
    if got != Some(plan_id) {
        return Err(format!("the response is for plan {got:?}, not {plan_id}"));
    }
    let got = out.get("state").and_then(Value::as_str);
    if got != Some(state) {
        return Err(format!(
            "plan {plan_id} ended {got:?}, not {state}: {}",
            short(out)
        ));
    }
    Ok(())
}

/// The one `ssh_reconnect` health line failed with `timeout`.
pub fn health_timeout(out: &Value) -> Result<(), String> {
    let health: Vec<&Value> = out
        .get("health")
        .and_then(Value::as_array)
        .map(|h| {
            h.iter()
                .filter(|l| l.get("health").and_then(Value::as_str) == Some("ssh_reconnect"))
                .collect()
        })
        .unwrap_or_default();
    let [line] = health.as_slice() else {
        return Err(format!(
            "not one ssh_reconnect line: {}",
            out.get("health").unwrap_or(&Value::Null)
        ));
    };
    if line.get("passed") != Some(&Value::Bool(false)) {
        return Err(format!("ssh_reconnect passed: {line}"));
    }
    let reason = line.get("reason").and_then(Value::as_str);
    if reason != Some("timeout") {
        return Err(format!("ssh_reconnect failed with {reason:?}, not timeout"));
    }
    Ok(())
}

/// Whether the output of `inspect pending` lists the plan id on a line of its own.
pub fn lists(pending: &[u8], plan_id: &str) -> bool {
    pending
        .split(|&c| c == b'\n')
        .any(|line| line == plan_id.as_bytes())
}

/// The guard delay of `guard-reverse`, in seconds.
pub const GUARD_DELAY: u64 = 30;

/// The address list of the guarded firewall step.
pub const GUARD_ADDRESSES: &str = "10.0.0.0/8";

/// The two blocks of `guard-reverse` for the machine: `ssh_disable_password_login` and
/// `firewall_restrict_port 8080 10.0.0.0/8`, each with the guard delay [`GUARD_DELAY`], the
/// fingerprint of the machine's host key, a plan id and a nonce of its own.
pub fn guard_blocks(
    machine: &str,
    host_key: &str,
    ssh_id: &str,
    fw_id: &str,
    not_after: u64,
) -> [PlanBlock; 2] {
    let block = |plan_id: &str, step: StepType, args: &[&str]| PlanBlock {
        target: machine.to_string(),
        host_key: host_key.to_string(),
        plan_id: plan_id.to_string(),
        step,
        args: args.iter().map(|a| a.to_string()).collect(),
        guard: Some(GUARD_DELAY),
        not_after,
        nonce: crate::random_hex(16),
    };
    [
        block(ssh_id, StepType::SshDisablePasswordLogin, &[]),
        block(
            fw_id,
            StepType::FirewallRestrictPort,
            &["8080", GUARD_ADDRESSES],
        ),
    ]
}

/// The `apply` command of a block: the step, its words, the plan id and the guard delay.
pub fn apply_words(block: &PlanBlock) -> String {
    let mut words = vec!["apply".to_string(), block.step.name().to_string()];
    words.extend(block.args.iter().cloned());
    words.push(block.plan_id.clone());
    if let Some(guard) = block.guard {
        words.push(guard.to_string());
    }
    words.join(" ")
}

/// The bytes of a fact without its last line feed, for a message.
pub fn shown(fact: &[u8]) -> String {
    let text = String::from_utf8_lossy(fact);
    text.strip_suffix('\n').unwrap_or(&text).to_string()
}

#[cfg(target_os = "linux")]
pub mod linux {
    //! The fix cases on the range.

    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use russh::keys::PrivateKey;

    use super::{
        GUARDED, REVERSIBLE, apply_words, ended, fact_of, guard_blocks, health_timeout, line_state,
        lists, plan_id_of, shown,
    };
    use crate::linux::{Session, inspect, load_key, read_scope};
    use crate::tools::{Ctx, GatewaySpec, Outcome, Record, Role};
    use crate::{Account, Target, host_key_fingerprint, plan_id, signed_input};

    /// How long the targets have to reverse the guarded plans by themselves.
    const GUARD_DEADLINE: Duration = Duration::from_secs(120);

    /// The pause between two reads of `pending` while the guard runs.
    const GUARD_POLL: Duration = Duration::from_secs(5);

    /// How long a guarded block stays valid.
    const VALID_FOR: u64 = 3600;

    /// The planted machines of the chosen distributions, each with its address.
    fn planted(ctx: &Ctx) -> Vec<(String, String)> {
        ctx.of(&[Role::Planted])
            .iter()
            .map(|m| (m.name.clone(), m.address.clone().unwrap_or_default()))
            .collect()
    }

    /// The gateway of the fix cases. Its scope file holds the planted machines, each with its own
    /// address as its host, so that the health check `tcp_connect` reaches its port 8080.
    fn fix_spec(ctx: &Ctx, gateway: &'static str) -> Result<GatewaySpec, String> {
        let machines = planted(ctx);
        let picks: Vec<(&str, &str)> = machines
            .iter()
            .map(|(n, a)| (n.as_str(), a.as_str()))
            .collect();
        let scope: PathBuf = ctx.write_scope("fixes", &picks)?;
        Ok(GatewaySpec {
            gateway,
            scope,
            record: Record::Fixes,
        })
    }

    /// The targets of the run's scope file, through the forwards on 127.0.0.1, and the read key.
    struct Reader {
        targets: Vec<Target>,
        key: Arc<PrivateKey>,
    }

    impl Reader {
        fn new(ctx: &Ctx) -> Result<Reader, String> {
            Ok(Reader {
                targets: read_scope(&ctx.run)?,
                key: load_key(&ctx.run, Account::Read)?,
            })
        }

        fn target(&self, name: &str) -> Result<&Target, String> {
            self.targets
                .iter()
                .find(|t| t.name == name)
                .ok_or_else(|| format!("the run's scope.toml has no target {name}"))
        }

        /// The fact of the check on the machine, read as `seawall-read`.
        async fn fact(&self, machine: &str, check: &str) -> Result<Vec<u8>, String> {
            inspect(self.target(machine)?, Arc::clone(&self.key), fact_of(check)).await
        }

        async fn pending(&self, machine: &str) -> Result<Vec<u8>, String> {
            inspect(
                self.target(machine)?,
                Arc::clone(&self.key),
                "inspect pending",
            )
            .await
        }

        /// Fails when `pending` on the machine lists the plan id.
        async fn not_pending(&self, machine: &str, plan_id: &str) -> Result<(), String> {
            if lists(&self.pending(machine).await?, plan_id) {
                return Err(format!("pending on {machine} still lists {plan_id}"));
            }
            Ok(())
        }
    }

    /// `fix plan` of the finding of the check on the machine: its plan id.
    fn plan(ctx: &Ctx, machine: &str, check: &str) -> Result<String, String> {
        let argument = REVERSIBLE
            .iter()
            .find(|r| r.check == check)
            .and_then(|r| r.argument);
        let mut args = vec!["fix", "plan", machine, check];
        args.extend(argument);
        let out = ctx.seawall(&args)?;
        out.expect_exit(&[0])?;
        plan_id_of(&out.json, check)
    }

    /// `fix approve` of the plan, signed with the range's approver key.
    fn approve(ctx: &Ctx, plan_id: &str, exit: i32) -> Result<serde_json::Value, String> {
        let key = ctx.path("approver_ed25519");
        let key = key.to_string_lossy();
        let out = ctx.seawall(&["fix", "approve", plan_id, "--key", &key])?;
        out.expect_exit(&[exit])?;
        Ok(out.json)
    }

    /// `check`: `seawall check` of the planted machines gives `finding` for each reversible check.
    pub fn check(ctx: &mut Ctx) -> Result<Outcome, String> {
        let spec = fix_spec(ctx, "gateway-main")?;
        ctx.gateway(spec)?;
        let out = ctx.seawall(&["check"])?;
        out.expect_exit(&[1])?;
        crate::inspect::has_fingerprint(&out.json)?;
        for (machine, _) in planted(ctx) {
            for r in &REVERSIBLE {
                let state = line_state(&out.json, &machine, r.check)?;
                if state != "finding" {
                    return Err(format!("{machine} {} is {state}, not finding", r.check));
                }
            }
        }
        Ok(Outcome::Done)
    }

    /// `fix-closes`: for each reversible check and planted machine, `fix plan` and `fix approve`
    /// end `applied`, and `seawall check --target` gives `clean` for that check. The plans stay
    /// applied for `reverse`.
    pub async fn fix_closes(ctx: &mut Ctx) -> Result<Outcome, String> {
        let spec = fix_spec(ctx, "gateway-main")?;
        ctx.gateway(spec)?;
        let reader = Reader::new(ctx)?;
        for (machine, _) in planted(ctx) {
            for r in &REVERSIBLE {
                let prior = reader.fact(&machine, r.check).await?;
                let plan_id = plan(ctx, &machine, r.check)?;
                let out = approve(ctx, &plan_id, 0)?;
                ended(&out, &plan_id, "applied")?;
                ctx.applied
                    .insert((machine.clone(), r.check.to_string()), (plan_id, prior));
                // The other checks can still give findings, so the check exits 0 or 1.
                let out = ctx.seawall(&["check", "--target", &machine])?;
                out.expect_exit(&[0, 1])?;
                let state = line_state(&out.json, &machine, r.check)?;
                if state != "clean" {
                    return Err(format!(
                        "{machine} {} is {state} after its fix, not clean",
                        r.check
                    ));
                }
            }
        }
        Ok(Outcome::Done)
    }

    /// `reverse`: `fix reverse` of each plan of `fix-closes` ends `reversed`, the fact equals its
    /// value before the plan, and `pending` does not list the plan id.
    pub async fn reverse(ctx: &mut Ctx) -> Result<Outcome, String> {
        let spec = fix_spec(ctx, "gateway-main")?;
        ctx.gateway(spec)?;
        let reader = Reader::new(ctx)?;
        for (machine, _) in planted(ctx) {
            for r in &REVERSIBLE {
                let key = (machine.clone(), r.check.to_string());
                let Some((plan_id, prior)) = ctx.applied.get(&key).cloned() else {
                    return Err(format!(
                        "fix-closes applied no plan of {machine} {}",
                        r.check
                    ));
                };
                let out = ctx.seawall(&["fix", "reverse", &plan_id])?;
                out.expect_exit(&[0])?;
                ended(&out.json, &plan_id, "reversed")?;
                ctx.applied.remove(&key);
                let now = reader.fact(&machine, r.check).await?;
                if now != prior {
                    return Err(format!(
                        "{machine} {} is {:?} after the reverse, not {:?}",
                        fact_of(r.check),
                        shown(&now),
                        shown(&prior)
                    ));
                }
                reader.not_pending(&machine, &plan_id).await?;
            }
        }
        Ok(Outcome::Done)
    }

    /// `health-fails`: with the gateway whose `ssh_reconnect` limit is 1 millisecond, `fix approve`
    /// of each reversible check on each planted machine exits 1 and ends `reversed` after
    /// `ssh_reconnect` failed with `timeout`. The fact equals its value before, and `pending` does
    /// not list the plan id.
    pub async fn health_fails(ctx: &mut Ctx) -> Result<Outcome, String> {
        let spec = fix_spec(ctx, "gateway-ssh-health")?;
        ctx.gateway(spec)?;
        let reader = Reader::new(ctx)?;
        for (machine, _) in planted(ctx) {
            for r in &REVERSIBLE {
                let before = reader.fact(&machine, r.check).await?;
                let plan_id = plan(ctx, &machine, r.check)?;
                let out = approve(ctx, &plan_id, 1)?;
                ended(&out, &plan_id, "reversed")?;
                health_timeout(&out)?;
                let now = reader.fact(&machine, r.check).await?;
                if now != before {
                    return Err(format!(
                        "{machine} {} is {:?} after the failed health check, not {:?}",
                        fact_of(r.check),
                        shown(&now),
                        shown(&before)
                    ));
                }
                reader.not_pending(&machine, &plan_id).await?;
            }
        }
        ctx.stop();
        Ok(Outcome::Done)
    }

    fn now() -> Result<u64, String> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|e| format!("the clock is before 1970: {e}"))
    }

    /// `guard-reverse`: on each planted machine, `ssh_disable_password_login` and
    /// `firewall_restrict_port 8080 10.0.0.0/8`, signed with the range's approver key and applied
    /// as `seawall-write` with a guard delay of 30 seconds and no confirm, each change their fact,
    /// and within 120 seconds the machine reverses both by itself. The record holds no line of
    /// this case.
    pub async fn guard_reverse(ctx: &mut Ctx) -> Result<Outcome, String> {
        let reader = Reader::new(ctx)?;
        let write_key = load_key(&ctx.run, Account::Write)?;
        let path = ctx.path("approver_ed25519");
        let approver = russh::keys::load_secret_key(&path, None)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let ssh_id = plan_id("guard-ssh");
        let fw_id = plan_id("guard-fw");
        let machines = planted(ctx);
        let mut prior = Vec::new();
        for (machine, _) in &machines {
            let mut facts = Vec::new();
            for check in GUARDED {
                facts.push(reader.fact(machine, check).await?);
            }
            let target = reader.target(machine)?;
            let fingerprint = host_key_fingerprint(&target.host_key);
            let blocks = guard_blocks(machine, &fingerprint, &ssh_id, &fw_id, now()? + VALID_FOR);
            let mut session =
                Session::connect(target, Account::Write, Arc::clone(&write_key)).await?;
            let mut result = Ok(());
            for block in &blocks {
                let command = apply_words(block);
                let input = signed_input(block, &approver)?;
                result = match session.call(&command, Some(&input)).await {
                    Ok(out) if out.exit == Some(0) => Ok(()),
                    Ok(out) => Err(format!(
                        "{machine}: {command:?} exited {:?}: {}",
                        out.exit,
                        crate::tools::head(&out.stderr, 300)
                    )),
                    Err(e) => Err(e),
                };
                if result.is_err() {
                    break;
                }
            }
            session.disconnect().await;
            result?;
            for (check, before) in GUARDED.iter().zip(&facts) {
                let now = reader.fact(machine, check).await?;
                if &now == before {
                    return Err(format!(
                        "{machine} {} is still {:?} after the apply",
                        fact_of(check),
                        shown(&now)
                    ));
                }
            }
            prior.push(facts);
        }
        let start = Instant::now();
        for ((machine, _), facts) in machines.iter().zip(&prior) {
            loop {
                let pending = reader.pending(machine).await;
                let listed = match &pending {
                    Ok(p) => lists(p, &ssh_id) || lists(p, &fw_id),
                    Err(_) => true,
                };
                if !listed {
                    break;
                }
                if start.elapsed() >= GUARD_DEADLINE {
                    let seen = match pending {
                        Ok(p) => shown(&p),
                        Err(e) => format!("no answer: {e}"),
                    };
                    return Err(format!(
                        "pending on {machine} still lists a guard plan {} seconds after the apply: {seen}",
                        GUARD_DEADLINE.as_secs()
                    ));
                }
                tokio::time::sleep(GUARD_POLL).await;
            }
            for (check, before) in GUARDED.iter().zip(facts) {
                let now = reader.fact(machine, check).await?;
                if &now != before {
                    return Err(format!(
                        "{machine} {} is {:?} after the guard reverse, not {:?}",
                        fact_of(check),
                        shown(&now),
                        shown(before)
                    ));
                }
            }
        }
        Ok(Outcome::Done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use checks::Library;
    use checks::plants::Plants;
    use serde_json::json;
    use std::collections::BTreeSet;

    const FP: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn the_state_of_a_line() {
        let out = json!({"lines": [
            {"target": "a", "check": "ssh-password-login", "state": "finding"},
            {"target": "b", "check": "ssh-password-login", "state": "clean"},
        ]});
        assert_eq!(
            line_state(&out, "a", "ssh-password-login").unwrap(),
            "finding"
        );
        assert_eq!(
            line_state(&out, "b", "ssh-password-login").unwrap(),
            "clean"
        );
        assert!(line_state(&out, "c", "ssh-password-login").is_err());
        let two = json!({"lines": [
            {"target": "a", "check": "x", "state": "finding"},
            {"target": "a", "check": "x", "state": "clean"},
        ]});
        assert!(line_state(&two, "a", "x").is_err());
        assert!(line_state(&json!({}), "a", "x").is_err());
    }

    #[test]
    fn a_plan_id() {
        let out = json!({"ok": true, "plan": {"check": "management-port-public", "plan_id": "p-1"}, "fingerprint": FP});
        assert_eq!(plan_id_of(&out, "management-port-public").unwrap(), "p-1");
        assert!(plan_id_of(&out, "ssh-password-login").is_err());
        let mut bad = out.clone();
        bad["plan"]["plan_id"] = json!("1-p");
        assert!(plan_id_of(&bad, "management-port-public").is_err());
        let mut bad = out.clone();
        bad["ok"] = json!(false);
        assert!(plan_id_of(&bad, "management-port-public").is_err());
        let mut bad = out.clone();
        bad.as_object_mut().unwrap().remove("fingerprint");
        assert!(plan_id_of(&bad, "management-port-public").is_err());
    }

    #[test]
    fn an_ended_plan() {
        let out = json!({"plan_id": "p-1", "state": "applied", "fingerprint": FP});
        assert!(ended(&out, "p-1", "applied").is_ok());
        assert!(ended(&out, "p-1", "reversed").is_err());
        assert!(ended(&out, "p-2", "applied").is_err());
        assert!(
            ended(
                &json!({"plan_id": "p-1", "state": "applied"}),
                "p-1",
                "applied"
            )
            .is_err()
        );
    }

    #[test]
    fn a_health_timeout() {
        let line = |health: &str, passed: bool, reason: &str| json!({"health": health, "passed": passed, "reason": reason});
        let ok = json!({"health": [line("tcp_connect", true, ""), line("ssh_reconnect", false, "timeout")]});
        assert!(health_timeout(&ok).is_ok());
        assert!(
            health_timeout(&json!({"health": [line("ssh_reconnect", true, "timeout")]})).is_err()
        );
        assert!(
            health_timeout(&json!({"health": [line("ssh_reconnect", false, "refused")]})).is_err()
        );
        assert!(
            health_timeout(&json!({"health": [line("tcp_connect", false, "timeout")]})).is_err()
        );
        let two = json!({"health": [line("ssh_reconnect", false, "timeout"), line("ssh_reconnect", false, "timeout")]});
        assert!(health_timeout(&two).is_err());
        assert!(health_timeout(&json!({})).is_err());
    }

    #[test]
    fn the_pending_list() {
        assert!(lists(b"guard-ssh-1\nguard-fw-1\n", "guard-fw-1"));
        assert!(!lists(b"none\n", "guard-fw-1"));
        assert!(!lists(b"guard-fw-12\n", "guard-fw-1"));
        assert!(!lists(b"", "guard-fw-1"));
    }

    #[test]
    fn the_guard_blocks() {
        let host_key = format!("SHA256:{}", "A".repeat(43));
        let ssh_id = crate::plan_id("guard-ssh");
        let fw_id = crate::plan_id("guard-fw");
        assert!(ssh_id.starts_with("guard-ssh-") && fw_id.starts_with("guard-fw-"));
        let blocks = guard_blocks("debian-planted", &host_key, &ssh_id, &fw_id, 1_766_136_600);
        for block in &blocks {
            let bytes = block.to_bytes().unwrap();
            assert_eq!(PlanBlock::parse(&bytes).unwrap(), *block);
            assert_eq!(block.guard, Some(30));
            assert_eq!(block.target, "debian-planted");
            assert_eq!(block.host_key, host_key);
            assert_eq!(block.not_after, 1_766_136_600);
            assert!(String::from_utf8(bytes).unwrap().contains("\nguard 30\n"));
        }
        assert_ne!(blocks[0].nonce, blocks[1].nonce);
        assert_eq!(
            apply_words(&blocks[0]),
            format!("apply ssh_disable_password_login {ssh_id} 30")
        );
        assert_eq!(
            apply_words(&blocks[1]),
            format!("apply firewall_restrict_port 8080 10.0.0.0/8 {fw_id} 30")
        );
        let text = String::from_utf8(blocks[0].to_bytes().unwrap()).unwrap();
        assert!(text.contains("\nargs -\n"));
    }

    /// A check whose step the helper starts to perform must join the fix cases.
    #[test]
    fn the_fix_cases_cover_every_planted_check_whose_step_is_performed() {
        let library = Library::built_in().unwrap();
        let text = include_str!("../../../range/plants.toml");
        let plants = Plants::parse(text, &library).unwrap();
        let expected: BTreeSet<&str> = plants
            .plants()
            .iter()
            .filter(|p| p.not_on_range().is_none())
            .map(|p| p.check())
            .filter(|id| library.check(id).unwrap().step_is_performed())
            .collect();
        assert_eq!(BTreeSet::from(REVERSIBLE.map(|r| r.check)), expected);
    }

    #[test]
    fn the_facts() {
        assert_eq!(
            fact_of("default-account-unlocked"),
            "inspect account_state guest"
        );
        for check in GUARDED {
            assert!(REVERSIBLE.iter().any(|r| r.check == check));
        }
        assert_eq!(shown(b"enabled\n"), "enabled");
    }
}
