//! The fix cases: `fix-closes`, `reverse`, `decline`, `health-fails`, `guard-reverse`,
//! `firewall-persist`, `firewall-reads`, the three cases of [`Reloads`], `state-kinds` and `by-hand`.
//! They plan, approve and reverse the fixes of the three checks of [`REVERSIBLE`] on the planted machines, through the gateway and the executor of the tree, and
//! read each fact as `seawall-read` over SSH, as the tool sees it. The assertions on the JSON and
//! the guard plan blocks are portable, with unit tests. The cases are Linux only, as the range is.

use std::path::Path;
use std::task::Poll;
use std::time::Duration;

use protocol::by_hand::{Kind, Part};
use protocol::plan_block::{Finding, PlanBlock};
use protocol::recipe::checksum_of;
use protocol::release::Family;
use protocol::steps::StepType;
use russh::keys::PrivateKey;
use serde_json::Value;

use crate::agent::Exec;
use crate::console::printable;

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

/// Signs the exported block `<folder>/<plan id>.plan` into `<plan id>.plan.sig`, as an approver
/// does on another machine. It signs the bytes of the file, as `ssh-keygen -Y sign` does.
pub fn sign_exported(folder: &Path, plan_id: &str, key: &PrivateKey) -> Result<(), String> {
    let plan = folder.join(format!("{plan_id}.plan"));
    let bytes = std::fs::read(&plan).map_err(|e| format!("cannot read {}: {e}", plan.display()))?;
    let signature = crate::armored(plan_id, crate::file_signature(key, &bytes))?;
    let sig = folder.join(format!("{plan_id}.plan.sig"));
    std::fs::write(&sig, signature).map_err(|e| format!("cannot write {}: {e}", sig.display()))
}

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

/// The `since` of the mark of this declined plan on the line of the target and check.
pub fn not_changed_since(
    out: &Value,
    target: &str,
    check: &str,
    plan_id: &str,
) -> Result<String, String> {
    let line = |l: &&Value| l["target"] == target && l["check"] == check;
    let lines = crate::inspect::lines(out)?;
    let marks = lines
        .iter()
        .find(line)
        .and_then(|l| l["not_changed_by_seawall"].as_array());
    marks
        .into_iter()
        .flatten()
        .find(|mark| mark["plan_id"] == plan_id)
        .and_then(|mark| mark["since"].as_str())
        .map(str::to_string)
        .ok_or_else(|| format!("{target} {check} has no mark of {plan_id}: {}", short(out)))
}

/// Checks that the gateway refused the request with this reason.
pub fn refused_with(answer: &Value, reason: &str) -> Result<(), String> {
    if answer["ok"] == false && answer["error"] == reason {
        return Ok(());
    }
    Err(format!("the answer is not {reason}: {}", short(answer)))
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

/// The plan ids of `guard-reverse`, one for each check of [`REVERSIBLE`], in its order.
pub fn guard_ids() -> [String; 3] {
    ["guard-ssh", "guard-account", "guard-fw"].map(crate::plan_id)
}

/// The block with the checksum of the recipe of its step, words, plan id and guard delay, as the
/// gateway computes it. The step of each range block has a recipe, and the range machines are Debian and
/// Ubuntu.
pub fn with_recipe(block: PlanBlock) -> PlanBlock {
    let recipe = checksum_of(
        block.step,
        &block.args,
        &block.plan_id,
        block.guard,
        Family::Debian,
    );
    PlanBlock {
        recipe: recipe.expect("a step with a recipe"),
        ..block
    }
}

/// The finding that a plan of the reversible check fixes.
fn finding_of(reversible: &Reversible) -> Finding {
    Finding {
        check: reversible.check.to_string(),
        item: reversible.argument.map(str::to_string),
    }
}

/// The three blocks of `guard-reverse` for the machine, in the order of [`REVERSIBLE`]:
/// `ssh_disable_password_login`, `account_lock guest` and `firewall_restrict_port 8080
/// 10.0.0.0/8`, each with the guard delay [`GUARD_DELAY`], the fingerprint of the machine's host
/// key, a plan id and a nonce of its own.
pub fn guard_blocks(
    machine: &str,
    host_key: &str,
    [ssh_id, account_id, fw_id]: &[String; 3],
    not_after: u64,
) -> [PlanBlock; 3] {
    let [ssh, account, firewall] = &REVERSIBLE;
    let block = |plan_id: &str, fixes: &Reversible, step: StepType, args: &[&str]| {
        with_recipe(PlanBlock {
            target: machine.to_string(),
            host_key: host_key.to_string(),
            plan_id: plan_id.to_string(),
            finding: finding_of(fixes),
            step,
            args: args.iter().map(|a| a.to_string()).collect(),
            guard: Some(GUARD_DELAY),
            recipe: String::new(),
            not_after,
            nonce: crate::random_hex(16),
        })
    };
    [
        block(ssh_id, ssh, StepType::SshDisablePasswordLogin, &[]),
        block(account_id, account, StepType::AccountLock, &["guest"]),
        block(
            fw_id,
            firewall,
            StepType::FirewallRestrictPort,
            &["8080", GUARD_ADDRESSES],
        ),
    ]
}

/// The guard delay of `firewall-persist`, in seconds. It outlasts a restart of the machine, so a
/// rule that is gone after the restart was not reversed by the timer.
pub const PERSIST_DELAY: u64 = 600;

/// The block of `firewall-persist`, `firewall-reads` and the cases of [`Reloads`]:
/// `firewall_restrict_port 8080 10.0.0.0/8` with the guard delay [`PERSIST_DELAY`].
pub fn persist_block(machine: &str, host_key: &str, plan_id: &str, not_after: u64) -> PlanBlock {
    with_recipe(PlanBlock {
        target: machine.to_string(),
        host_key: host_key.to_string(),
        plan_id: plan_id.to_string(),
        finding: finding_of(&REVERSIBLE[2]),
        step: StepType::FirewallRestrictPort,
        args: vec!["8080".to_string(), GUARD_ADDRESSES.to_string()],
        guard: Some(PERSIST_DELAY),
        recipe: String::new(),
        not_after,
        nonce: crate::random_hex(16),
    })
}

/// The folder of each kind of fix on a target, in the order of [`guard_blocks`].
pub const KIND_FOLDERS: [&str; 3] = ["ssh", "account", "firewall"];

/// The common lock of the write modes.
pub const LOCK: &str = "/var/lib/seawall-target/.lock";

/// The three blocks of `state-kinds` for the machine: those of [`guard_blocks`] with new plan ids and
/// the guard delay [`PERSIST_DELAY`], which outlasts the case.
pub fn kind_blocks(machine: &str, host_key: &str, not_after: u64) -> [PlanBlock; 3] {
    let ids = ["kind-ssh", "kind-account", "kind-fw"].map(crate::plan_id);
    guard_blocks(machine, host_key, &ids, not_after).map(|block| {
        with_recipe(PlanBlock {
            guard: Some(PERSIST_DELAY),
            ..block
        })
    })
}

/// The three blocks of `by-hand` for the machine: those of [`guard_blocks`] with new plan ids, and
/// with the guard delays that the gateway gives. An account has none.
pub fn by_hand_blocks(machine: &str, host_key: &str, not_after: u64, delay: u64) -> [PlanBlock; 3] {
    let ids = ["hand-ssh", "hand-account", "hand-fw"].map(crate::plan_id);
    guard_blocks(machine, host_key, &ids, not_after).map(|block| {
        with_recipe(PlanBlock {
            guard: (block.step != StepType::AccountLock).then_some(delay),
            ..block
        })
    })
}

/// Whether a printed command answered as the sentences of its part say. The first look finds nothing.
/// The admin channel has no login that `logname` could name. Any other command exits 0 or fails with
/// a word that the part calls right.
pub fn by_hand_answer(part: &Part, command: &str, run: &Exec) -> Result<(), String> {
    let sentences = part.sentences.join(" ");
    let printed = [run.stdout.as_slice(), &run.stderr].concat();
    let printed = String::from_utf8_lossy(&printed);
    let named = |word: &&str| printed.contains(word) && sentences.contains(word);
    let fine = if part.kind == Kind::Look && sentences.contains("It must say \"No such file\"") {
        printed.contains("No such file")
    } else if command.contains("sshd -T") {
        printed.contains("passwordauthentication no")
    } else {
        let words = ["not loaded", "does not exist", "No such file"];
        run.exit == 0 || command == "logname" || words.iter().any(named)
    };
    if fine {
        return Ok(());
    }
    Err(format!(
        "the printed command {command:?} exited {}: {}",
        run.exit,
        crate::tools::head(printed.as_bytes(), 300)
    ))
}

/// The files of the three fixes on a machine. The first word is the path of the rules file. The
/// shadow line has the hash of a password, so only its digest is shown.
pub const BY_HAND_FILES: &str = "\
show() { if [ -e \"$1\" ]; then stat -c '%a %U:%G %F' \"$1\"; cat \"$1\"; else echo none; fi; }
echo 'the drop-in:'; show /etc/ssh/sshd_config.d/00-seawall.conf
echo 'the account:'; getent shadow guest | sha256sum
echo 'the rules file:'; show \"$1\"";

/// Prints what the printed commands left. After the undo, that is nothing.
pub const BY_HAND_LEFT: &str = "\
ls -d /root/seawall-* /etc/seawall-manual /etc/systemd/system/manual-port-* \
/etc/systemd/system/nftables.service.d/manual-port-* 2>/dev/null; exit 0";

/// The tables of `nft list ruleset` in the order of their names. A restart can load them in another
/// order.
pub fn sorted_tables(ruleset: &str) -> String {
    let mut tables: Vec<String> = Vec::new();
    for line in ruleset.lines() {
        if line.starts_with("table ") || tables.is_empty() {
            tables.push(String::new());
        }
        if let Some(table) = tables.last_mut() {
            table.push_str(line);
            table.push('\n');
        }
    }
    tables.sort_unstable();
    tables.concat()
}

/// Each block with the `apply` command of each step of another kind, under the plan id and the guard
/// delay of the block.
pub fn calls_of_another_kind(blocks: &[PlanBlock; 3]) -> Vec<(&PlanBlock, String)> {
    let mut calls = Vec::new();
    for signed in blocks {
        for other in blocks.iter().filter(|b| b.step != signed.step) {
            let call = PlanBlock {
                step: other.step,
                args: other.args.clone(),
                ..signed.clone()
            };
            calls.push((signed, apply_words(&call)));
        }
    }
    calls
}

/// The `apply cancel` command with the words of an `apply` command.
pub fn cancel_of(apply: &str) -> String {
    apply.replacen("apply ", "apply cancel ", 1)
}

/// The paths that three applied plans leave on a target, each with its owner, mode and type as
/// `stat --format='%U:%G %a %F'` prints them. The ids are in the order of [`KIND_FOLDERS`].
pub fn state_paths(ids: &[&str; 3]) -> Vec<(String, &'static str)> {
    const PRIVATE: &str = "root:root 700 directory";
    const OPEN: &str = "root:root 755 directory";
    const FILE: &str = "root:root 600 regular empty file";
    // The kind of the firewall belongs to the account of its fix.
    const FIREWALL: [&str; 3] = [
        "seawall-fix-firewall:seawall-fix-firewall 700 directory",
        "seawall-fix-firewall:seawall-fix-firewall 755 directory",
        "seawall-fix-firewall:seawall-fix-firewall 600 regular empty file",
    ];
    let state = "/var/lib/seawall-target";
    let names = "/var/lib/seawall-pending";
    let mut paths = vec![
        (state.to_string(), PRIVATE),
        (
            LOCK.to_string(),
            "root:seawall-fix-firewall 640 regular empty file",
        ),
        (names.to_string(), OPEN),
    ];
    for (kind, id) in KIND_FOLDERS.iter().zip(ids) {
        let [private, open, file] = match *kind {
            "firewall" => FIREWALL,
            _ => [PRIVATE, OPEN, FILE],
        };
        paths.extend([
            (format!("{state}/{kind}"), private),
            (format!("{state}/{kind}/signed"), private),
            (format!("{state}/{kind}/{id}"), private),
            (format!("{names}/{kind}"), open),
            (format!("{names}/{kind}/{id}"), file),
        ]);
    }
    paths
}

/// Whether the value of `listening` says that no address outside a list reaches the port.
pub fn restricted(fact: &[u8]) -> bool {
    matches!(
        shown(fact).as_str(),
        "non-local firewall=restricted" | "non-local firewall=blocked"
    )
}

/// The boot id of `/proc/sys/kernel/random/boot_id`, which each start of a machine sets anew.
pub fn boot_id(text: &[u8]) -> Result<String, String> {
    let id = shown(text);
    let hex = |c: u8| matches!(c, b'0'..=b'9' | b'a'..=b'f' | b'-');
    if id.len() != 36 || !id.bytes().all(hex) {
        return Err(format!("not a boot id: {id:?}"));
    }
    Ok(id)
}

/// The network services in the `Before=` line of `helper/seawall-firewall.service`.
pub const NETWORK_SERVICES: [&str; 6] = [
    "systemd-networkd.service",
    "NetworkManager.service",
    "networking.service",
    "connman.service",
    "dhcpcd.service",
    "wicked.service",
];

/// The file in which a network service notes the nft tables of its first start of the boot. `/run`
/// is empty at each boot.
pub fn first_start_file(service: &str) -> String {
    format!("/run/seawall-range-first-{service}")
}

/// The drop-in of a network service that writes [`first_start_file`] before the service starts, and
/// only at its first start: cloud-init can start one again later in the boot. The systemd properties
/// tell the last start only, and the journal can miss the first lines of a boot.
pub fn first_start_drop_in(service: &str) -> String {
    let file = first_start_file(service);
    format!(
        "[Service]\nExecStartPre=+-/bin/sh -c '[ -e {file} ] || /usr/sbin/nft list tables > {file}'\n"
    )
}

/// The unit that stands in for a firewall whose unit conflicts with `nftables.service`, as the one of
/// firewalld does on some releases. The range installs no such firewall.
pub const STAND_IN: &str = "seawall-range-firewall.service";

/// The unit file of [`STAND_IN`], with the conflict of `firewalld.service` and its order before the
/// network. It has no default dependencies. They order a unit after `sysinit.target`, and cloud-init
/// starts the network before that target. With both orders, the unit is in an ordering cycle at each
/// boot of a cloud image, and systemd drops a job to break it: now and then the job of this unit, or
/// that of `systemd-networkd.service`, and then no SSH session reaches the machine.
pub const STAND_IN_UNIT: &str = "[Unit]
DefaultDependencies=no
Conflicts=nftables.service
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/true

[Install]
WantedBy=multi-user.target
";

/// Whether the table was in the kernel before the network started. `starts` has each network
/// service with the text of its [`first_start_file`], or `None` when it did not start. At least one
/// started, and each one found the table.
pub fn came_before_the_network(
    starts: &[(&str, Option<String>)],
    table: &str,
) -> Result<(), String> {
    let line = format!("table inet {table}");
    let mut started = 0;
    for (service, tables) in starts {
        let Some(tables) = tables else { continue };
        started += 1;
        if !tables.lines().any(|l| l.trim_end() == line) {
            return Err(format!(
                "{service} started before {table} was loaded, with the tables {tables:?}"
            ));
        }
    }
    if started == 0 {
        return Err("no network service noted its first start".to_string());
    }
    Ok(())
}

/// The reads of one run of [`READ_SCRIPT`], and the runs for each machine. A slow machine has taken
/// 90 ms for each read, and a run of 100 reads leaves it 450 ms within [`READ_LIMIT`].
pub const READS_PER_RUN: u32 = 100;
pub const READ_RUNS: u32 = 20;

/// The seconds after which a run of [`READ_SCRIPT`] starts no new read. A failed read can take more
/// than 5 seconds, and the run must end and print its counts within the 60 seconds of a `guest-exec`.
pub const READ_LIMIT: u32 = 45;

/// The fewest replacements beside all the reads of a machine that show that the two overlapped.
const FEWEST_REPLACEMENTS: u32 = 500;

/// Reads the port 8080 with the helper, again and again, while a second process replaces a table
/// with `nft`. Its arguments are the table file, the number of reads, the helper, `nft` and the
/// seconds after which it starts no new read. Each replacement is one transaction, so the rule is in
/// force all the time. The first line has the counts that [`ReadCounts::add`] reads, also of a run
/// that its time cut short. The next two have the first error and the first value that is not
/// restricted, or are empty.
///
/// The writer ends with the script, also when the script fails, and after 60 seconds at the latest.
pub const READ_SCRIPT: &str = r#"set -u
dir=$(mktemp -d /run/seawall-range-reads.XXXXXX) || exit 1
: >"$dir/replaced"
timeout 60 sh -c 'while :; do "$1" -f "$2" && printf . >>"$3"; done' sh "$4" "$1" "$dir/replaced" >/dev/null 2>&1 &
writer=$!
trap 'kill "$writer" 2>/dev/null; wait "$writer" 2>/dev/null; rm -f "$dir/replaced" "$dir/error"; rmdir "$dir"' EXIT
uptime() { read -r up rest </proc/uptime; up=${up%.*}; }
uptime
end=$((up + $5))
reads=0 failed=0 wrong=0 error= value=
while [ "$reads" -lt "$2" ] && [ "$up" -lt "$end" ]; do
  reads=$((reads + 1))
  if got=$("$3" inspect listening 8080 2>"$dir/error"); then
    case $got in
      'non-local firewall=restricted' | 'non-local firewall=blocked') ;;
      *)
        wrong=$((wrong + 1))
        [ -n "$value" ] || value=$got
        ;;
    esac
  else
    failed=$((failed + 1))
    [ -n "$error" ] || error=$(head -n 1 "$dir/error")
  fi
  uptime
done
echo "reads=$reads failed=$failed wrong=$wrong replaced=$(($(wc -c <"$dir/replaced")))"
printf '%s\n' "$error" "$value"
"#;

/// What the runs of [`READ_SCRIPT`] on one machine counted.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReadCounts {
    reads: u32,
    failed: u32,
    wrong: u32,
    replaced: u32,
    /// The first error and the first wrong value, each empty when there is none.
    error: String,
    value: String,
}

impl ReadCounts {
    /// Adds the output of one run.
    pub fn add(&mut self, output: &[u8]) -> Result<(), String> {
        let text = String::from_utf8_lossy(output);
        let mut lines = text.lines();
        let counts: Vec<u32> = lines
            .next()
            .unwrap_or_default()
            .split(' ')
            .zip(["reads=", "failed=", "wrong=", "replaced="])
            .filter_map(|(word, name)| word.strip_prefix(name)?.parse().ok())
            .collect();
        let [reads, failed, wrong, replaced] = counts[..] else {
            return Err(format!("the reads printed no counts but {text:?}"));
        };
        self.reads += reads;
        self.failed += failed;
        self.wrong += wrong;
        self.replaced += replaced;
        for kept in [&mut self.error, &mut self.value] {
            let line = lines.next().unwrap_or_default();
            if kept.is_empty() {
                *kept = line.to_string();
            }
        }
        Ok(())
    }

    /// Whether a run gave a fault that no later run can mend: a failed read, a wrong one, or fewer
    /// reads than the runs so far should have.
    pub fn is_lost(&self, runs: u32) -> bool {
        self.failed > 0 || self.wrong > 0 || self.reads < READS_PER_RUN * runs
    }

    /// Each read succeeded and found the rule, and the reads and the replacements overlapped.
    pub fn check(&self) -> Result<(), String> {
        let mut faults = Vec::new();
        if self.failed > 0 {
            faults.push(format!("the first error is {:?}", self.error));
        }
        if self.wrong > 0 {
            faults.push(format!("the first wrong value is {:?}", self.value));
        }
        if self.reads < READS_PER_RUN * READ_RUNS {
            faults.push(format!("not {} reads", READS_PER_RUN * READ_RUNS));
        }
        if self.replaced < FEWEST_REPLACEMENTS {
            faults.push(format!("under {FEWEST_REPLACEMENTS} replacements"));
        }
        if faults.is_empty() {
            return Ok(());
        }
        Err(format!("{self}: {}", faults.join(", ")))
    }
}

impl std::fmt::Display for ReadCounts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} reads beside {} replacements of the table, {} failed and {} not restricted",
            self.reads, self.replaced, self.failed, self.wrong
        )
    }
}

/// What a failed case prints about its machine: its addresses, its open ports, its units, the jobs
/// that systemd still runs, the warnings of systemd (such as a job that it dropped to break an
/// ordering cycle), the file with the key of `seawall-read`, the journal of the SSH server and of
/// both firewall units, and the rules.
const DIAGNOSTICS: [(&str, &[&str]); 10] = [
    ("/usr/bin/ip", &["-br", "address"]),
    ("/usr/bin/ss", &["-Hltn"]),
    (
        "/usr/bin/systemctl",
        &[
            "--no-pager",
            "--plain",
            "--no-legend",
            "--all",
            "list-units",
            "systemd-networkd.service",
            "ssh.service",
            "ssh.socket",
            "nftables.service",
            "seawall-firewall.service",
            STAND_IN,
        ],
    ),
    (
        "/usr/bin/systemctl",
        &["--no-pager", "--no-legend", "list-jobs"],
    ),
    (
        "/usr/bin/journalctl",
        &[
            "-q",
            "--no-pager",
            "-b",
            "-p",
            "warning",
            "-n",
            "40",
            "_PID=1",
        ],
    ),
    (
        "/usr/bin/stat",
        &[
            "-c",
            "%a %U:%G %s %n",
            "/etc/seawall-target/login/seawall-read/.ssh/authorized_keys",
        ],
    ),
    (
        "/usr/bin/journalctl",
        &["-q", "--no-pager", "-b", "-n", "20", "-u", "ssh.service"],
    ),
    (
        "/usr/bin/journalctl",
        &["-q", "--no-pager", "-n", "40", "-u", "nftables.service"],
    ),
    (
        "/usr/bin/journalctl",
        &[
            "-q",
            "--no-pager",
            "-n",
            "40",
            "-u",
            "seawall-firewall.service",
        ],
    ),
    ("/usr/sbin/nft", &["list", "ruleset"]),
];

/// Prints the first message of a failure, then runs each of [`DIAGNOSTICS`] once, each on a
/// connection of its own, and prints its output. A command that fails, or whose output is cut, gives
/// one line with its error, and the next one runs. When a connect fails, one line says so and no
/// further command runs. The channel can be the broken part, so the first message comes before it.
pub async fn diagnose<A>(
    first: &str,
    connect: impl AsyncFn() -> Result<A, String>,
    exec: impl AsyncFn(A, &str, &[&str]) -> Result<Exec, String>,
    mut print: impl FnMut(&str),
) {
    print(first);
    for (path, args) in DIAGNOSTICS {
        let command = format!("{path} {}", args.join(" "));
        let agent = match connect().await {
            Ok(agent) => agent,
            Err(e) => {
                print(&format!("no diagnostics from here on: {e}"));
                return;
            }
        };
        match exec(agent, path, args).await {
            Ok(run) => {
                if run.exit == 0 {
                    print(&format!("{command}:"));
                } else {
                    let error = printable(&shown(&run.stderr));
                    print(&format!("{command} exited {}: {error}", run.exit));
                }
                for line in String::from_utf8_lossy(&run.stdout).lines() {
                    print(&format!("  {}", printable(line)));
                }
            }
            Err(e) => print(&format!("{command}: {e}")),
        }
    }
}

/// Runs the futures at the same time on this thread, each to its end, also when another one failed.
/// The error holds every error, in the order of the futures.
pub async fn all_of<F>(futures: Vec<F>) -> Result<(), String>
where
    F: Future<Output = Result<(), String>>,
{
    let mut running: Vec<_> = futures.into_iter().map(|f| Some(Box::pin(f))).collect();
    let mut errors = vec![None; running.len()];
    std::future::poll_fn(|cx| {
        for (slot, error) in running.iter_mut().zip(&mut errors) {
            if let Some(future) = slot
                && let Poll::Ready(result) = future.as_mut().poll(cx)
            {
                *error = result.err();
                *slot = None;
            }
        }
        if running.iter().all(Option::is_none) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    let errors: Vec<String> = errors.into_iter().flatten().collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; and "))
    }
}

/// The two ends of the error of a look that meets the moment in which a timer removes the drop-in
/// of sshd. The helper and `sshd -T` each list the folder first and read each file after that, so a
/// listed file can be gone at its read.
const SSHD_FILE_GONE: [&str; 2] = [
    "inspect ssh_password_login exited Some(1): seawall-helper: cannot read ssh_password_login: \
    an sshd configuration file cannot be read",
    "inspect ssh_password_login exited Some(1): seawall-helper: cannot read ssh_password_login: \
    sshd -T failed",
];

/// Looks at the state of the machine until the timers of the printed commands undid the change, so
/// that it is `before` again. The first entry, the files, does not count: the rules file stays until
/// the printed undo. An error with an end of [`SSHD_FILE_GONE`] counts as not undone yet, and
/// every other error ends the wait at once. The limit is checked after each look.
pub async fn wait_for_timers(
    machine: &str,
    look: impl AsyncFn() -> Result<Vec<(String, String)>, String>,
    before: &[(String, String)],
    limit: Duration,
    pause: Duration,
) -> Result<(), String> {
    let start = tokio::time::Instant::now();
    loop {
        let last = match look().await {
            Ok(state) if state[1..] == before[1..] => return Ok(()),
            Ok(state) => format!("{:?}", &state[1..]),
            Err(e) if SSHD_FILE_GONE.iter().any(|end| e.trim_end().ends_with(end)) => e,
            Err(e) => return Err(e),
        };
        if start.elapsed() >= limit {
            return Err(format!(
                "{machine}: the timers did not undo the change in {} seconds: {last}",
                limit.as_secs()
            ));
        }
        tokio::time::sleep(pause).await;
    }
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

/// The script of the cases of [`Reloads`], which runs on the machine. Its text says what it does.
pub const RELOAD_SCRIPT: &str = include_str!("reload.py");

/// The cases that run [`RELOAD_SCRIPT`]. Each one runs one part of it and needs no other one, so they can
/// run on different machines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reloads {
    /// `firewall-reload-idle`: reloads and restarts of `nftables.service` on an idle machine.
    Idle,
    /// `firewall-reload-busy`: the same with more busy loops than processors.
    Busy,
    /// `firewall-load-tables`: runs of `load-tables`, and then the faults of a load.
    LoadTables,
}

impl Reloads {
    #[cfg(test)]
    pub const ALL: [Reloads; 3] = [Reloads::Idle, Reloads::Busy, Reloads::LoadTables];

    /// The name of the case.
    pub fn case(self) -> &'static str {
        match self {
            Reloads::Idle => "firewall-reload-idle",
            Reloads::Busy => "firewall-reload-busy",
            Reloads::LoadTables => "firewall-load-tables",
        }
    }

    /// The word for its part in [`RELOAD_SCRIPT`].
    pub fn part(self) -> &'static str {
        match self {
            Reloads::Idle => "idle",
            Reloads::Busy => "busy",
            Reloads::LoadTables => "load-tables",
        }
    }

    /// What the script must report on each machine, in order: the start of the line of each phase, and the
    /// line of each fault. A phase has the number of commands that ended well and which command it was, the
    /// processes that ran beside them until the end, and the address of the connections. The script counts
    /// all of these, so a round, a process or a fault that is lost there fails the case. The control comes
    /// first in each case. No address is in two cases, because the kernel remembers connections.
    pub fn plan(self) -> &'static [&'static str] {
        match self {
            Reloads::Idle => &[
                "control rounds=20 verb=reload connecting=1 readers=0 burning=no from=198.51.100.2",
                "idle reload rounds=300 verb=reload connecting=1 readers=1 burning=no from=198.51.100.3",
                "idle restart rounds=40 verb=restart connecting=1 readers=1 burning=no from=198.51.100.3",
            ],
            Reloads::Busy => &[
                "control rounds=20 verb=reload connecting=1 readers=0 burning=no from=198.51.100.10",
                "load reload rounds=300 verb=reload connecting=1 readers=1 burning=yes from=198.51.100.11",
                "load restart rounds=40 verb=restart connecting=1 readers=1 burning=yes from=198.51.100.11",
            ],
            Reloads::LoadTables => &[
                "control rounds=20 verb=reload connecting=1 readers=0 burning=no from=198.51.100.18",
                "load-tables rounds=2000 verb=load-tables connecting=1 readers=4 burning=no from=198.51.100.19",
                "bad file ok",
                "include ok",
                "missing helper ok",
                "held lock ok",
                "operator drop in ok",
                "old drop in alone ok",
                "second command ok",
                "operator path ok",
                "relative include ok",
                "wrong rights ok",
                "changed rules ok",
            ],
        }
    }

    /// Checks that the lines of a script that passed have every phase and fault of the plan, once and in
    /// order. Its other lines are what it saw in a fault.
    pub fn went_through(self, lines: &[String]) -> Result<(), String> {
        let done: Vec<&str> = lines
            .iter()
            .filter_map(|line| match line.split_once(" connections=") {
                Some((phase, _)) => Some(phase),
                None => line.ends_with(" ok").then_some(line.as_str()),
            })
            .collect();
        if done == self.plan() {
            return Ok(());
        }
        Err(format!(
            "the script went through {done:?}, not {:?}",
            self.plan()
        ))
    }
}

/// What the unit of [`RELOAD_SCRIPT`] came to. `unit` is the output of `systemctl show -p SubState -p
/// Result`, and `result` the text of the result file, which is empty when there is none. `None` while
/// the script runs. A script that passed ended with success, and `end` is its last line: its other
/// lines, one for each phase. Any other end is an error with the lines so far.
pub fn reload_result(unit: &str, result: &str) -> Result<Option<Vec<String>>, String> {
    let value = |name: &str| {
        unit.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
            .unwrap_or("")
    };
    let state = value("SubState");
    if state == "running" {
        return Ok(None);
    }
    let mut lines: Vec<String> = result.lines().map(str::to_string).collect();
    let ended = result.ends_with('\n') && lines.last().is_some_and(|line| line == "end");
    if state != "exited" || value("Result") != "success" || !ended {
        return Err(format!(
            "the script ended with the state {state:?} and the result {:?}: {}",
            value("Result"),
            so_far(result)
        ));
    }
    lines.pop();
    Ok(Some(lines))
}

/// The lines of the result file on one line, for a message.
pub fn so_far(result: &str) -> String {
    if result.trim().is_empty() {
        return "it wrote no phase".to_string();
    }
    result.lines().collect::<Vec<_>>().join("; ")
}

/// The bytes of a fact without its last line feed, for a message.
pub fn shown(fact: &[u8]) -> String {
    let text = String::from_utf8_lossy(fact);
    text.strip_suffix('\n').unwrap_or(&text).to_string()
}

#[cfg(target_os = "linux")]
pub mod linux {
    //! The fix cases on the range.

    use std::cell::RefCell;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use protocol::by_hand::{ByHand, Kind, Part};
    use protocol::plan_block::PlanBlock;
    use russh::keys::PrivateKey;
    use serde_json::{Value, json};

    use super::{
        BY_HAND_FILES, BY_HAND_LEFT, GUARD_DELAY, KIND_FOLDERS, LOCK, NETWORK_SERVICES,
        PERSIST_DELAY, READ_LIMIT, READ_RUNS, READ_SCRIPT, READS_PER_RUN, RELOAD_SCRIPT,
        REVERSIBLE, ReadCounts, Reloads, STAND_IN, STAND_IN_UNIT, all_of, apply_words, boot_id,
        by_hand_answer, by_hand_blocks, calls_of_another_kind, came_before_the_network, cancel_of,
        diagnose, ended, fact_of, first_start_drop_in, first_start_file, guard_blocks, guard_ids,
        health_timeout, kind_blocks, line_state, lists, not_changed_since, persist_block,
        plan_id_of, refused_with, reload_result, restricted, shown, sign_exported, so_far,
        sorted_tables, state_paths, wait_for_timers,
    };
    use crate::agent::{Agent, Exec};
    use crate::console;
    use crate::expected::linux::timed_check;
    use crate::inspect::{DEBIAN_PLANTED, runs_on_debian_planted};
    use crate::linux::{
        Output, Session, admin_socket, approver_key, inspect, load_key, read_scope,
    };
    use crate::qmp;
    use crate::tools::{Ctx, GatewaySpec, Outcome, Record, Role, program_output};
    use crate::{
        Account, Target, check_done, check_refusal, host_key_fingerprint, plan_id, signed_input,
    };

    /// How long the targets have to reverse the guarded plans by themselves.
    pub(crate) const GUARD_DEADLINE: Duration = Duration::from_secs(120);

    /// The pause between two reads of `pending` while the guard runs.
    const GUARD_POLL: Duration = Duration::from_secs(5);

    /// How long a guarded block stays valid.
    pub(crate) const VALID_FOR: u64 = 3600;

    /// The planted machines of the chosen distributions, each with its address.
    pub(crate) fn planted(ctx: &Ctx) -> Vec<(String, String)> {
        ctx.of(&[Role::Planted])
            .iter()
            .map(|m| (m.name.clone(), m.address.clone().unwrap_or_default()))
            .collect()
    }

    /// The gateway of the fix cases. Its scope file holds the planted machines, each with its own
    /// address as its host, so that the health check `tcp_connect` reaches its port 8080.
    pub(crate) fn fix_spec(ctx: &Ctx, gateway: &'static str) -> Result<GatewaySpec, String> {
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
    pub(crate) struct Reader {
        targets: Vec<Target>,
        pub(crate) key: Arc<PrivateKey>,
    }

    impl Reader {
        pub(crate) fn new(ctx: &Ctx) -> Result<Reader, String> {
            Ok(Reader {
                targets: read_scope(&ctx.run)?,
                key: load_key(&ctx.run, Account::Read)?,
            })
        }

        pub(crate) fn target(&self, name: &str) -> Result<&Target, String> {
            self.targets
                .iter()
                .find(|t| t.name == name)
                .ok_or_else(|| format!("the run's scope.toml has no target {name}"))
        }

        /// The fact of the check on the machine, read as `seawall-read`.
        pub(crate) async fn fact(&self, machine: &str, check: &str) -> Result<Vec<u8>, String> {
            inspect(self.target(machine)?, Arc::clone(&self.key), fact_of(check)).await
        }

        pub(crate) async fn pending(&self, machine: &str) -> Result<Vec<u8>, String> {
            inspect(
                self.target(machine)?,
                Arc::clone(&self.key),
                "inspect pending",
            )
            .await
        }

        /// Fails when `pending` on the machine lists the plan id.
        pub(crate) async fn not_pending(&self, machine: &str, plan_id: &str) -> Result<(), String> {
            if lists(&self.pending(machine).await?, plan_id) {
                return Err(format!("pending on {machine} still lists {plan_id}"));
            }
            Ok(())
        }
    }

    /// `fix plan` of the finding of the check on the machine: its plan id.
    pub(crate) fn plan(ctx: &Ctx, machine: &str, check: &str) -> Result<String, String> {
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

    /// `fix export` of the plan into a new folder, the signature of the range's approver key, and
    /// `fix approve --signatures`. The key has no passphrase and the program has no terminal, so
    /// `fix approve` does not sign here.
    pub(crate) fn approve(
        ctx: &Ctx,
        plan_id: &str,
        exit: i32,
    ) -> Result<serde_json::Value, String> {
        let folder = ctx.path(&format!("approve-{plan_id}"));
        let folder_text = folder.to_string_lossy();
        let out = ctx.seawall(&["fix", "export", plan_id, "--out", &folder_text])?;
        out.expect_exit(&[0])?;
        sign_exported(&folder, plan_id, &approver_key(&ctx.run)?)?;
        let out = ctx.seawall(&["fix", "approve", plan_id, "--signatures", &folder_text])?;
        out.expect_exit(&[exit])?;
        Ok(out.json)
    }

    /// `fix-closes`: for each reversible check and planted machine, `fix plan` and `fix approve`
    /// end `applied`, and `seawall check --target` gives `clean` for that check. The plans stay
    /// applied for `reverse`. The first of these checks on [`DEBIAN_PLANTED`] is also the timed one
    /// ([`timed_check`]), when Debian 13 is a chosen distribution. `fix plan` refuses a check that is no
    /// finding, so the case fails when a planted machine lacks one of the three findings.
    pub async fn fix_closes(ctx: &mut Ctx) -> Result<Outcome, String> {
        let spec = fix_spec(ctx, "gateway-main")?;
        ctx.gateway(spec)?;
        let reader = Reader::new(ctx)?;
        let mut to_time = runs_on_debian_planted(&ctx.machines, &ctx.chosen)?;
        for (machine, _) in planted(ctx) {
            for r in &REVERSIBLE {
                let prior = reader.fact(&machine, r.check).await?;
                let plan_id = plan(ctx, &machine, r.check)?;
                let out = approve(ctx, &plan_id, 0)?;
                ended(&out, &plan_id, "applied")?;
                ctx.applied
                    .insert((machine.clone(), r.check.to_string()), (plan_id, prior));
                let out = if to_time && machine == DEBIAN_PLANTED {
                    to_time = false;
                    timed_check(ctx).await?
                } else {
                    // The other checks can still give findings, so the check exits 0 or 1.
                    let out = ctx.seawall(&["check", "--target", &machine])?;
                    out.expect_exit(&[0, 1])?;
                    out.json
                };
                let state = line_state(&out, &machine, r.check)?;
                if state != "clean" {
                    return Err(format!(
                        "{machine} {} is {state} after its fix, not clean",
                        r.check
                    ));
                }
            }
        }
        if to_time {
            return Err(format!(
                "no planted machine is {DEBIAN_PLANTED}, so no check was timed"
            ));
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
        let spec = fix_spec(ctx, "gateway-changed")?;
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

    /// Sends one request on the socket of the gateway, for an operation whose command needs a terminal.
    fn request(ctx: &Ctx, request: &Value) -> Result<Value, String> {
        let failed = |e: std::io::Error| format!("the request to the gateway: {e}");
        let stream = UnixStream::connect(ctx.socket()).map_err(failed)?;
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .map_err(failed)?;
        (&stream)
            .write_all(format!("{request}\n").as_bytes())
            .map_err(failed)?;
        let mut line = String::new();
        BufReader::new(&stream)
            .read_line(&mut line)
            .map_err(failed)?;
        serde_json::from_str(&line).map_err(|e| format!("the answer {line:?} is not JSON: {e}"))
    }

    /// A plan that the case `decline` declined, before the change by hand is taken back.
    struct DeclinedPlan {
        check: &'static str,
        id: String,
        /// The `fix_approve` with a valid signature over its block.
        approval: Value,
        /// The fact before the plan.
        before: Vec<u8>,
        /// The commands that `seawall fix manual` prints: their title, the change and its undo.
        title: String,
        change: Vec<Part>,
        undo: Part,
    }

    /// Plans the fix of the check, signs its block and declines it. The approval is refused, and `seawall
    /// fix manual` prints the commands of the plan.
    async fn decline_one(
        ctx: &Ctx,
        case: &Persist<'_>,
        check: &'static str,
    ) -> Result<DeclinedPlan, String> {
        let machine = case.machine;
        let before = case.reader.fact(machine, check).await?;
        let id = plan(ctx, machine, check)?;
        let folder = ctx.path(&format!("decline-{id}"));
        let out = ctx.seawall(&["fix", "export", &id, "--out", &folder.to_string_lossy()])?;
        out.expect_exit(&[0])?;
        sign_exported(&folder, &id, &approver_key(&ctx.run)?)?;
        let read = |name: String| {
            std::fs::read_to_string(folder.join(&name)).map_err(|e| format!("{name}: {e}"))
        };
        let approval = json!({
            "op": "fix_approve",
            "plan_id": id,
            "signature": read(format!("{id}.plan.sig"))?,
        });
        let block = PlanBlock::parse(read(format!("{id}.plan"))?.as_bytes())
            .map_err(|e| format!("the block of {id}: {}", e.reason()))?;
        let mut commands = ByHand::new(&block)?.declined();
        let text = commands.text();
        let file = folder.join("commands");
        std::fs::write(&file, &text).map_err(|e| format!("{}: {e}", file.display()))?;
        let digest = program_output("sha256sum", &[&file.to_string_lossy()])?;
        let digest = digest.split(' ').next().unwrap_or_default();
        let decline = json!({
            "op": "fix_decline",
            "plan_id": id,
            "reason": "the range makes the change by hand",
            "commands_sha256": digest,
        });
        ended(&request(ctx, &decline)?, &id, "declined")?;
        refused_with(&request(ctx, &approval)?, "plan_not_pending")?;
        let printed = ctx.seawall_text(&["fix", "manual", &id])?.out;
        printed.expect_exit(&[0])?;
        if !printed.stdout.starts_with(text.as_bytes()) {
            return Err(format!("fix manual of {id} prints another text"));
        }
        let undo = commands.parts.pop().ok_or("a text with no part")?;
        Ok(DeclinedPlan {
            check,
            id,
            approval,
            before,
            title: commands.title,
            change: commands.parts,
            undo,
        })
    }

    /// After the printed commands, the next check is clean and says that Seawall did not make the change:
    /// since when.
    fn changed_by_hand(ctx: &Ctx, machine: &str, plan: &DeclinedPlan) -> Result<String, String> {
        let check = plan.check;
        let out = ctx.seawall(&["check", "--target", machine])?;
        // The other checks can still give findings.
        out.expect_exit(&[0, 1])?;
        let state = line_state(&out.json, machine, check)?;
        if state != "clean" {
            return Err(format!(
                "{machine} {check} is {state} after the printed commands, not clean"
            ));
        }
        not_changed_since(&out.json, machine, check, &plan.id)
    }

    /// The printed undo of each plan on one machine brings back its fact, and nothing is left.
    async fn undo_by_hand(
        case: &Persist<'_>,
        plans: &[(DeclinedPlan, String)],
    ) -> Result<(), String> {
        for (plan, _) in plans {
            case.paste(&plan.title, std::slice::from_ref(&plan.undo))
                .await?;
            let now = case.reader.fact(case.machine, plan.check).await?;
            if now != plan.before {
                return Err(format!(
                    "{} {} is {:?} after the printed undo of {}, not {:?}",
                    case.machine,
                    fact_of(plan.check),
                    shown(&now),
                    plan.id,
                    shown(&plan.before)
                ));
            }
        }
        case.nothing_left("after the printed undo").await
    }

    /// `decline`: for each reversible check and planted machine, [`decline_one`], the change with the
    /// printed commands and [`changed_by_hand`]. After a restart of the gateway, each approval is refused
    /// again, and a check still says since when the finding is gone, which the gateway reads from its
    /// record. The printed undo then brings back each fact. The decline goes to the socket, because `fix
    /// decline` needs a terminal.
    ///
    /// The printed commands run on all machines at the same time. They use only the admin channel and the SSH
    /// port of their own machine. The machines share the gateway and its record, so every request to the
    /// gateway comes between these steps, for one machine after the other.
    pub async fn decline(ctx: &mut Ctx) -> Result<Outcome, String> {
        let reader = Reader::new(ctx)?;
        let write_key = load_key(&ctx.run, Account::Write)?;
        let machines = planted(ctx);
        let cases = machines
            .iter()
            .map(|(machine, _)| Persist::new("decline", &ctx.run, &reader, machine, &write_key))
            .collect::<Result<Vec<Persist>, String>>()?;
        // The plans of each machine, each with the time since when its finding is gone.
        let mut declined: Vec<Vec<(DeclinedPlan, String)>> =
            cases.iter().map(|_| Vec::new()).collect();
        ctx.gateway(fix_spec(ctx, "gateway-main")?)?;
        for r in &REVERSIBLE {
            let mut plans = Vec::new();
            for case in &cases {
                plans.push(
                    decline_one(ctx, case, r.check)
                        .await
                        .map_err(|e| case.named(&e))?,
                );
            }
            let on_each = cases.iter().zip(&plans).map(async |(case, plan)| {
                case.paste(&plan.title, &plan.change)
                    .await
                    .map_err(|e| case.named(&e))
            });
            all_of(on_each.collect()).await?;
            for ((case, plan), done) in cases.iter().zip(plans).zip(&mut declined) {
                let since =
                    changed_by_hand(ctx, case.machine, &plan).map_err(|e| case.named(&e))?;
                done.push((plan, since));
            }
        }
        ctx.stop();
        ctx.gateway(fix_spec(ctx, "gateway-main")?)?;
        for (case, plans) in cases.iter().zip(&declined) {
            still_declined(ctx, case.machine, plans)?;
        }
        let on_each = cases
            .iter()
            .zip(&declined)
            .map(async |(case, plans)| undo_by_hand(case, plans).await.map_err(|e| case.named(&e)));
        all_of(on_each.collect()).await?;
        Ok(Outcome::Done)
    }

    /// After a restart of the gateway, the approval of each plan is refused as unknown, and the text of a
    /// check still says since when Seawall did not make the change.
    fn still_declined(
        ctx: &Ctx,
        machine: &str,
        plans: &[(DeclinedPlan, String)],
    ) -> Result<(), String> {
        let checked = ctx.seawall_text(&["check", "--target", machine])?.out;
        checked.expect_exit(&[0, 1])?;
        let checked = String::from_utf8_lossy(&checked.stdout);
        for (plan, since) in plans {
            refused_with(&request(ctx, &plan.approval)?, "unknown_plan")
                .map_err(|e| format!("{machine} {}: {e}", plan.check))?;
            let sentence =
                format!("lean since the check at {since}. Seawall did not make this change.");
            let after = checked.split_once(&format!("{machine} {} clean\n", plan.check));
            let next = after.and_then(|(_, rest)| rest.lines().next());
            if !next.is_some_and(|line| line.ends_with(&sentence)) {
                return Err(format!(
                    "{machine} {}: the line after it is {next:?}, not {sentence:?}",
                    plan.check
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn now() -> Result<u64, String> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|e| format!("the clock is before 1970: {e}"))
    }

    /// `guard-reverse`: on each planted machine, `ssh_disable_password_login`,
    /// `account_lock guest` and `firewall_restrict_port 8080 10.0.0.0/8`, signed with the range's
    /// approver key and applied as `seawall-write` with a guard delay of 30 seconds and no confirm,
    /// each change their fact, and within 120 seconds the machine reverses all three by itself. Then
    /// root applies the firewall step in the same way, and the machine reverses that too. The record
    /// holds no line of this case.
    pub async fn guard_reverse(ctx: &mut Ctx) -> Result<Outcome, String> {
        let reader = Reader::new(ctx)?;
        let write_key = load_key(&ctx.run, Account::Write)?;
        let path = ctx.path("approver_ed25519");
        let approver = russh::keys::load_secret_key(&path, None)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let ids = guard_ids();
        let machines = planted(ctx);
        let mut prior = Vec::new();
        for (machine, _) in &machines {
            let mut facts = Vec::new();
            for r in &REVERSIBLE {
                facts.push(reader.fact(machine, r.check).await?);
            }
            let target = reader.target(machine)?;
            let fingerprint = host_key_fingerprint(&target.host_key);
            let blocks = guard_blocks(machine, &fingerprint, &ids, now()? + VALID_FOR);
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
            for (r, before) in REVERSIBLE.iter().zip(&facts) {
                let now = reader.fact(machine, r.check).await?;
                if &now == before {
                    return Err(format!(
                        "{machine} {} is still {:?} after the apply",
                        r.fact,
                        shown(&now)
                    ));
                }
            }
            prior.push(facts);
        }
        let start = Instant::now();
        for ((machine, _), facts) in machines.iter().zip(&prior) {
            undone_by_itself(&reader, machine, &ids, facts, start).await?;
        }
        let id = crate::plan_id("guard-root");
        for (machine, _) in &machines {
            apply_as_root(ctx, &reader, machine, &approver, &id).await?;
        }
        let start = Instant::now();
        for ((machine, _), facts) in machines.iter().zip(&prior) {
            undone_by_itself(&reader, machine, std::slice::from_ref(&id), facts, start).await?;
        }
        Ok(Outcome::Done)
    }

    /// The machine lists none of the plans within [`GUARD_DEADLINE`] of the start, and its facts are
    /// those from before.
    async fn undone_by_itself(
        reader: &Reader,
        machine: &str,
        ids: &[String],
        facts: &[Vec<u8>],
        start: Instant,
    ) -> Result<(), String> {
        loop {
            let pending = reader.pending(machine).await;
            let listed = match &pending {
                Ok(p) => ids.iter().any(|id| lists(p, id)),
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
        for (r, before) in REVERSIBLE.iter().zip(facts) {
            let now = reader.fact(machine, r.check).await?;
            if &now != before {
                return Err(format!(
                    "{machine} {} is {:?} after the guard reverse, not {:?}",
                    r.fact,
                    shown(&now),
                    shown(before)
                ));
            }
        }
        Ok(())
    }

    /// Applies the firewall step of [`guard_blocks`] as root, with no service. The service of the undo
    /// has an account of its own, and must be able to undo what root left.
    async fn apply_as_root(
        ctx: &Ctx,
        reader: &Reader,
        machine: &str,
        approver: &PrivateKey,
        id: &String,
    ) -> Result<(), String> {
        const INPUT: &str = "/run/seawall-range-plan";
        let host_key = host_key_fingerprint(&reader.target(machine)?.host_key);
        let ids = [id, id, id].map(String::clone);
        let [_, _, block] = guard_blocks(machine, &host_key, &ids, now()? + VALID_FOR);
        let input = signed_input(&block, approver)?;
        let check = REVERSIBLE[2].check;
        let before = reader.fact(machine, check).await?;
        let mut agent = Agent::connect(&admin_socket(&ctx.run, machine)?, machine).await?;
        agent.write_file(INPUT, &input).await?;
        let command = format!("{HELPER} {} <{INPUT}", apply_words(&block));
        let run = agent.exec("/bin/sh", &["-c", &command]).await?;
        agent.exec("/usr/bin/rm", &[INPUT]).await?;
        if run.exit != 0 {
            return Err(format!(
                "{machine}: {command:?} as root exited {}: {}",
                run.exit,
                crate::tools::head(&run.stderr, 300)
            ));
        }
        if reader.fact(machine, check).await? == before {
            return Err(format!("{machine}: the apply as root changed no fact"));
        }
        Ok(())
    }

    /// How long a machine may take to restart and to answer again.
    const RESTART_DEADLINE: Duration = Duration::from_secs(180);

    /// The pause between two reads while a machine restarts.
    const RESTART_POLL: Duration = Duration::from_secs(2);

    /// How long the restart call may take on a connected agent. An agent that stops sends no answer.
    const RESTART_CALL_LIMIT: Duration = Duration::from_secs(3);

    /// How long one read of the boot id may take while a machine restarts, with its connect.
    const BOOT_ID_LIMIT: Duration = Duration::from_secs(5);

    /// Asks the machine to restart and gives up after the limit. The agent can stop before it answers.
    pub(super) async fn call_restart(agent: &mut Agent, limit: Duration) {
        let call = agent.exec("/usr/bin/systemctl", &["--no-block", "reboot"]);
        let _ = tokio::time::timeout(limit, call).await;
    }

    /// The boot id of the machine, or an error after the limit.
    pub(super) async fn boot_id_within(
        socket: &Path,
        machine: &str,
        limit: Duration,
    ) -> Result<String, String> {
        tokio::time::timeout(limit, read_boot_id(socket, machine))
            .await
            .unwrap_or_else(|_| {
                Err(format!(
                    "{machine}: no boot id within {} seconds",
                    limit.as_secs_f32()
                ))
            })
    }

    async fn read_boot_id(socket: &Path, machine: &str) -> Result<String, String> {
        let args = ["/proc/sys/kernel/random/boot_id"];
        let text = output_as_root(socket, machine, "/usr/bin/cat", &args).await?;
        boot_id(&text).map_err(|e| format!("{machine}: {e}"))
    }

    /// The standard output of a program that must exit 0. It runs as root through the admin channel,
    /// on a connection of its own.
    async fn output_as_root(
        socket: &Path,
        machine: &str,
        path: &str,
        args: &[&str],
    ) -> Result<Vec<u8>, String> {
        let run = Agent::connect(socket, machine)
            .await?
            .exec(path, args)
            .await?;
        if run.exit != 0 {
            return Err(format!(
                "{machine}: {path} {args:?} exited {}: {}",
                run.exit,
                crate::tools::head(&run.stderr, 300)
            ));
        }
        Ok(run.stdout)
    }

    /// The check whose fact the firewall cases read.
    const PORT_CHECK: &str = "management-port-public";

    const BOOT_UNIT: &str = "seawall-firewall.service";
    const NFTABLES: &str = "nftables.service";
    const TABLES_DIR: &str = "/etc/seawall-target/nftables";
    const HELPER: &str = "/usr/local/sbin/seawall-helper";
    const NFT: &str = "/usr/sbin/nft";
    /// A table file with a text that no recipe writes. Its name sorts before the file of the plan.
    const BAD_FILE: &str = "/etc/seawall-target/nftables/seawall-a0.nft";
    /// The mark of [`BAD_FILE`]. Without it, `load-tables` leaves the file out for
    /// that reason.
    const BAD_MARK: &str = "/etc/seawall-target/nftables/seawall-a0.mark";
    /// The planted table file of `firewall-seawall-tables-loaded`. It has no mark, so a load leaves
    /// it out and ends the boot unit failed.
    const PLANTED_FILE: &str = "/etc/seawall-target/nftables/seawall-range.nft";
    /// Where the case keeps [`PLANTED_FILE`] while it runs.
    const ASIDE_FILE: &str = "/var/lib/seawall-range/seawall-range.nft";

    /// The name of the drop-in of [`first_start_drop_in`].
    const WATCH_NAME: &str = "seawall-range.conf";

    fn watch_dir(service: &str) -> String {
        format!("/etc/systemd/system/{service}.d")
    }

    /// How long the scripts of one case of [`Reloads`] may take on all machines together. It is longer than
    /// [`RELOAD_LIMIT`], after which systemd ends a script.
    const RELOAD_DEADLINE: Duration = Duration::from_secs(17 * 60);

    /// The limit of the unit of one script.
    const RELOAD_LIMIT: &str = "RuntimeMaxSec=900";

    /// The pause between two looks at the scripts.
    const RELOAD_POLL: Duration = Duration::from_secs(5);

    /// The transient unit of the script. The guest agent ends a program after 60 seconds, so the
    /// script does not run through it.
    const RELOAD_UNIT: &str = "seawall-range-reload.service";
    const RELOAD_FILE: &str = "/var/lib/seawall-range/reload.py";
    const RELOAD_RESULT: &str = "/var/lib/seawall-range/reload.result";

    /// One planted machine of `decline`, a firewall case, `state-kinds` or `by-hand`, or one machine of `validation`.
    pub(crate) struct Persist<'a> {
        /// The name of the case, for its lines in the log.
        case: &'static str,
        reader: &'a Reader,
        machine: &'a str,
        target: &'a Target,
        write_key: Arc<PrivateKey>,
        socket: PathBuf,
        /// The fact of the open port, before any step.
        open: Vec<u8>,
        /// The step that runs, for the message of a failure.
        step: RefCell<String>,
    }

    impl<'a> Persist<'a> {
        /// The machine, before the first step.
        pub(crate) fn new(
            case: &'static str,
            run: &Path,
            reader: &'a Reader,
            machine: &'a str,
            write_key: &Arc<PrivateKey>,
        ) -> Result<Persist<'a>, String> {
            Ok(Persist {
                case,
                reader,
                machine,
                target: reader.target(machine)?,
                write_key: Arc::clone(write_key),
                socket: run.join(format!("{machine}.qga")),
                open: Vec::new(),
                step: RefCell::new("before the first step".to_string()),
            })
        }

        /// Notes the fact of the port, which must be open before the case.
        async fn starts_open(&mut self) -> Result<(), String> {
            self.open = self.port().await?;
            if restricted(&self.open) {
                return Err(format!(
                    "{}: the port is restricted before the case",
                    self.machine
                ));
            }
            Ok(())
        }

        /// Notes the step that starts now.
        pub(crate) fn at(&self, step: &str) {
            self.step.replace(step.to_string());
        }

        /// The message of a failure, with the machine and the step.
        pub(crate) fn named(&self, error: &str) -> String {
            format!("{error} ({}, step: {})", self.machine, self.step.borrow())
        }

        /// Runs a program as root through the admin channel, on a connection of its own.
        pub(crate) async fn exec(&self, path: &str, args: &[&str]) -> Result<Exec, String> {
            Agent::connect(&self.socket, self.machine)
                .await?
                .exec(path, args)
                .await
        }

        /// [`Persist::exec`] of a program that must exit 0: its standard output.
        pub(crate) async fn root(&self, path: &str, args: &[&str]) -> Result<Vec<u8>, String> {
            output_as_root(&self.socket, self.machine, path, args).await
        }

        /// `systemctl <verb> <unit>` that must exit 0.
        async fn systemctl(&self, verb: &str, unit: &str) -> Result<(), String> {
            self.root("/usr/bin/systemctl", &[verb, unit]).await?;
            Ok(())
        }

        /// `systemctl <verb> seawall-firewall.service` that must fail, because of [`BAD_FILE`].
        async fn boot_unit_fails(&self, verb: &str) -> Result<(), String> {
            let run = self.exec("/usr/bin/systemctl", &[verb, BOOT_UNIT]).await?;
            if run.exit == 0 {
                return Err(format!(
                    "{}: systemctl {verb} {BOOT_UNIT} exited 0 with a bad table file",
                    self.machine
                ));
            }
            Ok(())
        }

        /// Writes a file as root with mode 0644. The agent makes a file that everyone can write.
        pub(crate) async fn write(&self, path: &str, text: &[u8]) -> Result<(), String> {
            Agent::connect(&self.socket, self.machine)
                .await?
                .write_file(path, text)
                .await?;
            self.root("/usr/bin/chmod", &["0644", path]).await?;
            Ok(())
        }

        /// Makes each network service that the boot unit names note the tables of its first start.
        async fn watch_the_network(&self) -> Result<(), String> {
            for service in NETWORK_SERVICES {
                let dir = watch_dir(service);
                self.root("/usr/bin/mkdir", &["-p", &dir]).await?;
                let path = format!("{dir}/{WATCH_NAME}");
                self.write(&path, first_start_drop_in(service).as_bytes())
                    .await?;
            }
            self.root("/usr/bin/systemctl", &["daemon-reload"]).await?;
            Ok(())
        }

        /// The boot unit had loaded the table before each network service that it names started.
        /// Then it removes what [`Persist::watch_the_network`] wrote.
        async fn table_came_before_the_network(&self, plan_id: &str) -> Result<(), String> {
            let mut starts = Vec::new();
            for service in NETWORK_SERVICES {
                let file = first_start_file(service);
                let run = self.exec("/usr/bin/cat", &[&file]).await?;
                let tables =
                    (run.exit == 0).then(|| String::from_utf8_lossy(&run.stdout).into_owned());
                starts.push((service, tables));
                self.root("/usr/bin/rm", &["-f", &file]).await?;
                let dir = watch_dir(service);
                self.root("/usr/bin/rm", &[&format!("{dir}/{WATCH_NAME}")])
                    .await?;
                // The folder stays when the image has a drop-in of its own in it.
                self.exec("/usr/bin/rmdir", &[&dir]).await?;
            }
            self.root("/usr/bin/systemctl", &["daemon-reload"]).await?;
            came_before_the_network(&starts, &format!("seawall-{plan_id}"))
                .map_err(|e| format!("{}: {e}", self.machine))
        }

        /// The word that `systemctl is-active` prints for the unit must be `want`.
        async fn unit_is(&self, unit: &str, want: &str) -> Result<(), String> {
            let run = self
                .exec("/usr/bin/systemctl", &["is-active", unit])
                .await?;
            let state = shown(&run.stdout);
            if state != want {
                return Err(format!("{}: {unit} is {state}, not {want}", self.machine));
            }
            Ok(())
        }

        async fn boot_unit_is(&self, want: &str) -> Result<(), String> {
            self.unit_is(BOOT_UNIT, want).await
        }

        /// The helper reads the port right while its table is replaced again and again. A server's
        /// own programs change the rules at any moment too. `nftables.service` is stopped here, so
        /// nothing else loads tables beside the reads.
        async fn reads_beside_changes(&self, plan_id: &str) -> Result<(), String> {
            self.at("reads beside replacements of the table");
            self.unit_is(NFTABLES, "inactive").await?;
            let file = format!("{TABLES_DIR}/seawall-{plan_id}.nft");
            let reads = READS_PER_RUN.to_string();
            let limit = READ_LIMIT.to_string();
            let start = Instant::now();
            let mut counts = ReadCounts::default();
            for run in 1..=READ_RUNS {
                let args = ["-c", READ_SCRIPT, "sh", &file, &reads, HELPER, NFT, &limit];
                let out = self.root("/bin/sh", &args).await?;
                counts
                    .add(&out)
                    .map_err(|e| format!("{}: {e}", self.machine))?;
                if counts.is_lost(run) {
                    break;
                }
            }
            println!(
                "range-test: {}: {}: {counts}, in {} seconds",
                self.case,
                self.machine,
                start.elapsed().as_secs()
            );
            counts
                .check()
                .map_err(|e| format!("{}: {e}", self.machine))?;
            self.is_restricted(plan_id, "after the replacements of the table")
                .await
        }

        /// Prints the failure and what the machine says about its network, its SSH server and its
        /// firewall.
        async fn diagnose(&self, error: &str) {
            diagnose(
                &format!("range-test: {}: {}", self.case, self.named(error)),
                async || Agent::connect(&self.socket, self.machine).await,
                async |mut agent: Agent, path: &str, args: &[&str]| agent.exec(path, args).await,
                |line| println!("{line}"),
            )
            .await;
        }

        /// The steps of the case on this machine.
        async fn steps(&self, approver: &PrivateKey) -> Result<(), String> {
            let tables = self.set_plants_aside().await?;
            self.unconfirmed(approver).await?;
            self.confirmed(approver).await?;
            self.put_plants_back(&tables).await
        }

        /// A restart with `nftables.service` and [`STAND_IN`] enabled. The boot unit must not keep
        /// that firewall from starting, and must load the table. Then it removes the stand-in and
        /// disables `nftables.service` again.
        async fn starts_beside_a_conflict(&self, plan_id: &str) -> Result<(), String> {
            self.at("the restart beside a conflicting firewall");
            let path = format!("/etc/systemd/system/{STAND_IN}");
            self.write(&path, STAND_IN_UNIT.as_bytes()).await?;
            self.root("/usr/bin/systemctl", &["daemon-reload"]).await?;
            self.root("/usr/bin/systemctl", &["enable", STAND_IN, NFTABLES])
                .await?;
            self.restart().await?;
            self.unit_is(STAND_IN, "active").await?;
            self.boot_unit_is("active").await?;
            self.is_restricted(plan_id, "after a restart beside a conflicting firewall")
                .await?;
            self.at("removing the conflicting firewall");
            self.root("/usr/bin/systemctl", &["disable", STAND_IN, NFTABLES])
                .await?;
            self.systemctl("stop", STAND_IN).await?;
            self.root("/usr/bin/rm", &[&path]).await?;
            self.root("/usr/bin/systemctl", &["daemon-reload"]).await?;
            Ok(())
        }

        /// Sets the firewall plants of the machine aside, so that the boot unit alone loads tables
        /// at a boot, and only those of the case. Returns the fact `seawall_tables` from before.
        async fn set_plants_aside(&self) -> Result<Vec<u8>, String> {
            self.at("setting the plants aside");
            let before = self.tables().await?;
            self.systemctl("disable", NFTABLES).await?;
            self.root("/usr/bin/mv", &[PLANTED_FILE, ASIDE_FILE])
                .await?;
            self.no_table_file("without the planted file").await?;
            Ok(before)
        }

        /// Puts the plants back. The file comes last, so that no load of this case sees it. A load
        /// leaves it out, because it has no mark, and the planted table must not be loaded.
        async fn put_plants_back(&self, before: &[u8]) -> Result<(), String> {
            self.at("putting the plants back");
            self.systemctl("enable", NFTABLES).await?;
            self.systemctl("start", NFTABLES).await?;
            self.root("/usr/bin/mv", &[ASIDE_FILE, PLANTED_FILE])
                .await?;
            let now = self.tables().await?;
            if now != before {
                return Err(format!(
                    "{}: seawall_tables is {:?}, not {:?}",
                    self.machine,
                    shown(&now),
                    shown(before)
                ));
            }
            Ok(())
        }

        async fn put_bad_file(&self) -> Result<(), String> {
            self.write(BAD_FILE, b"not a table\n").await?;
            self.write(BAD_MARK, b"confirmed").await?;
            // The owner of every table file. With another one, the load stops at the owner.
            let owner = "seawall-fix-firewall:seawall-fix-firewall";
            self.root("/usr/bin/chown", &[owner, BAD_FILE, BAD_MARK])
                .await?;
            Ok(())
        }

        async fn remove_bad_file(&self) -> Result<(), String> {
            // In the order of a reverse: the mark, then the file.
            self.root("/usr/bin/rm", &[BAD_MARK, BAD_FILE]).await?;
            Ok(())
        }

        /// Restarts the machine through the admin channel, and waits until its boot id differs
        /// and the planted listener is back, as `seawall-read` sees it over SSH.
        pub(crate) async fn restart(&self) -> Result<(), String> {
            let before = read_boot_id(&self.socket, self.machine).await?;
            let start = Instant::now();
            // The new boot id tells whether the call worked. The limit starts after the connect, so
            // that it cannot end the call before the command was sent.
            if let Ok(mut agent) = Agent::connect(&self.socket, self.machine).await {
                call_restart(&mut agent, RESTART_CALL_LIMIT).await;
            }
            loop {
                let read = boot_id_within(&self.socket, self.machine, BOOT_ID_LIMIT);
                let last = match read.await {
                    Ok(id) if id != before => match self.port().await {
                        Ok(fact) if shown(&fact).starts_with("non-local") => {
                            println!(
                                "range-test: {}: {} restarted in {} seconds",
                                self.case,
                                self.machine,
                                start.elapsed().as_secs()
                            );
                            return Ok(());
                        }
                        Ok(fact) => format!("the port is {:?}", shown(&fact)),
                        Err(e) => e,
                    },
                    Ok(_) => "the boot id is the same".to_string(),
                    Err(e) => e,
                };
                if start.elapsed() >= RESTART_DEADLINE {
                    return Err(format!(
                        "{} did not come back within {} seconds of its restart; {last}",
                        self.machine,
                        RESTART_DEADLINE.as_secs()
                    ));
                }
                tokio::time::sleep(RESTART_POLL).await;
            }
        }

        async fn port(&self) -> Result<Vec<u8>, String> {
            self.reader.fact(self.machine, PORT_CHECK).await
        }

        async fn is_open(&self, when: &str) -> Result<(), String> {
            self.at(when);
            let now = self.port().await?;
            if now != self.open {
                return Err(format!(
                    "{}: the port is {:?}, not {:?}",
                    self.machine,
                    shown(&now),
                    shown(&self.open)
                ));
            }
            Ok(())
        }

        /// The port is restricted, and the fact `seawall_tables` lists the plan's table as loaded.
        async fn is_restricted(&self, plan_id: &str, when: &str) -> Result<(), String> {
            self.at(when);
            let now = self.port().await?;
            if !restricted(&now) {
                return Err(format!(
                    "{}: the port is {:?}, not restricted",
                    self.machine,
                    shown(&now)
                ));
            }
            let tables = self.tables().await?;
            if !lists(&tables, &format!("seawall-{plan_id} loaded")) {
                return Err(format!(
                    "{}: seawall_tables is {:?}, without the loaded table of {plan_id}",
                    self.machine,
                    shown(&tables)
                ));
            }
            Ok(())
        }

        async fn tables(&self) -> Result<Vec<u8>, String> {
            inspect(
                self.target,
                Arc::clone(&self.reader.key),
                "inspect seawall_tables",
            )
            .await
        }

        async fn no_table_file(&self, when: &str) -> Result<(), String> {
            self.at(when);
            let tables = self.tables().await?;
            if shown(&tables) != "none" {
                return Err(format!(
                    "{}: seawall_tables is {:?}, not none",
                    self.machine,
                    shown(&tables)
                ));
            }
            Ok(())
        }

        /// One helper call as `seawall-write`.
        async fn call(&self, command: &str, input: Option<&[u8]>) -> Result<Output, String> {
            let mut session =
                Session::connect(self.target, Account::Write, Arc::clone(&self.write_key)).await?;
            let out = session.call(command, input).await;
            session.disconnect().await;
            out
        }

        /// A helper call as `seawall-write` that must exit 0 with no output.
        async fn done(&self, command: &str, input: Option<&[u8]>) -> Result<(), String> {
            let out = self.call(command, input).await?;
            check_done(out.exit, &out.stdout, &out.stderr)
                .map_err(|e| format!("{}: {command:?}: {e}", self.machine))
        }

        /// The signed step under a guard that outlasts the case.
        async fn apply(&self, approver: &PrivateKey, plan_id: &str) -> Result<(), String> {
            let host_key = host_key_fingerprint(&self.target.host_key);
            let block = persist_block(self.machine, &host_key, plan_id, now()? + VALID_FOR);
            let input = signed_input(&block, approver)?;
            self.at("the apply with a guard delay");
            self.done(&apply_words(&block), Some(&input)).await?;
            let now = self.port().await?;
            if !restricted(&now) {
                return Err(format!(
                    "{}: the port is {:?}, not restricted",
                    self.machine,
                    shown(&now)
                ));
            }
            self.no_table_file("after an apply with a guard delay")
                .await
        }

        /// A restart before `confirm` removes the rule, and the plan can only be reversed.
        async fn unconfirmed(&self, approver: &PrivateKey) -> Result<(), String> {
            let plan_id = plan_id("persist-open");
            self.apply(approver, &plan_id).await?;
            self.at("the restart before the confirm");
            self.restart().await?;
            self.is_open("after a restart before the confirm").await?;
            self.no_table_file("after a restart before the confirm")
                .await?;
            let command = format!("confirm {plan_id}");
            self.at("the confirm of a table that is gone");
            let out = self.call(&command, None).await?;
            if out.exit != Some(1) {
                return Err(format!(
                    "{}: {command:?} of a table that is gone exited {:?}, not 1: {}",
                    self.machine,
                    out.exit,
                    crate::tools::head(&out.stderr, 300)
                ));
            }
            self.no_table_file("after the refused confirm").await?;
            self.at("the reverse of the unconfirmed plan");
            self.done(&format!("reverse {plan_id}"), None).await?;
            self.at("after the reverse of the unconfirmed plan");
            self.reader.not_pending(self.machine, &plan_id).await
        }

        /// A confirmed rule is in force after a restart, whatever `nftables.service` does and with
        /// a bad file beside its own. After `reverse` and a restart, nothing of it is left.
        async fn confirmed(&self, approver: &PrivateKey) -> Result<(), String> {
            let plan_id = plan_id("persist-kept");
            let id = plan_id.as_str();
            self.apply(approver, id).await?;
            self.at("the confirm");
            self.done(&format!("confirm {id}"), None).await?;
            self.is_restricted(id, "after the confirm").await?;
            // So the boot unit alone loads the first table of a fresh kernel.
            let run = self
                .exec("/usr/bin/systemctl", &["is-enabled", NFTABLES])
                .await?;
            if shown(&run.stdout) == "enabled" {
                return Err(format!(
                    "{}: {NFTABLES} is enabled, so the restart does not test the boot unit alone",
                    self.machine
                ));
            }
            self.at("the restart after the confirm");
            self.watch_the_network().await?;
            self.restart().await?;
            self.boot_unit_is("active").await?;
            self.table_came_before_the_network(id).await?;
            self.is_restricted(id, "after a restart").await?;

            for verb in ["start", "reload", "restart", "stop"] {
                let when = format!("after a {verb} of {NFTABLES}");
                self.at(&when);
                self.systemctl(verb, NFTABLES).await?;
                self.is_restricted(id, &when).await?;
            }
            self.starts_beside_a_conflict(id).await?;

            self.at("a restart of the unit with a bad file");
            self.put_bad_file().await?;
            self.boot_unit_fails("restart").await?;
            self.boot_unit_is("failed").await?;
            self.is_restricted(id, "after a restart of the unit with a bad file")
                .await?;
            self.at("a reload of the unit with a bad file");
            self.remove_bad_file().await?;
            self.systemctl("restart", BOOT_UNIT).await?;
            self.put_bad_file().await?;
            // The reload must load the good table itself.
            let table = format!("seawall-{id}");
            self.root(NFT, &["delete", "table", "inet", &table]).await?;
            self.boot_unit_fails("reload").await?;
            self.boot_unit_is("active").await?;
            self.is_restricted(id, "after a reload of the unit with a bad file")
                .await?;
            self.at("a restart of the unit");
            self.remove_bad_file().await?;
            // The restart must load the table itself.
            self.root(NFT, &["delete", "table", "inet", &table]).await?;
            self.systemctl("restart", BOOT_UNIT).await?;
            self.is_restricted(id, "after a restart of the unit")
                .await?;

            self.at("load-tables as seawall-write");
            let out = self.call("load-tables", None).await?;
            check_refusal("unknown mode", out.exit, &out.stdout, &out.stderr)
                .map_err(|e| format!("{}: load-tables as seawall-write: {e}", self.machine))?;

            self.at("the reverse");
            self.done(&format!("reverse {id}"), None).await?;
            for when in ["after the reverse", "after the reverse and a restart"] {
                self.is_open(when).await?;
                self.no_table_file(when).await?;
                let files = self.root("/usr/bin/ls", &["-A", TABLES_DIR]).await?;
                if !files.is_empty() {
                    return Err(format!(
                        "{}: {TABLES_DIR} holds {:?}",
                        self.machine,
                        shown(&files)
                    ));
                }
                if when == "after the reverse" {
                    self.at("the restart after the reverse");
                    self.restart().await?;
                }
            }
            self.boot_unit_is("active").await?;
            self.reader.not_pending(self.machine, id).await
        }

        /// The steps of `firewall-reads` on this machine: a confirmed rule, [`Persist::reads_beside_changes`]
        /// and the reverse. The port reads as open before and after, so a read can tell the two apart.
        async fn read_steps(&self, approver: &PrivateKey) -> Result<(), String> {
            let tables = self.set_plants_aside().await?;
            let stop = format!("the stop of {NFTABLES}");
            self.at(&stop);
            self.systemctl("stop", NFTABLES).await?;
            self.is_open(&format!("after {stop}")).await?;
            let plan_id = plan_id("reads");
            let id = plan_id.as_str();
            self.apply(approver, id).await?;
            self.at("the confirm");
            self.done(&format!("confirm {id}"), None).await?;
            self.is_restricted(id, "after the confirm").await?;
            self.reads_beside_changes(id).await?;
            self.at("the reverse");
            self.done(&format!("reverse {id}"), None).await?;
            self.is_open("after the reverse").await?;
            self.no_table_file("after the reverse").await?;
            self.reader.not_pending(self.machine, id).await?;
            self.put_plants_back(&tables).await
        }

        /// A confirmed rule, then the start of [`RELOAD_SCRIPT`] with its part and its table.
        async fn start_reloads(
            &self,
            approver: &PrivateKey,
            part: Reloads,
            id: &str,
        ) -> Result<(), String> {
            self.apply(approver, id).await?;
            self.done(&format!("confirm {id}"), None).await?;
            self.is_restricted(id, "after the confirm").await?;
            self.write(RELOAD_FILE, RELOAD_SCRIPT.as_bytes()).await?;
            let unit = format!("--unit={RELOAD_UNIT}");
            let table = format!("seawall-{id}");
            self.root(
                "/usr/bin/systemd-run",
                &[
                    &unit,
                    "-p",
                    "RemainAfterExit=yes",
                    "-p",
                    RELOAD_LIMIT,
                    "/usr/bin/python3",
                    RELOAD_FILE,
                    part.part(),
                    &table,
                    RELOAD_RESULT,
                ],
            )
            .await?;
            Ok(())
        }

        /// The text of the result file, or an empty text while there is none.
        async fn reload_lines(&self) -> Result<String, String> {
            let run = self.exec("/usr/bin/cat", &[RELOAD_RESULT]).await?;
            Ok(String::from_utf8_lossy(&run.stdout).into_owned())
        }

        /// Whether the script passed, with every phase and fault of its part. `false` while it runs.
        async fn reloads_passed(&self, part: Reloads) -> Result<bool, String> {
            // The state comes first, so the file of a script that ended is complete.
            let show = ["show", "-p", "SubState", "-p", "Result", RELOAD_UNIT];
            let unit = self.root("/usr/bin/systemctl", &show).await?;
            let result = self.reload_lines().await?;
            let lines = reload_result(&shown(&unit), &result)
                .map_err(|e| format!("{}: {e}", self.machine))?;
            for line in lines.iter().flatten() {
                println!("range-test: {}: {}: {line}", self.case, self.machine);
            }
            if let Some(lines) = &lines {
                part.went_through(lines)
                    .map_err(|e| format!("{}: {e}", self.machine))?;
            }
            Ok(lines.is_some())
        }

        /// The rule is still in force after the script. Then it goes, with the files of the case.
        async fn end_reloads(&self, id: &str) -> Result<(), String> {
            self.is_restricted(id, "after the reloads").await?;
            self.systemctl("stop", RELOAD_UNIT).await?;
            self.root("/usr/bin/rm", &[RELOAD_FILE, RELOAD_RESULT])
                .await?;
            self.done(&format!("reverse {id}"), None).await?;
            self.is_open("after the reverse").await?;
            self.no_table_file("after the reverse").await?;
            self.reader.not_pending(self.machine, id).await
        }

        /// The fact `nonce` of the block must be `want`.
        async fn nonce_is(&self, nonce: &str, want: &str) -> Result<(), String> {
            let command = format!("inspect nonce {nonce}");
            let value = inspect(self.target, Arc::clone(&self.reader.key), &command).await?;
            if shown(&value) != want {
                return Err(format!(
                    "{}: {command} is {:?}, not {want}",
                    self.machine,
                    shown(&value)
                ));
            }
            Ok(())
        }

        /// A block never works for the step of another kind, and leaves its nonce unused. Then
        /// `apply cancel` uses up each block, and the fact `nonce` finds it in each kind.
        async fn refuses_another_kind(&self, approver: &PrivateKey) -> Result<(), String> {
            let host_key = host_key_fingerprint(&self.target.host_key);
            let blocks = kind_blocks(self.machine, &host_key, now()? + VALID_FOR);
            for (block, apply) in calls_of_another_kind(&blocks) {
                let input = signed_input(block, approver)?;
                for command in [cancel_of(&apply), apply] {
                    let out = self.call(&command, Some(&input)).await?;
                    let reason = "refused: plan_mismatch";
                    check_refusal(reason, out.exit, &out.stdout, &out.stderr)
                        .map_err(|e| format!("{}: {command:?}: {e}", self.machine))?;
                }
                self.nonce_is(&block.nonce, "unused").await?;
            }
            for block in &blocks {
                let input = signed_input(block, approver)?;
                self.done(&cancel_of(&apply_words(block)), Some(&input))
                    .await?;
                self.nonce_is(&block.nonce, "used").await?;
                self.reader
                    .not_pending(self.machine, &block.plan_id)
                    .await?;
            }
            Ok(())
        }

        /// `cat` of the lock as the account must fail because of the mode.
        async fn cannot_open_the_lock(&self, account: &str) -> Result<(), String> {
            let args = ["-u", account, "--", "/usr/bin/cat", LOCK];
            let run = self.exec("/usr/sbin/runuser", &args).await?;
            let why = String::from_utf8_lossy(&run.stderr);
            if run.exit == 0 || !why.contains("Permission denied") {
                return Err(format!(
                    "{}: cat {LOCK} as {account} exited {}: {why:?}, not a refused open",
                    self.machine, run.exit
                ));
            }
            Ok(())
        }

        /// One applied plan of each kind has its state in the folder of its kind, with the owner and
        /// the mode of each path. Every account sees the name of the plan, and none opens the lock.
        async fn state_of_each_kind(&self, blocks: &[PlanBlock; 3]) -> Result<(), String> {
            let ids = [0, 1, 2].map(|i| blocks[i].plan_id.as_str());
            for (path, want) in state_paths(&ids) {
                let args = ["--format=%U:%G %a %F", &path];
                let seen = self.root("/usr/bin/stat", &args).await?;
                if shown(&seen) != want {
                    return Err(format!(
                        "{}: {path} is {:?}, not {want:?}",
                        self.machine,
                        shown(&seen)
                    ));
                }
            }
            for account in ["seawall-read", "seawall-write", "nobody"] {
                self.cannot_open_the_lock(account).await?;
                for (kind, id) in KIND_FOLDERS.iter().zip(&ids) {
                    let name = format!("/var/lib/seawall-pending/{kind}/{id}");
                    let args = ["-u", account, "--", "/usr/bin/stat", &name];
                    self.root("/usr/sbin/runuser", &args).await?;
                }
            }
            Ok(())
        }

        /// Applies one plan of each kind, checks what each one keeps, and reverses them one by one.
        /// `pending` lists a plan until its own reverse. The account plan and the firewall plan lose
        /// their names just before it.
        async fn applies_each_kind(&self, approver: &PrivateKey) -> Result<(), String> {
            let host_key = host_key_fingerprint(&self.target.host_key);
            let blocks = kind_blocks(self.machine, &host_key, now()? + VALID_FOR);
            let mut before = Vec::new();
            for r in &REVERSIBLE {
                before.push(self.reader.fact(self.machine, r.check).await?);
            }
            for block in &blocks {
                let input = signed_input(block, approver)?;
                self.done(&apply_words(block), Some(&input)).await?;
                self.nonce_is(&block.nonce, "used").await?;
            }
            self.state_of_each_kind(&blocks).await?;
            for (at, block) in blocks.iter().enumerate() {
                let pending = self.reader.pending(self.machine).await?;
                for later in &blocks[at..] {
                    if !lists(&pending, &later.plan_id) {
                        return Err(format!(
                            "{}: pending is {:?}, without {}",
                            self.machine,
                            shown(&pending),
                            later.plan_id
                        ));
                    }
                }
                if KIND_FOLDERS[at] != "ssh" {
                    // With no name, the call must reach the one service that sees every kind.
                    let name = format!(
                        "/var/lib/seawall-pending/{}/{}",
                        KIND_FOLDERS[at], block.plan_id
                    );
                    self.root("/usr/bin/rm", &[&name]).await?;
                }
                self.done(&format!("reverse {}", block.plan_id), None)
                    .await?;
                self.reader
                    .not_pending(self.machine, &block.plan_id)
                    .await?;
            }
            for (r, before) in REVERSIBLE.iter().zip(&before) {
                let now = self.reader.fact(self.machine, r.check).await?;
                if &now != before {
                    return Err(format!(
                        "{}: {} is {:?} after the reverse, not {:?}",
                        self.machine,
                        r.fact,
                        shown(&now),
                        shown(before)
                    ));
                }
            }
            Ok(())
        }

        /// The files, the rules and the facts of the three fixes, each with its name. The table of the
        /// plan gets the name of the hand-made one, and a tab shows as spaces, as in the printed text.
        async fn fixed_state(&self, plan_id: &str) -> Result<Vec<(String, String)>, String> {
            let table = format!("seawall-{plan_id}");
            let own_file = format!("{TABLES_DIR}/{table}.nft");
            let hand_file = "/etc/seawall-manual/port-8080.nft";
            let hand = self.exec("/usr/bin/test", &["-e", hand_file]).await?.exit == 0;
            let file = if hand { hand_file } else { own_file.as_str() };
            let files = ["-c", BY_HAND_FILES, "sh", file];
            let files = shown(&self.root("/bin/sh", &files).await?);
            let rules = shown(&self.root(NFT, &["-s", "list", "ruleset"]).await?);
            let mut state = vec![
                ("the files".to_string(), files),
                ("the rules".to_string(), rules),
            ];
            for (_, text) in &mut state {
                *text = text
                    // The printed commands make the file as root.
                    .replace("seawall-fix-firewall:seawall-fix-firewall", "root:root")
                    .replace(&table, "manual-port-8080")
                    .replace('\t', "    ");
            }
            state[1].1 = sorted_tables(&state[1].1);
            for r in &REVERSIBLE {
                let fact = self.reader.fact(self.machine, r.check).await?;
                state.push((r.fact.to_string(), shown(&fact)));
            }
            Ok(state)
        }

        /// Reads [`Persist::fixed_state`], which must be `want`.
        async fn state_is(
            &self,
            plan_id: &str,
            want: &[(String, String)],
            when: &str,
        ) -> Result<(), String> {
            self.at(when);
            let state = self.fixed_state(plan_id).await?;
            for ((name, got), (_, want)) in state.iter().zip(want) {
                if got != want {
                    return Err(format!("{}: {name}: {got:?}, not {want:?}", self.machine));
                }
            }
            Ok(())
        }

        /// Runs the printed commands of these parts, one after the other, as root.
        async fn paste(&self, title: &str, parts: &[Part]) -> Result<(), String> {
            for part in parts {
                for command in &part.commands {
                    self.at(&format!("{title}: {command}"));
                    let run = self.exec("/bin/sh", &["-c", command]).await?;
                    by_hand_answer(part, command, &run)
                        .map_err(|e| format!("{}: {e}", self.machine))?;
                }
            }
            Ok(())
        }

        /// Nothing is left of the printed commands.
        async fn nothing_left(&self, when: &str) -> Result<(), String> {
            self.at(when);
            let left = self.root("/bin/sh", &["-c", BY_HAND_LEFT]).await?;
            if !left.is_empty() {
                return Err(format!("{}: left: {:?}", self.machine, shown(&left)));
            }
            Ok(())
        }

        /// The three texts of the blocks, each with its undo apart.
        fn texts(blocks: &[PlanBlock]) -> Result<Vec<(ByHand, Part)>, String> {
            blocks
                .iter()
                .map(|block| {
                    let mut text = ByHand::new(block)?;
                    let undo = text.parts.pop().ok_or("a text with no part")?;
                    Ok((text, undo))
                })
                .collect()
        }

        /// The fixes of Seawall and then those of the printed commands, with the same state after the
        /// change, after a restart and after the undo.
        async fn both_forms(&self, approver: &PrivateKey) -> Result<(), String> {
            // The planted file has no mark, so a load would leave it out and end the boot unit failed.
            self.at("setting the planted table file aside");
            self.root("/usr/bin/mv", &[PLANTED_FILE, ASIDE_FILE])
                .await?;
            let host_key = host_key_fingerprint(&self.target.host_key);
            let not_after = now()? + VALID_FOR;
            let blocks = by_hand_blocks(self.machine, &host_key, not_after, PERSIST_DELAY);
            let id = blocks[2].plan_id.as_str();
            self.nothing_left("before the first form").await?;
            let before = self.fixed_state(id).await?;

            self.at("the apply and the confirm of Seawall");
            for block in &blocks {
                let input = signed_input(block, approver)?;
                self.done(&apply_words(block), Some(&input)).await?;
                if block.guard.is_some() {
                    self.done(&format!("confirm {}", block.plan_id), None)
                        .await?;
                }
            }
            let applied = self.fixed_state(id).await?;
            if let Some(((name, same), _)) = applied.iter().zip(&before).find(|(a, b)| a == b) {
                return Err(format!(
                    "{}: {name} is still {same:?} after the apply",
                    self.machine
                ));
            }
            self.at("the restart after the confirm of Seawall");
            self.restart().await?;
            let restarted = self.fixed_state(id).await?;
            self.at("the reverse of Seawall");
            for block in &blocks {
                self.done(&format!("reverse {}", block.plan_id), None)
                    .await?;
            }
            self.state_is(id, &before, "after the reverse of Seawall")
                .await?;

            let texts = Self::texts(&blocks)?;
            for (text, _) in &texts {
                self.paste(&text.title, &text.parts).await?;
            }
            self.state_is(id, &applied, "after the printed commands")
                .await?;
            // The reload, the restart and the stop drop the hand-made table, and its drop-in must load
            // it again. The restart below puts back the tables that the stop takes away.
            for verb in ["start", "reload", "restart", "stop"] {
                self.at(&format!("the hand-made table after a {verb} of {NFTABLES}"));
                self.systemctl(verb, NFTABLES).await?;
                self.root(NFT, &["list", "table", "inet", "manual-port-8080"])
                    .await?;
            }
            self.at("the restart after the printed commands");
            self.restart().await?;
            self.state_is(id, &restarted, "after the printed commands and a restart")
                .await?;
            for (text, undo) in &texts {
                self.paste(&text.title, std::slice::from_ref(undo)).await?;
            }
            self.state_is(id, &before, "after the printed undo").await?;
            self.nothing_left("after the printed undo").await?;

            self.timers_undo(&host_key, not_after, &before).await?;
            self.at("putting the planted table file back");
            self.root("/usr/bin/mv", &[ASIDE_FILE, PLANTED_FILE])
                .await?;
            Ok(())
        }

        /// With no confirm, the timers of the printed SSH and firewall commands undo both changes. The
        /// printed undo then removes what is left.
        async fn timers_undo(
            &self,
            host_key: &str,
            not_after: u64,
            before: &[(String, String)],
        ) -> Result<(), String> {
            let [ssh, _, fw] = by_hand_blocks(self.machine, host_key, not_after, GUARD_DELAY);
            let id = fw.plan_id.clone();
            let texts = Self::texts(&[ssh, fw])?;
            for (text, _) in &texts {
                let confirm = text.parts.iter().position(|p| p.kind == Kind::Confirm);
                let confirm = confirm.ok_or("a text with a timer and no confirm")?;
                self.paste(&text.title, &text.parts[..confirm]).await?;
            }
            self.at("the wait for the timers of the printed commands");
            wait_for_timers(
                self.machine,
                async || self.fixed_state(&id).await,
                before,
                GUARD_DEADLINE,
                GUARD_POLL,
            )
            .await?;
            for (text, undo) in &texts {
                self.paste(&text.title, std::slice::from_ref(undo)).await?;
            }
            self.state_is(&id, before, "after the timers and the printed undo")
                .await?;
            self.nothing_left("after the timers and the printed undo")
                .await
        }
    }

    /// `by-hand`: on each planted machine, the commands that `seawall fix manual` prints give the same
    /// server as Seawall. The three fixes are signed with the range's approver key, applied and
    /// confirmed as `seawall-write`, and reversed after a restart. Then the printed commands of the same
    /// plans run as root through the admin channel, with a restart before their undo. The hand-made table
    /// is loaded after each command to `nftables.service`. The files with
    /// their modes and owners, the rules and the facts are the same after the change and after the
    /// restart, and as before after each undo. Last, the timers of the printed SSH and firewall
    /// commands undo a change that nobody confirmed. The machines run at the same time, because each
    /// one restarts twice. The record holds no line of this case.
    pub async fn by_hand(ctx: &mut Ctx) -> Result<Outcome, String> {
        let reader = Reader::new(ctx)?;
        let write_key = load_key(&ctx.run, Account::Write)?;
        let path = ctx.path("approver_ed25519");
        let approver = russh::keys::load_secret_key(&path, None)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let machines = planted(ctx);
        let run = async |machine: &str| {
            let case = Persist::new("by-hand", &ctx.run, &reader, machine, &write_key)?;
            let result = case.both_forms(&approver).await;
            if let Err(e) = &result {
                case.diagnose(e).await;
                let mut lines = qmp::state_lines(&ctx.run, machine, qmp::EXCHANGE).await;
                lines.extend(console::last_lines(&ctx.run, machine));
                for line in lines {
                    println!("{line}");
                }
            }
            result.map_err(|e| case.named(&e))
        };
        let result = all_of(machines.iter().map(|(machine, _)| run(machine)).collect()).await;
        result.map(|()| Outcome::Done)
    }

    /// `state-kinds`: on each planted machine, the helper keeps the state of each kind of fix in a
    /// folder of its own. A block that is signed for one kind is refused for the step of another one
    /// with `plan_mismatch`, by `apply` and by `apply cancel`, and its nonce stays unused. `apply
    /// cancel` then uses up a block of each kind. One applied plan of each kind has its state, its
    /// nonce and its name in the folders of its kind, with the owner and mode of each. `seawall-read`,
    /// `seawall-write` and `nobody` cannot open the lock. `pending` lists each plan until its reverse,
    /// and each fact is then as before. The record holds no line of this case.
    pub async fn state_kinds(ctx: &mut Ctx) -> Result<Outcome, String> {
        let reader = Reader::new(ctx)?;
        let write_key = load_key(&ctx.run, Account::Write)?;
        let path = ctx.path("approver_ed25519");
        let approver = russh::keys::load_secret_key(&path, None)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        for (machine, _) in planted(ctx) {
            let case = Persist::new("state-kinds", &ctx.run, &reader, &machine, &write_key)?;
            case.refuses_another_kind(&approver).await?;
            case.applies_each_kind(&approver).await?;
        }
        Ok(Outcome::Done)
    }

    /// `firewall-persist`: on all planted machines at the same time, `firewall_restrict_port 8080
    /// 10.0.0.0/8`, signed with the range's approver key and applied as `seawall-write` with a guard delay of
    /// 600 seconds. A restart before `confirm` removes the rule. After `confirm`, the rule outlasts a
    /// restart, where the boot unit loads it before the network services start, and a start, a
    /// reload, a restart and a stop of `nftables.service`. It also outlasts a restart with
    /// `nftables.service` and a firewall that conflicts with it enabled, and that firewall starts.
    /// After `reverse` and a restart, neither the table nor its file nor its mark is left. The case
    /// sets the firewall plants of the machine aside and puts them back at its end. A failure on one
    /// machine does not stop the others. After a failure, the case
    /// prints the state of the machine: what its guest agent says, what QEMU says and its last console
    /// lines. The record holds no line of this case.
    pub async fn firewall_persist(ctx: &mut Ctx) -> Result<Outcome, String> {
        on_each_planted(ctx, "firewall-persist", async |case, approver| {
            case.steps(approver).await
        })
        .await
    }

    /// `firewall-reads`: on all planted machines at the same time, the step of `firewall-persist`, applied
    /// and confirmed. The helper then reads the port right in 2000 reads while the table is replaced again
    /// and again. After `reverse`, the port is open. The case sets the firewall plants aside and prints the
    /// state after a failure as `firewall-persist` does, and restarts no machine. The record holds no line
    /// of this case.
    pub async fn firewall_reads(ctx: &mut Ctx) -> Result<Outcome, String> {
        on_each_planted(ctx, "firewall-reads", async |case, approver| {
            case.read_steps(approver).await
        })
        .await
    }

    /// Runs the steps on all planted machines at the same time, each with its port open before. After a
    /// failure, it prints the state of that machine.
    async fn on_each_planted(
        ctx: &Ctx,
        name: &'static str,
        steps: impl AsyncFn(&Persist<'_>, &PrivateKey) -> Result<(), String>,
    ) -> Result<Outcome, String> {
        let reader = Reader::new(ctx)?;
        let write_key = load_key(&ctx.run, Account::Write)?;
        let path = ctx.path("approver_ed25519");
        let approver = russh::keys::load_secret_key(&path, None)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let machines = planted(ctx);
        let run = ctx.run.as_path();
        let on_each = machines.iter().map(async |(machine, _)| {
            let mut case = Persist::new(name, run, &reader, machine, &write_key)?;
            let result = async {
                case.starts_open().await?;
                steps(&case, &approver).await
            }
            .await;
            if let Err(e) = &result {
                case.diagnose(e).await;
            }
            // An error names the machine and the step.
            let result = result.map_err(|e| case.named(&e));
            if result.is_err() {
                let mut lines = qmp::state_lines(run, machine, qmp::EXCHANGE).await;
                lines.extend(console::last_lines(run, machine));
                for line in lines {
                    println!("{line}");
                }
            }
            result
        });
        all_of(on_each.collect()).await?;
        Ok(Outcome::Done)
    }

    /// A case of [`Reloads`]: on each planted machine, `firewall_restrict_port 8080 10.0.0.0/8`, applied
    /// and confirmed as in `firewall-persist`. Then its part of [`RELOAD_SCRIPT`] runs on all machines at
    /// the same time. No connection from an address outside the list may get through while
    /// `nftables.service` reloads and restarts, or while `load-tables` runs, and no read of `listening
    /// 8080` may give `allowed`. In `firewall-load-tables`, the script then plants failures of a load, and
    /// the boot unit must be failed while the table is missing. The case tries nothing a second time. It
    /// sets the firewall plants aside and puts them back at its end. The record holds no line of this case.
    pub async fn firewall_reload(ctx: &mut Ctx, part: Reloads) -> Result<Outcome, String> {
        let reader = Reader::new(ctx)?;
        let write_key = load_key(&ctx.run, Account::Write)?;
        let path = ctx.path("approver_ed25519");
        let approver = russh::keys::load_secret_key(&path, None)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let machines = planted(ctx);
        let plan_id = plan_id("reload");
        let mut cases = Vec::new();
        for (machine, _) in &machines {
            let mut case = Persist::new(part.case(), &ctx.run, &reader, machine, &write_key)?;
            case.starts_open().await?;
            let tables = case.set_plants_aside().await?;
            cases.push((case, tables));
        }
        let start = Instant::now();
        for (case, _) in &cases {
            case.start_reloads(&approver, part, &plan_id).await?;
        }
        let mut running: Vec<&Persist> = cases.iter().map(|(case, _)| case).collect();
        while !running.is_empty() {
            tokio::time::sleep(RELOAD_POLL).await;
            let mut left = Vec::new();
            for case in running {
                if !case.reloads_passed(part).await? {
                    left.push(case);
                }
            }
            running = left;
            if let Some(case) = running.first()
                && start.elapsed() >= RELOAD_DEADLINE
            {
                return Err(format!(
                    "{}: the script still runs after {} seconds: {}",
                    case.machine,
                    RELOAD_DEADLINE.as_secs(),
                    so_far(&case.reload_lines().await?)
                ));
            }
        }
        for (case, tables) in &cases {
            case.end_reloads(&plan_id).await?;
            case.put_plants_back(tables).await?;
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
    fn an_exported_block_is_signed_over_its_bytes() {
        use russh::keys::ssh_key::private::Ed25519Keypair;
        let folder = std::env::temp_dir().join(format!("range-test-sign-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let key = PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]));
        assert!(sign_exported(&folder, "p1", &key).is_err(), "no block");
        std::fs::write(folder.join("p1.plan"), "a block\n").unwrap();
        sign_exported(&folder, "p1", &key).unwrap();
        let signature = std::fs::read_to_string(folder.join("p1.plan.sig")).unwrap();
        let line = format!("a {}\n", key.public_key().to_openssh().unwrap());
        let file = protocol::parse::approvers::parse(line.as_bytes()).unwrap();
        assert!(protocol::sshsig::verify(b"a block\n", &signature, &file.keys).is_ok());
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[tokio::test]
    async fn a_failed_machine_stops_no_other_one() {
        let ended = std::cell::Cell::new(0);
        let machine = async |waits: usize, result: Result<(), &str>| {
            for _ in 0..waits {
                tokio::task::yield_now().await;
            }
            ended.set(ended.get() + 1);
            result.map_err(str::to_string)
        };
        let result = all_of(vec![
            machine(3, Err("a")),
            machine(0, Err("b")),
            machine(5, Ok(())),
        ])
        .await;
        assert_eq!(result.unwrap_err(), "a; and b");
        assert_eq!(ended.get(), 3);
        assert_eq!(all_of(vec![machine(1, Ok(()))]).await, Ok(()));
    }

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
    fn the_mark_of_a_declined_plan() {
        let line = |target: &str, id: &str| {
            json!({
                "target": target, "check": "c", "state": "clean",
                "not_changed_by_seawall": [{"plan_id": id, "item": null, "since": "t"}],
            })
        };
        let out =
            json!({"ok": true, "lines": [line("b", "p2"), line("a", "p1")], "fingerprint": FP});
        assert_eq!(not_changed_since(&out, "a", "c", "p1"), Ok("t".to_string()));
        for (target, check, id) in [("a", "c", "p2"), ("a", "d", "p1"), ("c", "c", "p1")] {
            assert!(not_changed_since(&out, target, check, id).is_err());
        }
    }

    #[test]
    fn a_plan_id() {
        let out = json!({"ok": true, "plan": {"check": "management-port-public", "plan_id": "p-1"}, "fingerprint": FP});
        assert_eq!(plan_id_of(&out, "management-port-public").unwrap(), "p-1");
        assert!(plan_id_of(&out, "ssh-password-login").is_err());
        // Fault: `fix-closes` goes on although the planted machine has no finding to close.
        let clean = json!({"ok": false, "error": "not_a_finding", "lines": [{"target": "a", "check": "management-port-public", "state": "clean"}], "fingerprint": FP});
        assert!(plan_id_of(&clean, "management-port-public").is_err());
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
        let ids = guard_ids();
        let [ssh_id, account_id, fw_id] = &ids;
        assert!(ssh_id.starts_with("guard-ssh-") && fw_id.starts_with("guard-fw-"));
        assert!(account_id.starts_with("guard-account-"));
        let blocks = guard_blocks("debian-planted", &host_key, &ids, 1_766_136_600);
        for block in &blocks {
            let bytes = block.to_bytes().unwrap();
            assert_eq!(PlanBlock::parse(&bytes).unwrap(), *block);
            assert_eq!(block.guard, Some(30));
            assert_eq!(block.target, "debian-planted");
            assert_eq!(block.host_key, host_key);
            assert_eq!(block.not_after, 1_766_136_600);
            assert!(String::from_utf8(bytes).unwrap().contains("\nguard 30\n"));
        }
        let nonces: BTreeSet<&str> = blocks.iter().map(|b| b.nonce.as_str()).collect();
        assert_eq!(nonces.len(), blocks.len());
        assert_eq!(
            apply_words(&blocks[0]),
            format!("apply ssh_disable_password_login {ssh_id} 30")
        );
        assert_eq!(
            apply_words(&blocks[1]),
            format!("apply account_lock guest {account_id} 30")
        );
        assert_eq!(
            apply_words(&blocks[2]),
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
    fn the_persist_block() {
        let host_key = format!("SHA256:{}", "A".repeat(43));
        let id = crate::plan_id("persist-kept");
        let block = persist_block("debian-planted", &host_key, &id, 1_766_136_600);
        let bytes = block.to_bytes().unwrap();
        assert_eq!(PlanBlock::parse(&bytes).unwrap(), block);
        assert_eq!(
            apply_words(&block),
            format!("apply firewall_restrict_port 8080 10.0.0.0/8 {id} 600")
        );
    }

    #[test]
    fn the_blocks_and_calls_of_the_kinds() {
        let host_key = format!("SHA256:{}", "A".repeat(43));
        let blocks = kind_blocks("debian-planted", &host_key, 1_766_136_600);
        for block in &blocks {
            let bytes = block.to_bytes().unwrap();
            assert_eq!(PlanBlock::parse(&bytes).unwrap(), *block);
            assert_eq!(block.guard, Some(PERSIST_DELAY));
        }
        let ids = blocks.each_ref().map(|b| b.plan_id.clone());
        assert!(ids[0].starts_with("kind-ssh-"));
        let calls = calls_of_another_kind(&blocks);
        assert_eq!(calls.len(), 6);
        for (signed, call) in &calls {
            assert_ne!(*call, apply_words(signed));
            assert!(call.ends_with(&format!(" {} 600", signed.plan_id)));
        }
        assert_eq!(
            calls[0].1,
            format!("apply account_lock guest {} 600", ids[0])
        );
        assert_eq!(
            cancel_of(&calls[0].1),
            format!("apply cancel account_lock guest {} 600", ids[0])
        );
        let paths = state_paths(&["a", "b", "c"]);
        assert_eq!(paths.len(), 18);
        for (path, form) in [
            (
                "/var/lib/seawall-target/.lock",
                "root:seawall-fix-firewall 640 regular empty file",
            ),
            (
                "/var/lib/seawall-target/account/b",
                "root:root 700 directory",
            ),
            (
                "/var/lib/seawall-pending/firewall",
                "seawall-fix-firewall:seawall-fix-firewall 755 directory",
            ),
            (
                "/var/lib/seawall-pending/ssh/a",
                "root:root 600 regular empty file",
            ),
        ] {
            assert!(paths.contains(&(path.to_string(), form)), "{path}");
        }
    }

    #[test]
    fn a_restricted_port() {
        assert!(restricted(b"non-local firewall=restricted\n"));
        assert!(restricted(b"non-local firewall=blocked\n"));
        assert!(!restricted(b"non-local firewall=allowed\n"));
        assert!(!restricted(b"not-listening\n"));
        assert!(!restricted(b""));
    }

    #[test]
    fn the_network_services_of_the_boot_unit() {
        let unit = include_str!("../../../helper/seawall-firewall.service");
        let named: Vec<&str> = unit
            .lines()
            .find_map(|line| line.strip_prefix("Before="))
            .unwrap()
            .split_whitespace()
            .filter(|unit| *unit != "shutdown.target")
            .collect();
        assert_eq!(named, NETWORK_SERVICES);
    }

    #[test]
    fn the_stand_in_conflicts_with_nftables() {
        for line in [
            "Conflicts=nftables.service",
            "Before=network-pre.target",
            // Without it, the unit is in an ordering cycle on a machine with cloud-init.
            "DefaultDependencies=no",
            "WantedBy=multi-user.target",
        ] {
            assert!(STAND_IN_UNIT.lines().any(|l| l == line), "{line}");
        }
        assert!(!NETWORK_SERVICES.contains(&STAND_IN));
    }

    #[test]
    fn a_table_that_came_before_the_network() {
        let check = |starts: [Option<&str>; 2]| {
            let [networkd, networking] = starts.map(|t| t.map(str::to_string));
            let starts = [
                ("systemd-networkd.service", networkd),
                ("networking.service", networking),
            ];
            came_before_the_network(&starts, "seawall-p1")
        };
        let there = "table inet filter\ntable inet seawall-p1\n";
        assert_eq!(check([Some(there), None]), Ok(()));
        assert_eq!(
            check([Some(there), Some("table inet seawall-p1\n")]),
            Ok(())
        );
        for starts in [
            // No service started, or the drop-ins did not work.
            [None, None],
            [Some(""), None],
            [Some(there), Some("")],
            [Some("table inet seawall-p10\n"), None],
            [Some("table ip seawall-p1\n"), None],
        ] {
            assert!(check(starts).is_err(), "{starts:?}");
        }
    }

    #[test]
    fn the_drop_in_of_the_first_start() {
        assert_eq!(
            first_start_drop_in("dhcpcd.service"),
            "[Service]\nExecStartPre=+-/bin/sh -c '[ -e /run/seawall-range-first-dhcpcd.service ] \
             || /usr/sbin/nft list tables > /run/seawall-range-first-dhcpcd.service'\n"
        );
    }

    #[test]
    fn the_counts_of_the_reads() {
        let add = |outputs: &[&str]| {
            let mut counts = ReadCounts::default();
            for output in outputs {
                counts.add(output.as_bytes())?;
            }
            Ok::<ReadCounts, String>(counts)
        };
        let good = "reads=500 failed=0 wrong=0 replaced=130\n\n\n";
        assert_eq!(add(&[good; 4]).unwrap().check(), Ok(()));
        // A fault that no later run can mend ends the runs.
        let run = "reads=100 failed=0 wrong=0 replaced=30\n\n\n";
        assert!(!add(&[run; 2]).unwrap().is_lost(2));
        assert_eq!(add(&[run; READ_RUNS as usize]).unwrap().check(), Ok(()));
        for bad in [
            "reads=100 failed=1 wrong=0 replaced=30\nno\n\n",
            "reads=100 failed=0 wrong=1 replaced=30\n\nnot-listening\n",
            "reads=99 failed=0 wrong=0 replaced=30\n\n\n",
        ] {
            assert!(add(&[run, bad]).unwrap().is_lost(2), "{bad:?}");
        }
        for (outputs, want) in [
            (
                vec![
                    good,
                    good,
                    "reads=500 failed=2 wrong=1 replaced=130\nseawall-helper: first\nnon-local firewall=allowed\n",
                    "reads=500 failed=1 wrong=1 replaced=130\nseawall-helper: second\nnot-listening\n",
                ],
                "2000 reads beside 520 replacements of the table, 3 failed and 2 not restricted: \
                 the first error is \"seawall-helper: first\", \
                 the first wrong value is \"non-local firewall=allowed\"",
            ),
            (
                vec![
                    good,
                    good,
                    good,
                    "reads=499 failed=0 wrong=0 replaced=130\n\n\n",
                ],
                "1999 reads beside 520 replacements of the table, 0 failed and 0 not restricted: not 2000 reads",
            ),
            (
                vec![
                    good,
                    good,
                    good,
                    "reads=500 failed=0 wrong=0 replaced=109\n\n\n",
                ],
                "2000 reads beside 499 replacements of the table, 0 failed and 0 not restricted: under 500 replacements",
            ),
            // Runs that their time cut short.
            (
                vec!["reads=25 failed=25 wrong=0 replaced=2000\nseawall-helper: first\n\n"; 4],
                "100 reads beside 8000 replacements of the table, 100 failed and 0 not restricted: \
                 the first error is \"seawall-helper: first\", not 2000 reads",
            ),
        ] {
            assert_eq!(add(&outputs).unwrap().check().unwrap_err(), want);
        }
        for bad in [
            "",
            "reads=500 failed=0 wrong=0\n",
            "reads=500 failed=x wrong=0 replaced=1\n",
            "failed=0 reads=500 wrong=0 replaced=1\n",
        ] {
            assert!(add(&[bad]).unwrap_err().contains("no counts"), "{bad:?}");
        }
    }

    /// The script with stand-ins for the helper and `nft`: every third read fails and every fourth
    /// one finds the port open. Linux only, for its `timeout`.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_read_script_counts_what_the_helper_says() {
        let folder = crate::tools::Scratch::new().unwrap();
        let path = |name: &str| folder.path.join(name).display().to_string();
        let program = |name: &str, body: &str| {
            std::fs::write(folder.path.join(name), format!("#!/bin/sh\n{body}")).unwrap();
            crate::tools::set_mode(&folder.path.join(name), 0o755).unwrap();
        };
        program(
            "helper",
            &format!(
                "[ \"$*\" = 'inspect listening 8080' ] || exit 64\nn=$(($(cat {0}) + 1))\necho $n >{0}\n\
                 [ $((n % 3)) != 0 ] || {{ echo \"cannot read $n\" >&2; echo more >&2; exit 1; }}\n\
                 [ $((n % 4)) != 0 ] || {{ echo \"non-local firewall=allowed\"; exit; }}\n\
                 echo 'non-local firewall=restricted'\n",
                path("n")
            ),
        );
        program(
            "nft",
            &format!("[ \"$1 $2\" = '-f {0}' ] && echo x >>{0}\n", path("table")),
        );
        std::fs::write(folder.path.join("n"), "0\n").unwrap();
        let script = READ_SCRIPT.replace("/run/", &format!("{}/", folder.path.display()));
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", &script, "sh"])
            .args([path("table"), "12".into(), path("helper"), path("nft")])
            .arg("50")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let mut counts = ReadCounts::default();
        counts.add(&out.stdout).unwrap();
        assert_eq!((counts.reads, counts.failed, counts.wrong), (12, 4, 2));
        assert_eq!(counts.error, "cannot read 3");
        assert_eq!(counts.value, "non-local firewall=allowed");
        assert!(counts.replaced > 0);
        // The writer has ended, and the script removed its folder.
        let table = || std::fs::read(folder.path.join("table")).unwrap().len();
        let size = table();
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert_eq!(table(), size);
        let left = std::fs::read_dir(&folder.path).unwrap().count();
        assert_eq!(left, 4);
    }

    /// Reads that take long and fail: the script ends at its time limit, with its counts so far and
    /// the first error. Linux only, for its `timeout` and `/proc/uptime`.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_read_script_stops_at_its_time_limit() {
        let folder = crate::tools::Scratch::new().unwrap();
        let path = |name: &str| folder.path.join(name).display().to_string();
        for (name, body) in [
            ("helper", "sleep 0.2\necho 'cannot read' >&2\nexit 1\n"),
            ("nft", "exit 0\n"),
        ] {
            std::fs::write(folder.path.join(name), format!("#!/bin/sh\n{body}")).unwrap();
            crate::tools::set_mode(&folder.path.join(name), 0o755).unwrap();
        }
        let script = READ_SCRIPT.replace("/run/", &format!("{}/", folder.path.display()));
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", &script, "sh"])
            .args([path("table"), "1000".into(), path("helper"), path("nft")])
            .arg("2")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let mut counts = ReadCounts::default();
        counts.add(&out.stdout).unwrap();
        // 1000 reads take 200 seconds.
        assert!(counts.reads > 0 && counts.reads < 100, "{counts}");
        assert_eq!((counts.failed, counts.wrong), (counts.reads, 0));
        assert_eq!(counts.error, "cannot read");
        // A slow machine also makes too few replacements, and that fault then ends the error.
        assert!(
            counts.check().unwrap_err().contains("not 2000 reads"),
            "{counts}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_for_the_timers() {
        // The answer of the range machine in the moment of the removal, with its line feed.
        const GONE: &str = "debian-planted as seawall-read: inspect ssh_password_login exited \
            Some(1): seawall-helper: cannot read ssh_password_login: an sshd configuration file \
            cannot be read\n";
        let state = |files: &str, fact: &str| {
            vec![
                ("the files".to_string(), files.to_string()),
                ("inspect ssh_password_login".to_string(), fact.to_string()),
            ]
        };
        let before = state("none", "enabled");
        let undone = Ok(state("the rules file", "enabled"));
        let changed = Ok(state("the rules file", "disabled"));
        let gone = Err(GONE.to_string());
        let failed = Err(
            "debian-planted as seawall-read: inspect ssh_password_login exited Some(1): \
            seawall-helper: cannot read ssh_password_login: sshd -T failed\n"
                .to_string(),
        );
        let other = Err(format!("{}: connection refused\n", GONE.trim_end()));
        let limit = "the timers did not undo the change in 120 seconds: ";
        // The first answer, the answer of every later look, the parts of the error, and the looks.
        for (first, later, want, looks) in [
            (&gone, &undone, None, 2),
            (&failed, &undone, None, 2),
            (&other, &undone, Some(["read: connection refused", ""]), 1),
            (&gone, &gone, Some([limit, GONE.trim_end()]), 25),
            (&changed, &changed, Some([limit, "\"disabled\""]), 25),
        ] {
            let looked = std::cell::Cell::new(0);
            let look = async || {
                looked.set(looked.get() + 1);
                if looked.get() == 1 { first } else { later }.clone()
            };
            let (limit, pause) = (Duration::from_secs(120), Duration::from_secs(5));
            let result = wait_for_timers("debian-planted", look, &before, limit, pause).await;
            match (&result, want) {
                (Ok(()), None) => {}
                (Err(e), Some(parts)) if parts.iter().all(|part| e.contains(part)) => {}
                _ => panic!("{first:?}, then {later:?}: {result:?}"),
            }
            assert_eq!(looked.get(), looks, "{first:?}, then {later:?}");
        }
    }

    /// Runs [`diagnose`] with one answer for each command, and gives the printed lines and the
    /// commands that ran.
    fn diagnosed(
        answers: Vec<Result<Exec, String>>,
        connects: usize,
    ) -> (Vec<String>, Vec<String>) {
        let printed = std::cell::RefCell::new(Vec::new());
        let ran = std::cell::RefCell::new(Vec::new());
        let left = std::cell::Cell::new(connects);
        let answers = std::cell::RefCell::new(answers.into_iter());
        let run = diagnose(
            "the first message",
            async || {
                assert_eq!(printed.borrow()[0], "the first message");
                match left.get() {
                    0 => Err("no guest agent answered".to_string()),
                    n => {
                        left.set(n - 1);
                        Ok(())
                    }
                }
            },
            async |(), path: &str, args: &[&str]| {
                ran.borrow_mut().push(format!("{path} {}", args.join(" ")));
                answers.borrow_mut().next().unwrap()
            },
            |line| printed.borrow_mut().push(line.to_string()),
        );
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(run);
        (printed.into_inner(), ran.into_inner())
    }

    #[test]
    fn the_diagnostics_keep_the_first_message() {
        let commands = DIAGNOSTICS.map(|(path, args)| format!("{path} {}", args.join(" ")));
        let run = |exit, stdout: &str, stderr: &str| {
            Ok(Exec {
                exit,
                stdout: stdout.into(),
                stderr: stderr.into(),
            })
        };
        let mut answers = vec![
            run(0, "lo UNKNOWN\nens3\tDOWN\u{1b}[0m\n", ""),
            Err("the agent cut the output (out-truncated)".to_string()),
            run(1, "", "no\u{1b}[31m\n"),
        ];
        answers.resize_with(commands.len(), || run(0, "", ""));
        let (printed, ran) = diagnosed(answers, commands.len());
        assert_eq!(ran, commands);
        let mut want = vec![
            "the first message".to_string(),
            format!("{}:", commands[0]),
            "  lo UNKNOWN".to_string(),
            "  ens3 DOWN [0m".to_string(),
            format!("{}: the agent cut the output (out-truncated)", commands[1]),
            format!("{} exited 1: no [31m", commands[2]),
        ];
        want.extend(commands[3..].iter().map(|command| format!("{command}:")));
        assert_eq!(printed, want);
        let lost = "no diagnostics from here on: no guest agent answered";
        let (printed, ran) = diagnosed(Vec::new(), 0);
        assert_eq!(ran, Vec::<String>::new());
        assert_eq!(printed, ["the first message", lost]);
        let (printed, ran) = diagnosed(vec![run(0, "", "")], 1);
        assert_eq!(ran, commands[..1]);
        assert_eq!(printed.last().unwrap(), lost);
    }

    #[test]
    fn the_result_of_the_reloads() {
        const PASSED: &str = "Result=success\nSubState=exited";
        let phases = "control rounds=20 through=9\nidle reload rounds=300 through=0\n";
        let finished = format!("{phases}end\n");
        assert_eq!(
            reload_result(PASSED, &finished),
            Ok(Some(phases.lines().map(str::to_string).collect()))
        );
        // It still runs, whatever the file holds.
        for text in ["", phases, &finished] {
            assert_eq!(
                reload_result("SubState=running\nResult=success\n", text),
                Ok(None)
            );
        }
        // A file that is cut or empty, and a script that failed or that systemd ended.
        let failed = format!("{phases}fail idle restart: the port was open\n");
        for (unit, text, want) in [
            (PASSED, phases, "idle reload rounds=300 through=0"),
            (PASSED, finished.trim_end(), "idle reload rounds=300"),
            (PASSED, "", "it wrote no phase"),
            (
                "Result=exit-code\nSubState=failed",
                &failed,
                "port was open",
            ),
            ("Result=timeout\nSubState=failed", phases, "\"timeout\""),
            ("Result=timeout\nSubState=failed", &finished, "\"timeout\""),
            ("Result=success\nSubState=dead", &finished, "\"dead\""),
            ("", &finished, "the state \"\""),
        ] {
            let error = reload_result(unit, text).unwrap_err();
            assert!(error.contains(want), "{unit:?} {text:?}: {error}");
        }
        assert_eq!(so_far("a\nb\n"), "a; b");
    }

    /// Fault: the split of the reloads into cases loses a phase, a round or a fault, or runs one twice. The
    /// list holds what the one script did before the split.
    #[test]
    fn the_reload_cases_hold_every_round_and_fault_once() {
        let mut all: Vec<&str> = Vec::new();
        let mut addresses: Vec<&str> = Vec::new();
        for part in Reloads::ALL {
            let (control, rest) = part.plan().split_first().unwrap();
            // Each case shows by itself that it can see a gap.
            let (control, from) = control.split_once(" from=").unwrap();
            let want = "control rounds=20 verb=reload connecting=1 readers=0 burning=no";
            assert_eq!(control, want, "{part:?}");
            // An address that got through in a control can get through later with no gap.
            let after = rest.iter().filter_map(|line| line.split_once(" from="));
            let mut used: Vec<&str> = after.map(|(_, from)| from).collect();
            used.dedup();
            used.push(from);
            for from in used {
                assert!(!addresses.contains(&from), "{part:?} {from}");
                addresses.push(from);
            }
            all.extend(rest);
        }
        assert_eq!(
            all,
            [
                "idle reload rounds=300 verb=reload connecting=1 readers=1 burning=no from=198.51.100.3",
                "idle restart rounds=40 verb=restart connecting=1 readers=1 burning=no from=198.51.100.3",
                "load reload rounds=300 verb=reload connecting=1 readers=1 burning=yes from=198.51.100.11",
                "load restart rounds=40 verb=restart connecting=1 readers=1 burning=yes from=198.51.100.11",
                "load-tables rounds=2000 verb=load-tables connecting=1 readers=4 burning=no from=198.51.100.19",
                "bad file ok",
                "include ok",
                "missing helper ok",
                "held lock ok",
                "operator drop in ok",
                "old drop in alone ok",
                "second command ok",
                "operator path ok",
                "relative include ok",
                "wrong rights ok",
                "changed rules ok",
            ]
        );
        assert_eq!(READS_PER_RUN * READ_RUNS, 2000);
        for part in Reloads::ALL {
            assert!(crate::CASES.contains(&part.case()), "{part:?}");
        }
    }

    /// Fault: a case runs the part of another case, which passes against its own plan, and its own part runs nowhere.
    #[test]
    fn each_reload_case_runs_its_own_part() {
        for (case, part) in [
            ("firewall-reload-idle", Reloads::Idle),
            ("firewall-reload-busy", Reloads::Busy),
            ("firewall-load-tables", Reloads::LoadTables),
        ] {
            assert_eq!(part.case(), case);
            let arm = format!(
                "\n            \"{case}\" => fixes::linux::firewall_reload(ctx, Reloads::{part:?}).await,\n"
            );
            assert_eq!(include_str!("main.rs").matches(&arm).count(), 1, "{case}");
        }
    }

    /// Fault: the script does other rounds or faults than the case expects.
    #[test]
    fn the_reload_script_has_the_plan_of_each_case() {
        for part in Reloads::ALL {
            let out = std::process::Command::new("python3")
                .args(["-I", "-c", RELOAD_SCRIPT, "--plan", part.part()])
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            let lines = String::from_utf8(out.stdout).unwrap();
            assert_eq!(lines.lines().collect::<Vec<_>>(), part.plan(), "{part:?}");
        }
    }

    /// Faults: the script leaves out rounds, the control, a fault or a process, or runs another command, and
    /// reports the plan all the same. `reload_fake.py` runs each part and prints what the script said and what it
    /// saw the script do.
    #[test]
    fn the_reload_script_does_what_it_reports() {
        for part in Reloads::ALL {
            let fake = include_str!("reload_fake.py");
            let out = std::process::Command::new("python3")
                .args(["-I", "-c", fake, RELOAD_SCRIPT, part.part()])
                .output()
                .unwrap();
            assert!(out.status.success(), "{part:?}: {out:?}");
            let text = String::from_utf8(out.stdout).unwrap();
            let lines = |start: &str| -> Vec<String> {
                let lines = text.lines().filter_map(|line| line.strip_prefix(start));
                lines.map(str::to_string).collect()
            };
            assert_eq!(part.went_through(&lines("said ")), Ok(()), "{part:?}");
            // The fake sees no names of phases.
            let plan = part.plan().iter().map(|line| {
                let at = line.find(" rounds=").map_or(0, |at| at + 1);
                line[at..].to_string()
            });
            assert_eq!(lines("saw "), plan.collect::<Vec<_>>(), "{part:?}");
        }
    }

    /// Fault: a script that ends well without one of its phases or faults passes, or one that counted something
    /// else than the plan has.
    #[test]
    fn a_reload_case_misses_a_lost_phase_or_fault() {
        let reported = |plan: &[&str]| -> Vec<String> {
            let mut lines = vec!["wrong rights, reload: port=allowed".to_string()];
            lines.extend(plan.iter().map(|line| match line.contains(" rounds=") {
                true => format!("{line} connections=9000 through=0 seconds=5"),
                false => line.to_string(),
            }));
            lines
        };
        for part in Reloads::ALL {
            let plan = part.plan();
            assert_eq!(part.went_through(&reported(plan)), Ok(()));
            for at in 0..plan.len() {
                let mut fewer = plan.to_vec();
                let lost = fewer.remove(at);
                let error = part.went_through(&reported(&fewer)).unwrap_err();
                assert!(error.contains(lost), "{error}");
                let mut twice = plan.to_vec();
                twice.insert(at, lost);
                assert!(part.went_through(&reported(&twice)).is_err(), "{lost}");
                for word in lost.split(' ').filter(|word| word.contains('=')) {
                    let (key, _) = word.split_once('=').unwrap();
                    let other = lost.replace(word, &format!("{key}=1000"));
                    let mut changed = plan.to_vec();
                    changed[at] = &other;
                    let error = part.went_through(&reported(&changed)).unwrap_err();
                    assert!(error.contains(&other), "{error}");
                }
            }
        }
        let other = reported(Reloads::Busy.plan());
        assert!(Reloads::Idle.went_through(&other).is_err());
    }

    /// An agent that goes silent, as on a machine that goes down, ends neither the restart call nor a
    /// read of the boot id. Only their limits do. Linux only, as the admin channel is.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_silent_agent_does_not_hold_a_restart() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::time::timeout;

        const LIMIT: Duration = Duration::from_millis(200);
        // Far above the limit, and far below what the agent client waits by itself.
        const BOUND: Duration = Duration::from_secs(15);

        let folder = crate::tools::Scratch::new().unwrap();
        let agent = |name: &str, syncs: bool| {
            let socket = folder.path.join(name);
            let listener = tokio::net::UnixListener::bind(&socket).unwrap();
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let mut lines = BufReader::new(stream).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let command: Value = serde_json::from_str(&line).unwrap();
                        let value = match command["execute"].as_str() {
                            Some("guest-sync") if syncs => command["arguments"]["id"].clone(),
                            Some("guest-exec") => json!({ "pid": 1 }),
                            _ => continue,
                        };
                        let answer = format!("{}\n", json!({ "return": value }));
                        let stream = lines.get_mut().get_mut();
                        stream.write_all(answer.as_bytes()).await.unwrap();
                    }
                }
            });
            socket
        };

        let socket = agent("stops", true);
        let mut connected = crate::agent::Agent::connect(&socket, "m").await.unwrap();
        let call = timeout(BOUND, linux::call_restart(&mut connected, LIMIT)).await;
        let socket = agent("silent", false);
        let read = timeout(BOUND, linux::boot_id_within(&socket, "m", LIMIT)).await;
        assert!(call.is_ok(), "the restart call waits for its answer");
        let error = read.expect("the read ends").unwrap_err();
        assert!(error.contains("no boot id within"), "{error}");
    }

    #[test]
    fn a_boot_id() {
        let id = "0f3a1c52-7d0e-4b1c-9a55-2f1f6f0c9e11";
        assert_eq!(boot_id(format!("{id}\n").as_bytes()).unwrap(), id);
        for bad in ["", "\n", "0f3a1c52", &id.to_uppercase(), &format!("{id}0")] {
            assert!(boot_id(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_facts() {
        assert_eq!(
            fact_of("default-account-unlocked"),
            "inspect account_state guest"
        );
        assert_eq!(shown(b"enabled\n"), "enabled");
    }
}
