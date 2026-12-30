//! The cases of the way in: `way-in`, `way-in-cut` and `way-in-old`. They show on real machines what
//! the unit tests of the helper show with a socket pair and `scripts/tests/test_helper_units.sh` with
//! the text of the units: who reaches which socket, what a cut answer and a broken connection leave,
//! and that the way in of an earlier version is refused. The scripts that run on a machine are in
//! `way_in/`. The checks of their output are portable, with unit tests. The cases are Linux only, as
//! the range is.

/// The look at the sockets, of step 7 of helper/install.md.
pub const LOOK_SCRIPT: &str = include_str!("way_in/look.sh");
/// The connections of each account to the four inner sockets.
pub const INNER_SCRIPT: &str = include_str!("way_in/inner.sh");
/// The tries of an account to change its key file.
pub const KEYS_SCRIPT: &str = include_str!("way_in/keys.sh");
/// The kill of a service that runs.
pub const KILLED_SCRIPT: &str = include_str!("way_in/killed.sh");
/// 300 connections in a row.
pub const BURST_SCRIPT: &str = include_str!("way_in/burst.pl");
/// The way in of an earlier version, and its end.
pub const OLD_SCRIPT: &str = include_str!("way_in/old.sh");
pub const BACK_SCRIPT: &str = include_str!("way_in/back.sh");

/// The rule of an earlier version, `/etc/sudoers.d/seawall`.
pub const OLD_RULE: &str = "\
seawall-read ALL=(root) NOPASSWD: /usr/local/sbin/seawall-helper inspect, /usr/local/sbin/seawall-helper inspect *
seawall-write ALL=(root) NOPASSWD: /usr/local/sbin/seawall-helper apply, /usr/local/sbin/seawall-helper apply *, /usr/local/sbin/seawall-helper confirm, /usr/local/sbin/seawall-helper confirm *, /usr/local/sbin/seawall-helper reverse, /usr/local/sbin/seawall-helper reverse *, /usr/local/sbin/seawall-helper inspect helper_checksum
";

/// The reason of the helper for each call of the old way in.
pub const OLD_REASON: &str =
    "this way in is from an earlier version: do \"Replace an earlier helper\" in helper/install.md";

/// What [`LOOK_SCRIPT`] prints on a machine whose way in is whole.
pub const LOOK: &str = "\
enabled
enabled
enabled
enabled
enabled
enabled
enabled
enabled
enabled
enabled
active
active
active
active
active
active
active
active
active
active
/run/seawall-target/check-root.sock root seawall-check 660
/run/seawall-target/check.sock root seawall-read 660
/run/seawall-target/files.sock root seawall-check 660
/run/seawall-target/fix-account.sock root seawall-write 660
/run/seawall-target/fix-firewall.sock root seawall-write 660
/run/seawall-target/fix-ssh.sock root seawall-write 660
/run/seawall-target/guard-firewall.sock seawall-fix-firewall root 600
/run/seawall-target/guard-ssh.sock root root 600
/run/seawall-target/read-firewall.sock root seawall-check 660
/run/seawall-target/read-ssh.sock root seawall-check 660
";

/// What [`INNER_SCRIPT`] prints: only the check service reaches the inner sockets. The front has no
/// words for them, so the script connects by itself.
pub const INNER: &str = "\
files seawall-read no
files seawall-write no
files seawall-files no
files nobody no
files seawall-check yes
check-root seawall-read no
check-root seawall-write no
check-root seawall-files no
check-root nobody no
check-root seawall-check yes
read-ssh seawall-read no
read-ssh seawall-write no
read-ssh seawall-files no
read-ssh nobody no
read-ssh seawall-check yes
read-firewall seawall-read no
read-firewall seawall-write no
read-firewall seawall-files no
read-firewall nobody no
read-firewall seawall-check yes
";

/// What [`KEYS_SCRIPT`] prints when no try worked.
pub fn keys_of_root(account: &str) -> String {
    let login = format!("/etc/seawall-target/login/{account}");
    format!(
        "{login} root {account} 750\n{login}/.ssh root {account} 750\n{login}/.ssh/authorized_keys root {account} 640\n"
    )
}

/// One call of the front as an account, with no standard input: the words, and the exit code and the
/// text on standard error that show how far it came.
#[derive(Debug, PartialEq, Eq)]
pub struct Reach {
    pub account: &'static str,
    pub words: &'static str,
    pub exit: i64,
    pub stderr: String,
}

/// A call to each outer socket as each of the two accounts and as `nobody`. An account of the socket gets an
/// answer of the service, and every other one gets no connection.
pub fn reaches() -> Vec<Reach> {
    // The answer of the service to a call that changes nothing.
    let sockets = [
        ("check", "inspect os_release", 0, ""),
        (
            "fix-ssh",
            "apply ssh_disable_password_login way-in 30",
            64,
            "seawall-helper: refused: signature_missing\n",
        ),
        (
            "fix-account",
            "apply account_lock guest way-in 30",
            64,
            "seawall-helper: refused: signature_missing\n",
        ),
        (
            "fix-firewall",
            "apply firewall_restrict_port 8080 10.0.0.0/8 way-in 30",
            64,
            "seawall-helper: refused: signature_missing\n",
        ),
    ];
    let mut out = Vec::new();
    for account in ["seawall-read", "seawall-write", "nobody"] {
        for (socket, words, exit, stderr) in sockets {
            let owner = if socket == "check" {
                "seawall-read"
            } else {
                "seawall-write"
            };
            let (exit, stderr) = if account == owner {
                (exit, stderr.to_string())
            } else {
                let why = "Permission denied (os error 13)";
                let path = format!("/run/seawall-target/{socket}.sock");
                (1, format!("seawall-helper: cannot reach {path}: {why}\n"))
            };
            out.push(Reach {
                account,
                words,
                exit,
                stderr,
            });
        }
    }
    out
}

/// Checks the output of [`KILLED_SCRIPT`]: the limit of 5 minutes, exit 4, and one line that says that
/// the result is unknown.
pub fn killed(output: &str) -> Result<(), String> {
    let lines: Vec<&str> = output.lines().collect();
    match lines.as_slice() {
        ["RuntimeMaxUSec=5min", "exit 4", said]
            if said.starts_with(
                "seawall-helper: the answer of /run/seawall-target/fix-account.sock is cut, so the result is unknown: ",
            ) =>
        {
            Ok(())
        }
        _ => Err(format!("a killed service gave {output:?}")),
    }
}

/// The unread bytes of all connections in the output of `ss -Hx`.
pub fn unread_bytes(sockets: &str) -> u64 {
    let unread = |line: &str| line.split_whitespace().nth(2)?.parse::<u64>().ok();
    sockets.lines().filter_map(unread).sum()
}

/// The most seconds that the 300 connections may take. A slower run does not reach the trigger limit,
/// so it shows nothing.
const BURST_LIMIT: f64 = 2.0;

/// Checks the output of [`BURST_SCRIPT`].
pub fn burst(output: &str) -> Result<(), String> {
    match output.trim_end().parse::<f64>() {
        Ok(seconds) if (0.0..=BURST_LIMIT).contains(&seconds) => Ok(()),
        Ok(seconds) => Err(format!("300 connections took {seconds} seconds")),
        Err(_) => Err(format!("the burst printed {output:?}")),
    }
}

#[cfg(target_os = "linux")]
pub mod linux {
    //! The cases on the range.

    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use russh::keys::PrivateKey;

    use super::{
        BACK_SCRIPT, BURST_SCRIPT, INNER, INNER_SCRIPT, KEYS_SCRIPT, KILLED_SCRIPT, LOOK,
        LOOK_SCRIPT, OLD_REASON, OLD_RULE, OLD_SCRIPT, burst, keys_of_root, killed, reaches,
        unread_bytes,
    };
    use crate::agent::{Agent, Exec};
    use crate::fixes::linux::{GUARD_DEADLINE, Reader, VALID_FOR, now, planted};
    use crate::fixes::{
        LOCK, REVERSIBLE, all_of, apply_words, guard_blocks, guard_ids, lists, shown,
    };
    use crate::linux::{Session, admin_socket, approver_key, load_key};
    use crate::tools::{Ctx, Outcome, Role};
    use crate::{
        Account, Target, check_refusal, host_key_fingerprint, plan_id, signed_input, with_put_back,
    };

    const HELPER: &str = "/usr/local/sbin/seawall-helper";

    /// How long the socket may take to answer after the 300 connections.
    const ANSWER_DEADLINE: Duration = Duration::from_secs(30);

    /// How long an instance may take to start, and a change to appear.
    const APPEAR_DEADLINE: Duration = Duration::from_secs(30);

    const POLL: Duration = Duration::from_millis(500);

    /// The admin channel of one machine.
    pub struct Machine {
        name: String,
        socket: PathBuf,
    }

    impl Machine {
        pub fn new(ctx: &Ctx, name: &str) -> Result<Machine, String> {
            Ok(Machine {
                name: name.to_string(),
                socket: admin_socket(&ctx.run, name)?,
            })
        }

        pub fn name(&self) -> &str {
            &self.name
        }

        /// The error with the name of the machine at its start. Most errors have it already.
        pub fn named(&self, error: String) -> String {
            if error.starts_with(&self.name) {
                error
            } else {
                format!("{}: {error}", self.name)
            }
        }

        async fn exec(&self, path: &str, args: &[&str]) -> Result<Exec, String> {
            Agent::connect(&self.socket, &self.name)
                .await?
                .exec(path, args)
                .await
        }

        /// The standard output of a program that must exit 0.
        async fn root(&self, path: &str, args: &[&str]) -> Result<String, String> {
            let run = self.exec(path, args).await?;
            let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
            if run.exit != 0 {
                return Err(format!(
                    "{}: {path} exited {}: {} {}",
                    self.name,
                    run.exit,
                    crate::tools::head(&run.stdout, 300),
                    crate::tools::head(&run.stderr, 300)
                ));
            }
            Ok(stdout)
        }

        /// A shell script of `way_in/`, `check_service/` or `setup/`, with its words if it takes some.
        pub async fn script(&self, script: &str, words: &[&str]) -> Result<String, String> {
            let mut args = vec!["-c", script, "sh"];
            args.extend_from_slice(words);
            self.root("/bin/sh", &args).await
        }

        /// The front as the account, with no standard input.
        pub async fn ask(&self, account: &str, words: &str) -> Result<Exec, String> {
            let mut args = vec!["-u", account, "--", HELPER, "ask"];
            args.extend(words.split(' '));
            self.exec("/usr/sbin/runuser", &args).await
        }

        /// Step 7 of helper/install.md: the state, group and mode of the sockets, and one call
        /// through the socket of the checks.
        pub async fn install_is_whole(&self) -> Result<(), String> {
            let seen = self.exec("/bin/sh", &["-c", LOOK_SCRIPT]).await?;
            let text = String::from_utf8_lossy(&seen.stdout);
            if text != LOOK {
                return Err(format!("{}: the sockets are {text:?}", self.name));
            }
            let run = self.ask("seawall-read", "inspect approver_keys").await?;
            if run.exit != 0 || run.stdout.is_empty() {
                return Err(format!(
                    "{}: approver_keys through the socket exited {}: {}",
                    self.name,
                    run.exit,
                    crate::tools::head(&run.stderr, 300)
                ));
            }
            Ok(())
        }

        /// Each account reaches only its own sockets.
        async fn sockets_keep_accounts_apart(&self) -> Result<(), String> {
            for want in reaches() {
                let run = self.ask(want.account, want.words).await?;
                let stderr = String::from_utf8_lossy(&run.stderr);
                if run.exit != want.exit || stderr != want.stderr {
                    return Err(format!(
                        "{}: {:?} as {} exited {} with {stderr:?}, not {} with {:?}",
                        self.name, want.words, want.account, run.exit, want.exit, want.stderr
                    ));
                }
            }
            let seen = self.script(INNER_SCRIPT, &[]).await?;
            if seen != INNER {
                return Err(format!("{}: the inner sockets gave {seen:?}", self.name));
            }
            Ok(())
        }

        /// No account can change its key file or its login folder.
        async fn keys_belong_to_root(&self) -> Result<(), String> {
            for account in Account::ALL.map(Account::user) {
                let seen = self.script(KEYS_SCRIPT, &[account]).await?;
                if seen != keys_of_root(account) {
                    return Err(format!("{}: {seen}", self.name));
                }
            }
            Ok(())
        }

        /// 300 connections in 2 seconds leave the socket open, and it answers.
        async fn outlasts_a_burst(&self) -> Result<(), String> {
            let named = |e: String| format!("{}: {e}", self.name);
            let args = [
                "-u",
                "seawall-read",
                "--",
                "/usr/bin/perl",
                "-e",
                BURST_SCRIPT,
            ];
            let took = self.root("/usr/sbin/runuser", &args).await?;
            burst(&took).map_err(named)?;
            let start = Instant::now();
            loop {
                let run = self.ask("seawall-read", "inspect os_release").await?;
                if run.exit == 0 {
                    break;
                }
                // While the connections of the burst are still served, a call can be over the limit.
                if start.elapsed() >= ANSWER_DEADLINE {
                    return Err(named(format!(
                        "no answer after 300 connections: {}",
                        crate::tools::head(&run.stderr, 300)
                    )));
                }
                tokio::time::sleep(POLL).await;
            }
            let args = ["is-active", "seawall-check.socket"];
            self.root("/usr/bin/systemctl", &args).await?;
            Ok(())
        }
    }

    /// `way-in`: on each machine, the check of step 7 of helper/install.md passes. Each account
    /// reaches only its own sockets, `nobody` reaches none, and no account can change its key file or
    /// its login folder. A service that is killed gives exit 4. After 300 connections in 2 seconds,
    /// the socket is active and answers.
    ///
    /// The machines run at the same time, because each step uses only the admin channel of its own machine.
    /// The connections come after that, on one machine after the other: they count only within 2 seconds, and
    /// the load of the other machines could make them slower. A failure on one machine does not stop the
    /// others at the first steps.
    pub async fn way_in(ctx: &mut Ctx) -> Result<Outcome, String> {
        let ctx = &*ctx;
        let machines = ctx
            .of(&[Role::Default, Role::Clean, Role::Planted])
            .iter()
            .map(|machine| Machine::new(ctx, &machine.name))
            .collect::<Result<Vec<Machine>, String>>()?;
        let on_each = machines
            .iter()
            .map(async |on| way_in_holds(on).await.map_err(|e| on.named(e)));
        all_of(on_each.collect()).await?;
        for on in &machines {
            on.outlasts_a_burst().await.map_err(|e| on.named(e))?;
        }
        Ok(Outcome::Done)
    }

    /// The steps of `way-in` on one machine before the 300 connections.
    async fn way_in_holds(on: &Machine) -> Result<(), String> {
        on.install_is_whole().await?;
        on.sockets_keep_accounts_apart().await?;
        on.keys_belong_to_root().await?;
        let said = on.script(KILLED_SCRIPT, &[&plan_id("way-in")]).await?;
        killed(&said)
    }

    /// The socket of the SSH fixes.
    const FIX_SOCKET: &str = "/run/seawall-target/fix-ssh.sock";

    /// The unit that holds the lock of the helper while `way-in-cut` drops the connection.
    const HOLDER: &str = "seawall-range-lock.service";

    /// `way-in-cut`: on all planted machines at the same time, `ssh_disable_password_login` with a guard
    /// delay of 30 seconds waits for the lock while its SSH connection breaks. The change is made all the
    /// same, and then the timer of the machine reverses it. A failure on one machine does not stop the
    /// others. The record holds no line of this case.
    pub async fn way_in_cut(ctx: &mut Ctx) -> Result<Outcome, String> {
        let reader = Reader::new(ctx)?;
        let write_key = load_key(&ctx.run, Account::Write)?;
        let approver = approver_key(&ctx.run)?;
        let ctx = &*ctx;
        let machines = planted(ctx);
        let on_each = machines.iter().map(async |(name, _)| {
            let on = Machine::new(ctx, name)?;
            cut_while_locked(&on, &reader, &write_key, &approver)
                .await
                .map_err(|e| on.named(e))
        });
        all_of(on_each.collect()).await?;
        Ok(Outcome::Done)
    }

    /// The case on one machine, with the start and the stop of [`HOLDER`].
    async fn cut_while_locked(
        on: &Machine,
        reader: &Reader,
        write_key: &Arc<PrivateKey>,
        approver: &PrivateKey,
    ) -> Result<(), String> {
        on.root(
            "/usr/bin/install",
            &["-d", "-m", "0700", "/var/lib/seawall-target"],
        )
        .await?;
        let args = [
            "--quiet",
            "--collect",
            "--unit",
            HOLDER,
            "--property=RuntimeMaxSec=50",
            "--property=UMask=0077",
            "/usr/bin/flock",
            LOCK,
            "/usr/bin/sleep",
            "50",
        ];
        on.root("/usr/bin/systemd-run", &args).await?;
        let result = cut(on, reader, write_key, approver).await;
        // The unit is gone after its stop in `cut`, so this only counts after an early failure.
        let stopped = on.exec("/usr/bin/systemctl", &["stop", HOLDER]).await;
        with_put_back(result, stopped.map(drop))
    }

    /// The case on one machine, whose lock [`HOLDER`] holds.
    async fn cut(
        on: &Machine,
        reader: &Reader,
        write_key: &Arc<PrivateKey>,
        approver: &PrivateKey,
    ) -> Result<(), String> {
        let check = REVERSIBLE[0].check;
        let target = reader.target(&on.name)?;
        let host_key = host_key_fingerprint(&target.host_key);
        let [block, ..] = guard_blocks(&on.name, &host_key, &guard_ids(), now()? + VALID_FOR);
        let before = reader.fact(&on.name, check).await?;
        let start = Instant::now();
        while on
            .exec("/usr/bin/flock", &["-n", LOCK, "/usr/bin/true"])
            .await?
            .exit
            == 0
        {
            if start.elapsed() >= APPEAR_DEADLINE {
                return Err(format!("{}: {HOLDER} does not hold the lock", on.name));
            }
            tokio::time::sleep(POLL).await;
        }

        let command = apply_words(&block);
        let input = signed_input(&block, approver)?;
        let mut session = Session::connect(target, Account::Write, Arc::clone(write_key)).await?;
        let started = tokio::select! {
            out = session.call(&command, Some(&input)) => Err(format!(
                "{}: {command:?} ended while the lock was held: {:?}",
                on.name,
                out.map(|o| (o.exit, shown(&o.stderr)))
            )),
            started = the_call_waits(on) => started,
        };
        // The connection goes while the service waits for the lock, before it reads the call.
        session.disconnect().await;
        started?;
        on.root("/usr/bin/systemctl", &["stop", HOLDER]).await?;

        let start = Instant::now();
        while reader.fact(&on.name, check).await? == before {
            if start.elapsed() >= APPEAR_DEADLINE {
                return Err(format!("{}: the change never came", on.name));
            }
            tokio::time::sleep(POLL).await;
        }
        let start = Instant::now();
        // sshd reloads during the reverse, so a read can fail.
        while !matches!(reader.pending(&on.name).await, Ok(p) if !lists(&p, &block.plan_id)) {
            if start.elapsed() >= GUARD_DEADLINE {
                return Err(format!("{}: the timer did not reverse the change", on.name));
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        let after = reader.fact(&on.name, check).await?;
        if after != before {
            return Err(format!(
                "{}: the fact is {:?} after the timer, not {:?}",
                on.name,
                shown(&after),
                shown(&before)
            ));
        }
        Ok(())
    }

    /// Waits until the whole call is in the socket of the SSH fix. The service takes the lock before it reads
    /// the call, so its journal has no line yet. The bytes of the call wait in the socket, and their number
    /// stays the same when the front has sent them all.
    async fn the_call_waits(on: &Machine) -> Result<(), String> {
        let start = Instant::now();
        let mut before = 0;
        loop {
            // The columns are the type, the state, the unread bytes, the unsent bytes and the address.
            let args = ["-Hxn", "state", "connected", "src", FIX_SOCKET];
            let sockets = on.root("/usr/bin/ss", &args).await?;
            let unread = unread_bytes(&sockets);
            if unread > 0 && unread == before {
                return Ok(());
            }
            before = unread;
            if start.elapsed() >= APPEAR_DEADLINE {
                return Err(format!("{}: no call waits: {sockets:?}", on.name));
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// The file on the machine that holds [`OLD_RULE`] for `old.sh`.
    const RULE_FILE: &str = "/var/lib/seawall-range/old-sudoers";

    /// `way-in-old`: the planted machine of the first chosen distribution gets the way in of an earlier
    /// version beside the new helper: the old key lines, the old rule and home folders that the
    /// accounts own. The helper refuses each call over SSH with [`OLD_REASON`], also
    /// `inspect helper_checksum`. At its end, also after a failure, the case puts the new way in back.
    pub async fn way_in_old(ctx: &mut Ctx) -> Result<Outcome, String> {
        let name = ctx.first(Role::Planted)?.name.clone();
        let on = Machine::new(ctx, &name)?;
        let reader = Reader::new(ctx)?;
        let target = reader.target(&name)?;
        let write_key = load_key(&ctx.run, Account::Write)?;
        let result = async {
            Agent::connect(&on.socket, &on.name)
                .await?
                .write_file(RULE_FILE, OLD_RULE.as_bytes())
                .await?;
            on.script(OLD_SCRIPT, &[RULE_FILE]).await?;
            old_calls(target, &reader.key, &write_key).await
        }
        .await;
        let put_back = async {
            on.script(BACK_SCRIPT, &[]).await?;
            on.install_is_whole().await?;
            reader.pending(&name).await.map(|_| ())
        }
        .await;
        with_put_back(result, put_back)?;
        Ok(Outcome::Done)
    }

    /// The calls of the old way in, each refused.
    async fn old_calls(
        target: &Target,
        read_key: &Arc<PrivateKey>,
        write_key: &Arc<PrivateKey>,
    ) -> Result<(), String> {
        let id = plan_id("way-in-old");
        let calls = [
            (
                Account::Read,
                read_key,
                vec![
                    "inspect helper_checksum".to_string(),
                    "inspect pending".into(),
                ],
            ),
            (
                Account::Write,
                write_key,
                vec![
                    "inspect helper_checksum".into(),
                    format!("apply account_lock guest {id}"),
                    format!("confirm {id}"),
                    format!("reverse {id}"),
                ],
            ),
        ];
        for (account, key, commands) in calls {
            let mut session = Session::connect(target, account, Arc::clone(key)).await?;
            let mut result = Ok(());
            for command in &commands {
                result = session.call(command, None).await.and_then(|out| {
                    check_refusal(OLD_REASON, out.exit, &out.stdout, &out.stderr).map_err(|e| {
                        format!("{}: {command:?} as {}: {e}", target.name, account.user())
                    })
                });
                if result.is_err() {
                    break;
                }
            }
            session.disconnect().await;
            result?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A socket that lets another account in must not pass as one that refuses it.
    #[test]
    fn only_the_owner_reaches_a_socket() {
        let all = reaches();
        assert_eq!(all.len(), 12);
        let open: Vec<(&str, &str)> = all
            .iter()
            .filter(|r| r.exit != 1)
            .map(|r| (r.account, r.words.split(' ').nth(1).unwrap()))
            .collect();
        assert_eq!(
            open,
            [
                ("seawall-read", "os_release"),
                ("seawall-write", "ssh_disable_password_login"),
                ("seawall-write", "account_lock"),
                ("seawall-write", "firewall_restrict_port"),
            ]
        );
        assert_eq!(
            all[1].stderr,
            "seawall-helper: cannot reach /run/seawall-target/fix-ssh.sock: Permission denied (os error 13)\n"
        );
        // The words pass the front, so the exit code tells about the socket and not about them.
        for reach in &all {
            let words: Vec<String> = reach.words.split(' ').map(str::to_string).collect();
            assert!(crate::sendable(&words).is_some());
        }
    }

    #[test]
    fn what_a_killed_service_must_give() {
        let said = "seawall-helper: the answer of /run/seawall-target/fix-account.sock is cut, so the result is unknown: it has no last frame";
        assert_eq!(
            killed(&format!("RuntimeMaxUSec=5min\nexit 4\n{said}\n")),
            Ok(())
        );
        for bad in [
            String::new(),
            format!("RuntimeMaxUSec=infinity\nexit 4\n{said}\n"),
            format!("RuntimeMaxUSec=5min\nexit 0\n{said}\n"),
            format!("RuntimeMaxUSec=5min\nexit 1\n{said}\n"),
            "RuntimeMaxUSec=5min\nexit 4\n".to_string(),
            "RuntimeMaxUSec=5min\nexit 4\nseawall-helper: no applied step for p1\n".to_string(),
        ] {
            assert!(killed(&bad).is_err(), "{bad:?}");
        }
    }

    /// The fault: a connection with no call yet passes as one that waits, so the case breaks it too early.
    #[test]
    fn a_call_waits_when_its_bytes_are_unread() {
        let line = |unread| {
            format!(
                "u_str ESTAB {unread}    0      /run/seawall-target/fix-ssh.sock 322108 * 323226\n"
            )
        };
        assert_eq!(unread_bytes(&line(684)), 684);
        assert_eq!(unread_bytes(&line(0)), 0);
        assert_eq!(unread_bytes(""), 0);
    }

    #[test]
    fn a_slow_burst_shows_nothing() {
        assert_eq!(burst("0.04\n"), Ok(()));
        assert_eq!(burst("2.00\n"), Ok(()));
        for bad in ["2.01\n", "-1\n", "NaN\n", "", "0.1 0.2\n"] {
            assert!(burst(bad).is_err(), "{bad:?}");
        }
    }
}
