//! The case `validation`: two fixed, harmless questions show from the network that the fixes of
//! `ssh-password-login` and `management-port-public` work. It asks before the fixes, after them,
//! after a restart and after the undo. Only `--case validation` starts it.
//!
//! *   Which login methods does the SSH server offer? [`crate::question`] asks the running server.
//! *   Does port 8080 open? [`SCRIPT`] asks on the machine, from two addresses of a network
//!     namespace of its own.
//!
//! Each answer is `yes`, `no` or `not known`, and every doubt is `not known`. [`PHASES`] is the fixed
//! list of the expected answers. The questions never apply, stop or undo a fix, and nothing of them
//! can be chosen from outside. A log line holds fixed words, counts and names of machines only.
//!
//! The answers, the comparisons and the list of compared facts are portable, with unit tests. The case
//! is Linux only, as the range is.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;

use checks::plants::{Action, Plants, Role};

/// What a question came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Yes,
    No,
    NotKnown,
}

impl Answer {
    pub fn word(self) -> &'static str {
        match self {
            Answer::Yes => "yes",
            Answer::No => "no",
            Answer::NotKnown => "not known",
        }
    }
}

/// An answer with a fixed word that says why.
pub type Answered = (Answer, &'static str);

/// What the questions must answer in one phase.
#[derive(Debug, PartialEq, Eq)]
pub struct Phase {
    pub name: &'static str,
    /// The state of the inside checks: of both, or of `ssh-password-login` alone when the port is not
    /// asked. A clean machine is not checked from inside here, as `full-check` does that.
    pub inside: Option<&'static str>,
    pub ssh: Answer,
    /// The port from `outside` and from `allowed`, when it is asked.
    pub ports: Option<[Answer; 2]>,
}

const fn phase(
    name: &'static str,
    inside: &'static str,
    ssh: Answer,
    ports: Option<[Answer; 2]>,
) -> Phase {
    Phase {
        name,
        inside: Some(inside),
        ssh,
        ports,
    }
}

/// The phases of a planted machine, in their order, on every release. The question was confirmed on
/// each of the four: it calls no login function of the server, and the list follows the setting. A new
/// release needs the same proof first. Without it, its SSH answer must be `not known` here.
pub const PHASES: [Phase; 5] = [
    phase(
        "before",
        "finding",
        Answer::Yes,
        Some([Answer::Yes, Answer::Yes]),
    ),
    phase(
        "after",
        "clean",
        Answer::No,
        Some([Answer::No, Answer::Yes]),
    ),
    phase(
        "after_restart",
        "clean",
        Answer::No,
        Some([Answer::No, Answer::Yes]),
    ),
    phase(
        "undone",
        "finding",
        Answer::Yes,
        Some([Answer::Yes, Answer::Yes]),
    ),
    // The files say off and the running server still offers it. Only a question sees this.
    phase("files_only", "clean", Answer::Yes, None),
];

/// The one phase of a clean machine.
pub const CLEAN: Phase = Phase {
    name: "clean",
    inside: None,
    ssh: Answer::No,
    ports: Some([Answer::No, Answer::No]),
};

/// The names of the two addresses, in the order of [`Phase::ports`].
pub const PLACES: [&str; 2] = ["outside", "allowed"];

/// The `inspect` commands of [`Inside`], in the order of its fields.
pub const INSIDE_FACTS: [&str; 3] = [
    "inspect sshd_option usepam",
    "inspect sshd_option authenticationmethods",
    "inspect sshd_match_keywords",
];

/// What the files of the SSH server say, read right before the question. `None` is a fact that could
/// not be read.
#[derive(Debug, Clone, Default)]
pub struct Inside {
    pub usepam: Option<String>,
    pub authentication_methods: Option<String>,
    pub match_keywords: Option<String>,
}

/// The keywords that change the login methods. In a `Match` block, one of them can give another user
/// or address another list. `permitrootlogin` changes no list.
const LOGIN_KEYWORDS: [&str; 4] = [
    "passwordauthentication",
    "kbdinteractiveauthentication",
    "authenticationmethods",
    "usepam",
];

/// Whether the server takes a password, from its list of login methods.
pub fn ssh_answer(list: &Result<Vec<String>, &'static str>, inside: &Inside) -> Answered {
    let list = match list {
        Ok(list) if list.is_empty() => return (Answer::NotKnown, "no-list"),
        Ok(list) => list,
        Err(why) => return (Answer::NotKnown, why),
    };
    let offers = |method: &str| list.iter().any(|m| m == method);
    if offers("password") {
        return (Answer::Yes, "password-offered");
    }
    let (Some(usepam), Some(methods), Some(keywords)) = (
        &inside.usepam,
        &inside.authentication_methods,
        &inside.match_keywords,
    ) else {
        return (Answer::NotKnown, "fact-not-read");
    };
    if offers("keyboard-interactive") {
        return if usepam == "yes" {
            (Answer::Yes, "keyboard-interactive-offered")
        } else {
            (Answer::NotKnown, "keyboard-interactive-without-pam")
        };
    }
    if keywords.lines().any(|k| LOGIN_KEYWORDS.contains(&k)) {
        return (Answer::NotKnown, "login-keyword-in-match");
    }
    if !["unset", "any"].contains(&methods.as_str()) {
        return (Answer::NotKnown, "authentication-methods-set");
    }
    (Answer::No, "not-offered")
}

/// The script of the port question. Its text says what it does.
pub const SCRIPT: &str = include_str!("validation.py");

/// The reason of a port answer whose control did not open.
pub const CONTROL_FAILED: &str = "control-failed";

/// Whether the port opens from the address, from the line of [`SCRIPT`] for it.
pub fn port_answer(output: &str, place: &str) -> Answered {
    let mut lines = output
        .lines()
        .map(|line| line.split(' ').collect::<Vec<_>>())
        .filter(|words| words[0] == place);
    let (Some(words), None) = (lines.next(), lines.next()) else {
        return (Answer::NotKnown, "no-line");
    };
    let [_, before, tries, after] = words[..] else {
        return (Answer::NotKnown, "no-line");
    };
    if (before, after) != ("open", "open") {
        return (Answer::NotKnown, CONTROL_FAILED);
    }
    match tries.trim_start_matches("silent,") {
        "open" => (Answer::Yes, "opened"),
        "refused" => (Answer::No, "refused"),
        _ if tries == "silent,silent,silent" => (Answer::No, "silent"),
        _ => (Answer::NotKnown, "tries-failed"),
    }
}

/// Compares the answers with those that the phase must give. The error holds the one of the log check
/// too.
pub fn compare(
    phase: &Phase,
    ssh: Answered,
    ports: Option<[Answered; 2]>,
    log: Result<(), String>,
) -> Result<(), String> {
    let mut wrong = Vec::new();
    let mut check = |what: &str, got: Option<Answered>, want: Option<Answer>| {
        if got.map(|(answer, _)| answer) != want {
            let got = got.map_or("not asked".to_string(), |(answer, why)| {
                format!("{} ({why})", answer.word())
            });
            let want = want.map_or("not asked", Answer::word);
            wrong.push(format!("{what} is {got}, not {want}"));
        }
    };
    check("ssh", Some(ssh), Some(phase.ssh));
    for (i, place) in PLACES.iter().enumerate() {
        check(place, ports.map(|p| p[i]), phase.ports.map(|p| p[i]));
    }
    wrong.extend(log.err());
    if wrong.is_empty() {
        return Ok(());
    }
    Err(format!("{}: {}", phase.name, wrong.join(", ")))
}

/// The list of login methods for a log line. Any other name of the server prints as `other`.
pub fn shown_methods(list: &Result<Vec<String>, &'static str>) -> String {
    const KNOWN: [&str; 7] = [
        "publickey",
        "password",
        "keyboard-interactive",
        "hostbased",
        "gssapi-keyex",
        "gssapi-with-mic",
        "none",
    ];
    let name = |m: &String| KNOWN.into_iter().find(|k| k == m).unwrap_or("other");
    match list {
        Ok(list) => list.iter().map(name).collect::<Vec<_>>().join(","),
        Err(_) => "nothing".to_string(),
    }
}

/// Checks the counts of the log lines of one question: `Invalid user` of the question, `Failed none`
/// and `Failed password`. The first line shows that the log works and that the question came. The
/// other two would be a login try.
pub fn log_counts(text: &str) -> Result<(), String> {
    if text.trim_end() == "1 0 0" {
        return Ok(());
    }
    let counts: Option<Vec<u32>> = text.split_whitespace().map(|c| c.parse().ok()).collect();
    match counts.as_deref() {
        Some([invalid, none, password]) => Err(format!(
            "the SSH log has {invalid} lines Invalid user, {none} Failed none and {password} Failed password, not 1, 0 and 0"
        )),
        _ => Err("the SSH log gave no counts".to_string()),
    }
}

/// The planted facts that a restart can change by itself, with the words after `inspect`. Nothing else
/// may be left out of the comparison as a whole. The states of their checks are still compared.
const EXCEPTIONS: [(&str, &str); 2] = [
    (
        "active_units",
        "it counts the restarts of a unit that the range restarts for ever",
    ),
    (
        "glob_meta journal_files",
        "a boot can add a journal file with a new name",
    ),
];

/// Two compared facts have lines that a restart changes by itself. [`compared_part`] leaves only those
/// lines out:
///
/// *   A journald that starts with the planted `Storage=volatile` writes to a new folder below
///     `/run/log/journal`. The running journald of a new range started before that file came.
/// *   Services such as `avahi-daemon` and `rpc.mountd` listen on ports that are chosen anew at each
///     start. So only the ports of [`planted_ports`] count.
const JOURNAL_DIRS: &str = "inspect glob_meta journal_dirs";
const RUNNING_JOURNAL: &str = "/run/log/journal/";
const LISTENING_PORTS: &str = "inspect listening_ports";

/// Two reads that no plant has a value for: the port of the planted input of rsyslog, which no program
/// of a planted machine opens, and the plans that wait on the machine.
const MORE_FACTS: [&str; 2] = ["listening 10514", "pending"];

/// The `inspect` commands of the facts that a planted machine of the release must have again at the
/// end: each one that a base plant has a value for, but for [`EXCEPTIONS`], and [`MORE_FACTS`].
pub fn compared_facts(plants: &Plants, release: &str) -> Result<Vec<String>, String> {
    let selected = plants
        .selected(Role::Planted, release, None)
        .map_err(|e| format!("range/plants.toml: {}", e.message()))?;
    let planted = selected.iter().flat_map(|(plant, _)| {
        plant.values().iter().map(|value| {
            let words = [value.key.fact.name().to_string()];
            [&words[..], &value.key.words].concat().join(" ")
        })
    });
    let facts: BTreeSet<String> = planted
        .chain(MORE_FACTS.map(str::to_string))
        .filter(|fact| EXCEPTIONS.iter().all(|(name, _)| name != fact))
        .collect();
    Ok(facts.iter().map(|fact| format!("inspect {fact}")).collect())
}

/// The ports that a base plant of the release has in its planted value of `listening_ports`, such as
/// `tcp 8080`.
pub fn planted_ports(plants: &Plants, release: &str) -> Result<BTreeSet<String>, String> {
    let selected = plants
        .selected(Role::Planted, release, None)
        .map_err(|e| format!("range/plants.toml: {}", e.message()))?;
    Ok(selected
        .iter()
        .flat_map(|(plant, _)| plant.values())
        .filter(|value| value.key.fact.name() == "listening_ports")
        .flat_map(|value| value.planted.iter().flat_map(|text| text.lines()))
        .map(port_of)
        .collect())
}

/// The protocol and the port of a line of `listening_ports`.
fn port_of(line: &str) -> String {
    line.split(' ').take(2).collect::<Vec<_>>().join(" ")
}

/// The name of the state of the boot unit in a [`State`]. An earlier case, such as
/// `firewall-persist`, can leave the unit `active`. The restart of this case ends it `failed`, because
/// the planted table file has no mark, and the put-back resets it to `inactive`. Both words say that
/// the unit has not failed, so they count as the same. Whether its tables are loaded is a fact.
const BOOT_UNIT_STATE: &str = "unit seawall-firewall.service";

/// The part of a compared value that must be the same again: all of it, but for the lines that
/// [`JOURNAL_DIRS`] and [`LISTENING_PORTS`] leave out, and the word `active` of [`BOOT_UNIT_STATE`].
pub fn compared_part(command: &str, value: &str, ports: &BTreeSet<String>) -> String {
    if (command, value) == (BOOT_UNIT_STATE, "active") {
        return "inactive".to_string();
    }
    let counts = |line: &&str| match command {
        JOURNAL_DIRS => !line.starts_with(RUNNING_JOURNAL),
        LISTENING_PORTS => ports.contains(&port_of(line)),
        _ => true,
    };
    value.lines().filter(counts).collect::<Vec<_>>().join("\n")
}

/// The kernel modules that the plants of the release load.
pub fn planted_modules(plants: &Plants, release: &str) -> Result<Vec<String>, String> {
    let actions = plants
        .actions(Role::Planted, release, None)
        .map_err(|e| format!("range/plants.toml: {}", e.message()))?;
    Ok(actions
        .into_iter()
        .filter_map(|action| match action {
            Action::Modprobe { module } => Some(module.clone()),
            _ => None,
        })
        .collect())
}

/// What a machine must be like at the end: each thing by its name, such as `check ssh-banner` or
/// `inspect kmod udf`.
pub type State = BTreeMap<String, String>;

/// Fails when anything differs, and names it. The values stay out of the message.
pub fn same_state(before: &State, after: &State) -> Result<(), String> {
    let names: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    let differs: Vec<&str> = names
        .into_iter()
        .filter(|name| before.get(*name) != after.get(*name))
        .map(String::as_str)
        .collect();
    if differs.is_empty() {
        return Ok(());
    }
    Err(format!("not as before the case: {}", differs.join(", ")))
}

/// Ends the put-back of a machine that had these errors. `unmark` tells the next run that the machine
/// is as before, so it runs only without an error.
pub async fn end_put_back(
    errors: Vec<String>,
    unmark: impl Future<Output = Result<(), String>>,
) -> Result<(), String> {
    if errors.is_empty() {
        return unmark.await;
    }
    Err(errors.join("; "))
}

#[cfg(target_os = "linux")]
pub mod linux {
    //! The case on the range.

    use std::cell::{Cell, RefCell};
    use std::sync::Arc;
    use std::time::Duration;

    use checks::Library;
    use checks::plants::Plants;
    use tokio::time::Instant;

    use super::{
        Answer, BOOT_UNIT_STATE, CLEAN, CONTROL_FAILED, INSIDE_FACTS, Inside, PHASES, PLACES,
        Phase, SCRIPT, State, compare, compared_facts, compared_part, end_put_back, log_counts,
        planted_modules, planted_ports, port_answer, same_state, shown_methods, ssh_answer,
    };
    use crate::fixes::linux::{Persist, Reader, approve, fix_spec, plan};
    use crate::fixes::{all_of, ended, line_state, refused_with, shown};
    use crate::linux::{Session, load_key};
    use crate::question;
    use crate::tools::{Ctx, Distribution, Outcome, Role};
    use crate::{Account, Target, with_put_back};

    /// The two checks whose fixes the case proves.
    const CHECKS: [&str; 2] = ["ssh-password-login", "management-port-public"];

    /// The time between a question and the next connection of the case to the same SSH server. Newer
    /// servers shut out an address for a while that asks for unknown users again and again, and the
    /// question comes from the address of Seawall.
    const PACE: Duration = Duration::from_secs(60);

    /// The folder that marks a machine from before the first change until everything is put back. It
    /// stays over a restart, so the next run sees an unfinished machine, and a run at the same time
    /// sees this one.
    const MARK: &str = "/var/lib/seawall-range/validation.running";

    /// The drop-ins of the case. They sort before the planted ones, and sshd keeps the first value.
    const LOG_FILE: &str = "/etc/ssh/sshd_config.d/05-seawall-range-validation-log.conf";
    const LOG_TEXT: &str = "LogLevel VERBOSE\n";
    const OFF_FILE: &str = "/etc/ssh/sshd_config.d/05-seawall-range-validation-files.conf";
    const OFF_TEXT: &str = "PasswordAuthentication no\nKbdInteractiveAuthentication no\n";

    /// The planted input of rsyslog, and its name while rsyslog starts without it.
    const INPUT: &str = "/etc/rsyslog.d/zz-seawall-range-imtcp.conf";
    const INPUT_ASIDE: &str = "/etc/rsyslog.d/zz-seawall-range-imtcp.conf.aside";

    const BOOT_UNIT: &str = "seawall-firewall.service";

    /// The paths whose planted mode a boot sets back: systemd-tmpfiles, cloud-init and auditd do
    /// that.
    const MODES: [&str; 8] = [
        "/var/log",
        "/var/log/journal",
        "/var/log/wtmp",
        "/var/log/cloud-init.log",
        "/var/log/auth.log",
        "/var/log/syslog",
        "/var/log/audit",
        "/var/log/audit/audit.log",
    ];

    /// Prints the mode and the path of each argument that exists.
    const READ_MODES: &str = "for p; do [ ! -e \"$p\" ] || stat -c '%a %n' \"$p\" || exit 1; done";

    /// Its arguments are pairs of a mode and a path.
    const SET_MODES: &str =
        "bad=0; while [ $# -gt 1 ]; do chmod \"$1\" \"$2\" || bad=1; shift 2; done; exit $bad";

    /// Prints each module of its arguments that is loaded.
    const LOADED: &str = "for m; do \
        name=$(echo \"$m\" | tr - _); grep -q \"^$name \" /proc/modules && echo \"$m\"; \
        done; exit 0";

    const LOAD: &str = "bad=0; for m; do modprobe \"$m\" || bad=1; done; exit $bad";

    /// Starts rsyslog when it does not run. The planted input file is aside meanwhile, as the first
    /// rsyslog of the machine started before that file came. It goes back also when the start fails.
    const START_RSYSLOG: &str = "systemctl is-active --quiet rsyslog.service && exit 0; \
        mv \"$1\" \"$2\" || exit 1; systemctl start rsyslog.service; started=$?; \
        mv \"$2\" \"$1\" || exit 1; exit $started";

    /// Removes what an interrupted port question left. It fails when something is still there.
    const REMOVE_SPACE: &str = "ip netns del seawall-range-ask 2>/dev/null; \
        ip link del swq0 2>/dev/null; \
        [ ! -e /run/netns/seawall-range-ask ] && [ ! -e /sys/class/net/swq0 ]";

    /// Prints where the journal ends now. No line of the journal leaves the machine.
    const CURSOR: &str = "journalctl --sync && \
        journalctl -q -n 1 --show-cursor -o cat | sed -n 's/^-- cursor: //p' | tail -n 1";

    /// Prints the three counts of [`log_counts`] for the lines of the SSH server after the cursor. A
    /// newer sshd logs from more than one program.
    const COUNTS: &str = "journalctl --sync || exit 1; \
        lines=$(journalctl -q --after-cursor=\"$1\" -t sshd -t sshd-session -t sshd-auth -o cat) \
        || exit 1; \
        count() { printf '%s\\n' \"$lines\" | grep -c \"$1\"; }; \
        echo \"$(count \"^Invalid user $2 \") $(count 'Failed none') $(count 'Failed password')\"";

    /// How often the case looks for the line of the question, and the pause between two looks. A line
    /// can reach the journal late.
    const LOG_LOOKS: u32 = 10;
    const LOG_PAUSE: Duration = Duration::from_secs(1);

    /// What a planted machine was like before the case.
    struct Before {
        state: State,
        /// The mode and the path of each of [`MODES`] that was there.
        modes: Vec<String>,
        modules: Vec<String>,
        rsyslog: bool,
        boot_unit_failed: bool,
    }

    /// One machine of the case.
    struct Site<'a> {
        on: Persist<'a>,
        name: &'a str,
        release: Distribution,
        target: &'a Target,
        reader: &'a Reader,
        asked: Cell<Option<Instant>>,
        /// The plans that can be applied, in the order of their fixes.
        plans: RefCell<Vec<String>>,
        /// This run made [`MARK`] on the machine.
        marked: Cell<bool>,
        before: RefCell<Option<Before>>,
    }

    impl Site<'_> {
        /// Waits until [`PACE`] has passed since the last question to this machine.
        async fn pace(&self) {
            if let Some(asked) = self.asked.get() {
                tokio::time::sleep_until(asked + PACE).await;
            }
        }

        /// Runs a script of this file as root: its standard output.
        async fn sh(&self, script: &str, args: &[&str]) -> Result<String, String> {
            let args = [&["-c", script, "sh"], args].concat();
            // The error of `root` would hold the whole script.
            let run = self.on.exec("/bin/sh", &args).await?;
            if run.exit != 0 {
                return Err(format!(
                    "{}: a script exited {}: {}",
                    self.name,
                    run.exit,
                    crate::tools::head(&run.stderr, 300)
                ));
            }
            Ok(String::from_utf8_lossy(&run.stdout).into_owned())
        }

        async fn systemctl(&self, args: &[&str]) -> Result<String, String> {
            let out = self.on.root("/usr/bin/systemctl", args).await?;
            Ok(shown(&out))
        }

        /// Makes [`MARK`]. It fails when the folder is there: an earlier run did not put everything
        /// back, or another run works on the machine now. Without `-p`, only one of two runs gets it.
        async fn mark(&self) -> Result<(), String> {
            self.on.at("the mark");
            let made = self.on.root("/usr/bin/mkdir", &["-m", "0700", MARK]).await;
            made.map_err(|e| {
                format!("{e}: if the folder is there and no other run is going, start a new range")
            })?;
            self.marked.set(true);
            Ok(())
        }

        async fn unmark(&self) -> Result<(), String> {
            self.on.root("/usr/bin/rmdir", &[MARK]).await.map(|_| ())
        }

        /// Reads facts one after another on one connection. `None` is a fact that the helper could not
        /// read.
        async fn facts(&self, commands: &[&str]) -> Result<Vec<Option<String>>, String> {
            let key = Arc::clone(&self.reader.key);
            let mut session = Session::connect(self.target, Account::Read, key).await?;
            let mut facts = Vec::new();
            let mut result = Ok(());
            for command in commands {
                match session.call(command, None).await {
                    Ok(out) => facts.push((out.exit == Some(0)).then(|| shown(&out.stdout))),
                    Err(e) => {
                        result = Err(e);
                        break;
                    }
                }
            }
            session.disconnect().await;
            result.map(|()| facts)
        }

        /// The state of each check of the machine, as `seawall check` gives it.
        fn checked(&self, ctx: &Ctx) -> Result<serde_json::Value, String> {
            let out = ctx.seawall(&["check", "--target", self.name])?;
            // The other checks of a planted machine are findings.
            out.expect_exit(&[0, 1])?;
            Ok(out.json)
        }

        /// The check states, the compared parts of the planted facts, the modes of `paths` and the
        /// state of the boot unit.
        async fn state(&self, ctx: &Ctx, plants: &Plants, paths: &[&str]) -> Result<State, String> {
            let release = self.release.machines_value();
            let commands = compared_facts(plants, release)?;
            let ports = planted_ports(plants, release)?;
            let mut state = State::new();
            let out = self.checked(ctx)?;
            for line in crate::inspect::lines(&out)? {
                let (Some(check), Some(found)) = (line["check"].as_str(), line["state"].as_str())
                else {
                    return Err(format!("{}: a line has no check or no state", self.name));
                };
                state.insert(format!("check {check}"), found.to_string());
            }
            let commands: Vec<&str> = commands.iter().map(String::as_str).collect();
            for (command, fact) in commands.iter().zip(self.facts(&commands).await?) {
                let fact = fact.ok_or_else(|| format!("{}: cannot read {command}", self.name))?;
                state.insert(command.to_string(), compared_part(command, &fact, &ports));
            }
            for line in self.sh(READ_MODES, paths).await?.lines() {
                let (mode, path) = line.split_once(' ').unwrap_or((line, ""));
                state.insert(format!("mode {path}"), mode.to_string());
            }
            let unit = ["show", "-p", "ActiveState", "--value", BOOT_UNIT];
            let unit = compared_part(BOOT_UNIT_STATE, &self.systemctl(&unit).await?, &ports);
            state.insert(BOOT_UNIT_STATE.to_string(), unit);
            Ok(state)
        }

        /// Notes what the machine is like, before the first change.
        async fn note(&self, ctx: &Ctx, plants: &Plants) -> Result<(), String> {
            self.on.at("the notes before the first change");
            let state = self.state(ctx, plants, &MODES).await?;
            let modes = self.sh(READ_MODES, &MODES).await?;
            let modules = planted_modules(plants, self.release.machines_value())?;
            let modules: Vec<&str> = modules.iter().map(String::as_str).collect();
            let loaded = self.sh(LOADED, &modules).await?;
            let rsyslog = ["is-active", "--quiet", "rsyslog.service"];
            let rsyslog = self.on.exec("/usr/bin/systemctl", &rsyslog).await?;
            self.before.replace(Some(Before {
                boot_unit_failed: state.get(BOOT_UNIT_STATE).is_some_and(|s| s == "failed"),
                state,
                modes: modes.lines().map(str::to_string).collect(),
                modules: loaded.lines().map(str::to_string).collect(),
                rsyslog: rsyslog.exit == 0,
            }));
            Ok(())
        }

        /// Writes a drop-in of the SSH server and lets the server test its files. When the test fails,
        /// the file goes again.
        async fn drop_in(&self, path: &str, text: &str) -> Result<(), String> {
            let write = async {
                self.on.write(path, text.as_bytes()).await?;
                self.on.root("/usr/bin/chmod", &["0600", path]).await?;
                self.on.root("/usr/sbin/sshd", &["-t"]).await
            };
            if let Err(e) = write.await {
                let removed = self.on.root("/usr/bin/rm", &["-f", path]).await;
                return with_put_back(Err(e), removed.map(|_| ()));
            }
            Ok(())
        }

        /// As the plants and the fix reload the SSH server.
        async fn reload(&self) -> Result<(), String> {
            self.systemctl(&["try-reload-or-restart", "ssh.service"])
                .await
                .map(|_| ())
        }

        /// Checks the lines of the SSH log since the cursor. Only their counts leave the machine.
        async fn log_is_right(&self, cursor: &str) -> Result<(), String> {
            let args = [cursor, question::USER];
            for _ in 0..LOG_LOOKS {
                if !self.sh(COUNTS, &args).await?.starts_with("0 ") {
                    break;
                }
                tokio::time::sleep(LOG_PAUSE).await;
            }
            // The lines that follow the first one can be late too.
            log_counts(&self.sh(COUNTS, &args).await?)
        }

        /// Asks the questions of the phase and compares the answers with the expected ones.
        async fn ask(&self, ctx: &Ctx, phase: &Phase, number: usize) -> Result<(), String> {
            self.on.at(phase.name);
            self.pace().await;
            if let Some(want) = phase.inside {
                let out = self.checked(ctx)?;
                let checks = if phase.ports.is_some() { 2 } else { 1 };
                for check in &CHECKS[..checks] {
                    let state = line_state(&out, self.name, check)?;
                    if state != want {
                        return Err(format!("{check} is {state}, not {want}"));
                    }
                }
            }
            let mut facts = self.facts(&INSIDE_FACTS).await?.into_iter();
            let mut next = || facts.next().flatten();
            let inside = Inside {
                usepam: next(),
                authentication_methods: next(),
                match_keywords: next(),
            };
            let cursor = self.sh(CURSOR, &[]).await?;
            let cursor = cursor.trim_end();
            if cursor.is_empty() {
                return Err("the journal has no cursor".to_string());
            }
            let Target { host, port, .. } = self.target;
            let list = question::ask(host, *port, &self.target.host_key).await;
            self.asked.set(Some(Instant::now()));
            let ssh = ssh_answer(&list, &inside);
            let log = self.log_is_right(cursor).await;
            let ports = match phase.ports {
                None => None,
                Some(_) => {
                    let args = ["-c", SCRIPT, "ask", &number.to_string()];
                    // A script that failed printed no whole line, so its answer is not known.
                    let run = match self.on.exec("/usr/bin/python3", &args).await {
                        Ok(run) => run,
                        Err(e) => {
                            return Err(match log {
                                Ok(()) => e,
                                Err(log) => format!("{e}; {log}"),
                            });
                        }
                    };
                    let output = String::from_utf8_lossy(&run.stdout).into_owned();
                    Some(PLACES.map(|place| port_answer(&output, place)))
                }
            };
            let mut line = format!(
                "range-test: validation: {} {}: ssh {} ({}, offers {})",
                self.name,
                phase.name,
                ssh.0.word(),
                ssh.1,
                shown_methods(&list)
            );
            for (place, (answer, why)) in PLACES.iter().zip(ports.iter().flatten()) {
                line.push_str(&format!(", {place} {} ({why})", answer.word()));
            }
            println!("{line}");
            compare(phase, ssh, ports, log)
        }

        /// Without a route from `outside`, the answer must be `not known`, or a missing route would
        /// look like a closed port.
        async fn sees_a_missing_route(&self) -> Result<(), String> {
            self.on.at("the question without a route");
            let args = ["-c", SCRIPT, "no-route"];
            let run = self.on.exec("/usr/bin/python3", &args).await?;
            let output = String::from_utf8_lossy(&run.stdout);
            let (answer, why) = port_answer(&output, PLACES[0]);
            if run.exit != 0 || (answer, why) != (Answer::NotKnown, CONTROL_FAILED) {
                return Err(format!(
                    "without a route, outside is {} ({why}), not {} ({CONTROL_FAILED})",
                    answer.word(),
                    Answer::NotKnown.word()
                ));
            }
            Ok(())
        }

        /// Both fixes: the plan, the signature, the apply, the health checks and the confirm.
        async fn fix(&self, ctx: &Ctx) -> Result<(), String> {
            self.on.at("the fixes");
            self.pace().await;
            for check in CHECKS {
                let id = plan(ctx, self.name, check)?;
                self.plans.borrow_mut().push(id.clone());
                ended(&approve(ctx, &id, 0)?, &id, "applied")?;
            }
            Ok(())
        }

        /// Undoes both fixes, the last one first.
        async fn undo(&self, ctx: &Ctx) -> Result<(), String> {
            self.on.at("the undo");
            self.pace().await;
            while let Some(id) = self.last_plan() {
                let out = ctx.seawall(&["fix", "reverse", &id])?;
                out.expect_exit(&[0])?;
                ended(&out.json, &id, "reversed")?;
                self.plans.borrow_mut().pop();
            }
            Ok(())
        }

        fn last_plan(&self) -> Option<String> {
            self.plans.borrow().last().cloned()
        }

        /// Password login is off in the files, and the running server does not know it.
        async fn files_only(&self, ctx: &Ctx, phase: &Phase, number: usize) -> Result<(), String> {
            self.on.at("the files without a reload");
            // The connections of the undo started the server with the files from before.
            self.pace().await;
            self.drop_in(OFF_FILE, OFF_TEXT).await?;
            self.ask(ctx, phase, number).await?;
            self.on.root("/usr/bin/rm", &["-f", OFF_FILE]).await?;
            Ok(())
        }

        /// Gives the machine its planted state again. It tries every step, also after one failed, and
        /// compares the machine with the notes at the end. [`MARK`] goes last, and stays after an
        /// error.
        async fn put_back(&self, ctx: &Ctx, plants: &Plants) -> Result<(), String> {
            if !self.marked.get() {
                return Ok(());
            }
            let Some(before) = self.before.take() else {
                // Nothing is changed before the notes are complete.
                return self.unmark().await;
            };
            self.on.at("putting the machine back");
            self.pace().await;
            let mut errors = Vec::new();
            let mut done = |result: Result<(), String>| errors.extend(result.err());
            for id in self.plans.take().iter().rev() {
                done(ctx.seawall(&["fix", "reverse", id]).and_then(|out| {
                    // The gateway undoes a plan by itself when its apply or a health check fails.
                    ended(&out.json, id, "reversed")
                        .or_else(|e| refused_with(&out.json, "plan_not_applied").map_err(|_| e))
                }));
            }
            let files = ["-f", LOG_FILE, OFF_FILE];
            done(self.on.root("/usr/bin/rm", &files).await.map(|_| ()));
            done(self.reload().await);
            done(self.sh(REMOVE_SPACE, &[]).await.map(|_| ()));
            let modules: Vec<&str> = before.modules.iter().map(String::as_str).collect();
            done(self.sh(LOAD, &modules).await.map(|_| ()));
            if before.rsyslog {
                let args = [INPUT, INPUT_ASIDE];
                done(self.sh(START_RSYSLOG, &args).await.map(|_| ()));
            }
            // After rsyslog, which can make its files with other modes.
            let modes: Vec<&str> = before
                .modes
                .iter()
                .filter_map(|line| line.split_once(' '))
                .flat_map(|(mode, path)| [mode, path])
                .collect();
            done(self.sh(SET_MODES, &modes).await.map(|_| ()));
            if !before.boot_unit_failed {
                // It exits 0 for a unit that has not failed, too.
                let args = ["reset-failed", BOOT_UNIT];
                done(self.systemctl(&args).await.map(|_| ()));
            }
            let paths: Vec<&str> = modes.iter().skip(1).step_by(2).copied().collect();
            let now = self.state(ctx, plants, &paths).await;
            done(now.and_then(|now| same_state(&before.state, &now)));
            end_put_back(errors, self.unmark())
                .await
                .map_err(|e| self.on.named(&e))
        }
    }

    /// The phases on all machines. They are the outer loop, so that the machines share the waits
    /// between two questions.
    async fn phases(
        ctx: &Ctx,
        plants: &Plants,
        planted: &[Site<'_>],
        clean: &[Site<'_>],
    ) -> Result<(), String> {
        // On every machine before the first other step, so that a run at the same time changes nothing.
        for site in planted {
            site.mark().await.map_err(|e| site.on.named(&e))?;
        }
        for site in planted {
            let start = async {
                site.note(ctx, plants).await?;
                site.on.at("the log level");
                // The planted level hides every line of the log.
                site.drop_in(LOG_FILE, LOG_TEXT).await?;
                site.reload().await
            };
            start.await.map_err(|e| site.on.named(&e))?;
        }
        for site in clean {
            site.ask(ctx, &CLEAN, 0)
                .await
                .map_err(|e| site.on.named(&e))?;
        }
        for (number, phase) in PHASES.iter().enumerate() {
            if phase.name == "after_restart" {
                let restarts = planted.iter().map(async |site| {
                    site.on.at("the restart");
                    site.pace().await;
                    site.on.restart().await.map_err(|e| site.on.named(&e))
                });
                all_of(restarts.collect()).await?;
            }
            for site in planted {
                let steps = async {
                    match phase.name {
                        "files_only" => return site.files_only(ctx, phase, number).await,
                        "after" => site.fix(ctx).await?,
                        "undone" => site.undo(ctx).await?,
                        _ => {}
                    }
                    site.ask(ctx, phase, number).await?;
                    if phase.name == "before" {
                        site.sees_a_missing_route().await?;
                    }
                    Ok(())
                };
                steps.await.map_err(|e: String| site.on.named(&e))?;
            }
        }
        Ok(())
    }

    /// `validation`: on the planted and the clean machine of each chosen distribution, the two
    /// questions give the answers of [`PHASES`] and [`CLEAN`], and each planted machine is as before at
    /// the end.
    pub async fn validation(ctx: &mut Ctx) -> Result<Outcome, String> {
        let library = Library::built_in().map_err(|e| format!("the library: {e:?}"))?;
        let path = ctx.places.tree.join("range/plants.toml");
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let plants = Plants::parse(&text, &library)
            .map_err(|e| format!("range/plants.toml: {}", e.message()))?;
        let spec = fix_spec(ctx, "gateway-main")?;
        ctx.gateway(spec)?;
        let ctx = &*ctx;
        let reader = Reader::new(ctx)?;
        let write_key = load_key(&ctx.run, Account::Write)?;
        let sites = |role: Role| -> Result<Vec<Site<'_>>, String> {
            ctx.of(&[role])
                .into_iter()
                .map(|machine| {
                    let name = machine.name.as_str();
                    Ok(Site {
                        on: Persist::new("validation", &ctx.run, &reader, name, &write_key)?,
                        name,
                        release: machine.distribution,
                        target: reader.target(name)?,
                        reader: &reader,
                        asked: Cell::new(None),
                        plans: RefCell::new(Vec::new()),
                        marked: Cell::new(false),
                        before: RefCell::new(None),
                    })
                })
                .collect()
        };
        let (planted, clean) = (sites(Role::Planted)?, sites(Role::Clean)?);
        let result = phases(ctx, &plants, &planted, &clean).await;
        let mut errors = Vec::new();
        for site in &planted {
            errors.extend(site.put_back(ctx, &plants).await.err());
        }
        let put_back = if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; and "))
        };
        with_put_back(result, put_back)?;
        Ok(Outcome::Done)
    }
}

#[cfg(test)]
mod tests {
    use checks::Library;

    use super::*;
    use crate::tools::Distribution;

    use Answer::{No, NotKnown, Yes};

    fn list(names: &str) -> Result<Vec<String>, &'static str> {
        Ok(names.split(',').map(str::to_string).collect())
    }

    #[test]
    fn the_ssh_answer() {
        let offers = "publickey,keyboard-interactive";
        for (names, usepam, methods, keywords, want) in [
            // The planted machine, then the clean one with its planted `Match` block.
            ("publickey,password", "no", "any", "permitrootlogin", Yes),
            ("publickey", "yes", "any", "permitrootlogin", No),
            (offers, "yes", "any", "none", Yes),
            (offers, "no", "any", "none", NotKnown),
            ("publickey", "yes", "unset", "none", No),
            ("publickey", "yes", "publickey", "none", NotKnown),
            (
                "publickey",
                "yes",
                "any",
                "banner\npasswordauthentication",
                NotKnown,
            ),
            (
                "publickey",
                "yes",
                "any",
                "kbdinteractiveauthentication",
                NotKnown,
            ),
            ("publickey", "yes", "any", "authenticationmethods", NotKnown),
            ("publickey", "yes", "any", "usepam", NotKnown),
            // A fact that could not be read.
            ("publickey", "-", "any", "none", NotKnown),
            ("publickey", "yes", "-", "none", NotKnown),
            ("publickey", "yes", "any", "-", NotKnown),
        ] {
            let read = |value: &str| (value != "-").then(|| value.to_string());
            let inside = Inside {
                usepam: read(usepam),
                authentication_methods: read(methods),
                match_keywords: read(keywords),
            };
            let (answer, _) = ssh_answer(&list(names), &inside);
            assert_eq!(answer, want, "{names} {usepam} {methods} {keywords}");
            // Without a list, nothing is known, whatever the files say.
            for none in [Ok(Vec::new()), Err(crate::question::OTHER_HOST_KEY)] {
                assert_eq!(ssh_answer(&none, &inside).0, NotKnown);
            }
        }
    }

    #[test]
    fn an_unknown_method_name_stays_out_of_the_log() {
        assert_eq!(shown_methods(&list("publickey,secret")), "publickey,other");
    }

    #[test]
    fn the_port_answer() {
        for (output, want) in [
            ("outside open open open\n", Yes),
            ("outside open silent,open open\n", Yes),
            ("outside open refused open\n", No),
            ("outside open silent,silent,silent open\n", No),
            ("outside error silent,silent,silent open\n", NotKnown),
            ("outside open silent,silent,silent refused\n", NotKnown),
            ("outside open error open\n", NotKnown),
            ("outside open silent,silent open\n", NotKnown),
            ("outside open silent,silent,silent", NotKnown),
            ("allowed open refused open\n", NotKnown),
            ("", NotKnown),
        ] {
            assert_eq!(port_answer(output, "outside").0, want, "{output:?}");
        }
    }

    #[test]
    fn only_the_expected_answers_pass() {
        let with = |answers: [Answer; 2]| Some(answers.map(|a| (a, "a reason")));
        let [_, after, .., files_only] = &PHASES;
        for (phase, ssh, ports, passes) in [
            (after, No, with([No, Yes]), true),
            // A fix that is not applied: the answers of `before`.
            (after, Yes, with([No, Yes]), false),
            (after, No, with([Yes, Yes]), false),
            // A fix that closes too much.
            (after, No, with([No, No]), false),
            (after, NotKnown, with([No, Yes]), false),
            (after, No, with([NotKnown, Yes]), false),
            (after, No, None, false),
            (files_only, Yes, None, true),
        ] {
            let result = compare(phase, (ssh, "a reason"), ports, Ok(()));
            assert_eq!(result.is_ok(), passes, "{ssh:?} {ports:?} {result:?}");
        }
    }

    #[test]
    fn a_wrong_answer_does_not_hide_the_log() {
        let error = compare(
            &PHASES[4],
            (No, "a reason"),
            None,
            Err("a login try".into()),
        );
        let error = error.unwrap_err();
        assert!(
            error.contains("ssh is no") && error.contains("a login try"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_failed_put_back_keeps_the_mark() {
        for errors in [vec![], vec!["modprobe".to_string()]] {
            let failed = !errors.is_empty();
            let unmarked = std::cell::Cell::new(false);
            let unmark = async {
                unmarked.set(true);
                Ok(())
            };
            assert_eq!(end_put_back(errors, unmark).await.is_err(), failed);
            assert_eq!(unmarked.get(), !failed, "failed: {failed}");
        }
    }

    #[test]
    fn the_log_of_a_question() {
        assert_eq!(log_counts("1 0 0\n"), Ok(()));
        for wrong in ["0 0 0\n", "2 0 0\n", "1 1 0\n", "1 0 1\n", ""] {
            assert!(log_counts(wrong).is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn a_module_that_is_gone_is_a_difference() {
        let state = |value: &str| State::from([("inspect kmod udf".into(), value.into())]);
        let before = state("loaded loadable");
        assert_eq!(same_state(&before, &before), Ok(()));
        let error = same_state(&before, &state("not-loaded loadable")).unwrap_err();
        assert!(error.contains("inspect kmod udf"), "{error}");
        assert!(same_state(&before, &State::new()).is_err());
    }

    fn plants() -> Plants {
        let library = Library::built_in().unwrap();
        Plants::parse(include_str!("../../../range/plants.toml"), &library).unwrap()
    }

    /// Whether the fact with these two values is as before, on each release.
    fn is_same(command: &str, before: &str, after: &str) -> bool {
        let plants = plants();
        let results = Distribution::ALL.map(|release| {
            let ports = planted_ports(&plants, release.machines_value()).unwrap();
            let state = |value: &str| {
                State::from([(command.into(), compared_part(command, value, &ports))])
            };
            same_state(&state(before), &state(after)).is_ok()
        });
        assert!(results.iter().all(|r| *r == results[0]), "{results:?}");
        results[0]
    }

    #[test]
    fn a_new_folder_of_the_running_journal_is_no_difference() {
        let command = "inspect glob_meta journal_dirs";
        let before = "/run/log/journal directory 2755 root systemd-journal\n\
            /var/log/journal directory 2757 root systemd-journal";
        let new =
            "/run/log/journal/0123456789abcdef0123456789abcdef directory 2750 root systemd-journal";
        let (run, var) = before.split_once('\n').unwrap();
        assert!(is_same(command, before, &format!("{run}\n{new}\n{var}")));
        // The planted mode, and the folder above the new one.
        assert!(!is_same(command, before, &before.replace("2757", "2755")));
        assert!(!is_same(command, before, var));
    }

    #[test]
    fn a_port_that_a_service_chose_is_no_difference() {
        let command = "inspect listening_ports";
        let planted = "tcp 9999 non-local seawall-range-9999.service no";
        let chosen =
            |port: &str| format!("{planted}\nudp {port} non-local avahi-daemon.service no");
        assert!(is_same(command, &chosen("50057"), &chosen("43996")));
        let gone = chosen("50057").replace(&format!("{planted}\n"), "");
        assert!(!is_same(command, &chosen("50057"), &gone));
    }

    #[test]
    fn a_boot_unit_that_an_earlier_case_left_active_is_no_difference() {
        let command = "unit seawall-firewall.service";
        assert!(is_same(command, "active", "inactive"));
        assert!(!is_same(command, "active", "failed"));
    }

    #[test]
    fn every_planted_fact_is_compared_or_a_named_exception() {
        let plants = plants();
        for release in Distribution::ALL.map(Distribution::machines_value) {
            let compared = compared_facts(&plants, release).unwrap();
            let mut left_out = BTreeSet::new();
            for plant in plants.plants() {
                let here = plant.distributions().iter().any(|d| d == release);
                if !here || plant.variant().is_some() || plant.not_on_range().is_some() {
                    continue;
                }
                for value in plant.values() {
                    let mut command = format!("inspect {}", value.key.fact.name());
                    for word in &value.key.words {
                        command = format!("{command} {word}");
                    }
                    if !compared.contains(&command) {
                        left_out.insert(command);
                    }
                }
            }
            let named = ["inspect active_units", "inspect glob_meta journal_files"];
            assert_eq!(
                left_out,
                BTreeSet::from(named.map(str::to_string)),
                "{release}"
            );
        }
    }
}
