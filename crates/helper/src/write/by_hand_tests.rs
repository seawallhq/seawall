//! The commands that `seawall fix manual` prints, against what the helper does. The printed text runs in
//! `/bin/sh`, with stand-ins for the programs that change a machine and with its paths under a
//! temporary folder. The helper runs on the `Fake` machine of the other tests. Both sides give one list
//! of calls, and the lists must be equal but for the differences that are named here one by one.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use protocol::by_hand::{ByHand, Kind, Part};
use protocol::plan_block::PlanBlock;
use protocol::steps::StepType;

use super::tests::{Event, Fake, Fault, P, YES, apply_old, chmod, live, text};
use super::{confirm, reverse};
use crate::fsops;
use crate::signature::testing;

/// The programs that change or read the machine, as one script that looks at its own name. It writes
/// down each call with the rules that `nft -f` loads and the drop-in and the files of `/etc` and `/root`
/// at that moment, and answers as the calls before left the machine. `@@` is the temporary folder. The
/// file `busy` says how many of the next deletes and looks at one table fail, and `sleep` takes no time
/// and is no call.
const STAND_IN: &str = r#"#!/bin/sh
live=@@/live
name=${0##*/}
if [ "$name" = sudo ]; then exec "$@"; fi
if [ "$name" = sleep ]; then exit 0; fi
entry=$live/log/$(printf %04d "$(ls "$live/log" | wc -l)")
mkdir "$entry"
cat "$live/phase" >"$entry/phase"
printf %s "$name${*:+ $*}" >"$entry/call"
drop_in=@@/etc/ssh/sshd_config.d/00-seawall.conf
if [ -e "$drop_in" ]; then { stat -c %a "$drop_in"; cat "$drop_in"; } >"$entry/drop_in"; fi
for dir in etc root; do find "@@/$dir" -type f -exec cksum {} + | sort >"$entry/$dir"; done
no() { echo "$2" >&2; exit "$1"; }
case "$name $*" in "nft delete table inet "* | "nft list table inet "*)
    busy=$(cat "$live/busy")
    if [ "$busy" -gt 0 ]; then echo $((busy - 1)) >"$live/busy"; no 1 "Error: Device or resource busy"; fi ;;
esac
case "$name $*" in
"sshd -T")
    value=yes
    if grep -qs '^PasswordAuthentication no' "$drop_in"; then value=no; fi
    printf 'port 22\npasswordauthentication %s\nkbdinteractiveauthentication %s\n' $value $value ;;
"systemctl stop "*) rm "$live/units/$2" 2>/dev/null || no 5 "Failed to stop $2: Unit $2 not loaded." ;;
"systemctl enable "*) [ -e "@@/etc/systemd/system/$2" ] || no 1 "Unit $2 does not exist." ;;
"systemctl disable --now "*) [ -e "@@/etc/systemd/system/$3" ] || no 1 "Unit $3 does not exist." ;;
"systemd-run --unit="*) touch "$live/units/${1#--unit=}.timer" ;;
"usermod -L -e "*) echo L >"$live/letter"; echo "$3" >"$live/expiry" ;;
"usermod -U "*) echo P >"$live/letter" ;;
"passwd -d "*) echo NP >"$live/letter" ;;
"passwd -S "*) echo "$2 $(cat "$live/letter") 2026-01-01 0 99999 7 -1" ;;
"chage -E "*) if [ "$2" = -1 ]; then echo; else echo "$2"; fi >"$live/expiry" ;;
"getent passwd "*) echo "$2:x:1000:1000::/home/$2:/bin/sh" ;;
"getent shadow "*) echo "$2:SECRET:20000:0:99999:7::$(cat "$live/expiry"):" ;;
"nft -f "*)
    cat "$2" >"$entry/input" || exit 1
    touch "$live/tables/$(sed -n 's/^table inet \(.*\) {$/\1/p' "$2")" ;;
"nft list table inet "*) [ -e "$live/tables/$4" ] || no 1 "Error: No such file or directory" ;;
"nft delete table inet "*) rm "$live/tables/$4" 2>/dev/null || no 1 "Error: No such file or directory" ;;
"nft list tables") ls "$live/tables" | sed 's/^/table inet /' ;;
"id -un") echo root ;;
logname*) echo operator ;;
esac
"#;

/// The programs of [`STAND_IN`].
const PROGRAMS: &str =
    "sudo sshd systemctl systemd-run usermod passwd chage getent nft sync id logname sleep";

/// One call of one side.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    /// `apply`, `confirm` or `undo`: the mode of the helper, and the parts of the text that do the same.
    phase: &'static str,
    /// The program and its words.
    call: String,
    /// The rules that the call loads.
    input: Option<String>,
    /// The mode and the text of the sshd drop-in at the call.
    drop_in: Option<String>,
}

/// The files of `/etc` that a call finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Etc {
    /// Those at the first call of its phase, or at the call before when it is the first one itself: the
    /// call comes before the writes and the removals.
    Before,
    /// Those at the last call of its phase: the call comes after them.
    After,
    /// As [`Etc::Before`], and the files of `/root` are those at the last call of its phase: the undo
    /// is written down, and nothing is changed.
    Kept,
}

/// A call that only the text makes, with its place.
#[derive(Debug, Clone)]
struct Alone {
    phase: &'static str,
    call: String,
    /// The start of the call right before it. Empty for the first call of all.
    follows: String,
    etc: Etc,
}

/// What one side did: its calls, and the mode and the text of its table file after the confirm.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Side {
    calls: Vec<Entry>,
    /// For the text, the checksums of the files of `/etc` at each call. Empty for the helper.
    etc: Vec<String>,
    /// The same for `/root`.
    root: Vec<String>,
    table_file: Option<String>,
}

/// A step on a machine.
#[derive(Debug, Clone)]
struct Case {
    step: StepType,
    args: Vec<&'static str>,
    letter: &'static str,
    expiry: &'static str,
    /// Whether an sshd drop-in is there before the step.
    drop_in: bool,
}

impl Case {
    fn ssh(drop_in: bool) -> Self {
        Self {
            step: StepType::SshDisablePasswordLogin,
            args: Vec::new(),
            letter: "P",
            expiry: "",
            drop_in,
        }
    }

    fn account(letter: &'static str, expiry: &'static str) -> Self {
        Self {
            step: StepType::AccountLock,
            args: vec!["admin"],
            letter,
            expiry,
            drop_in: false,
        }
    }

    fn firewall(port: &'static str, addresses: &'static str) -> Self {
        Self {
            step: StepType::FirewallRestrictPort,
            args: vec![port, addresses],
            ..Self::ssh(false)
        }
    }

    /// One case for each step.
    fn each() -> [Self; 3] {
        [
            Self::ssh(true),
            Self::account("P", "19500"),
            Self::firewall("22", "10.0.0.0/8"),
        ]
    }

    fn guard(&self) -> Option<u32> {
        (self.step != StepType::AccountLock).then_some(300)
    }

    fn port(&self) -> &'static str {
        self.args[0]
    }

    fn by_hand(&self) -> ByHand {
        ByHand::new(&testing::with_recipe(PlanBlock {
            step: self.step,
            args: self.args.iter().map(|arg| arg.to_string()).collect(),
            ..testing::block(self.guard().map(u64::from))
        }))
        .unwrap()
    }

    /// The names of the helper and those of the text, for the differences that a recipe lists.
    fn renames(&self) -> Vec<(String, String)> {
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        // The undo of the helper is an installed service, so its timer has no command.
        let collect = "RemainAfterElapse=no --collect";
        match self.step {
            StepType::AccountLock => Vec::new(),
            StepType::FirewallRestrictPort => {
                let port = self.port();
                let table = format!("manual-port-{port}");
                let rules = format!("nft -f /etc/seawall-manual/port-{port}.nft");
                let delete = format!("/usr/sbin/nft delete table inet {table}");
                let timer_command =
                    format!("/bin/sh -c for i in 1 2 3 4 5; do sleep 1; {delete} && break; done");
                let undo = "seawall-undo-firewall@p1";
                let unit = format!("undo-port-{port}");
                vec![
                    pair(collect, &format!("{collect} {timer_command}")),
                    pair(&format!("--unit={undo}.service"), &format!("--unit={unit}")),
                    pair(undo, &unit),
                    pair("seawall-p1", &table),
                    pair("nft -f -", &rules),
                ]
            }
            _ => {
                let undo = "seawall-undo-ssh@p1";
                vec![
                    pair(collect, &format!("{collect} /bin/sh /root/seawall-p1.undo")),
                    pair(&format!("--unit={undo}.service"), "--unit=undo-p1"),
                    pair(undo, "undo-p1"),
                ]
            }
        }
    }

    /// The text of the helper with the names of the printed text.
    fn renamed(&self, text: &str) -> String {
        let renames = self.renames();
        let mut text = text.to_string();
        for (helper, hand) in &renames {
            text = text.replace(helper, hand);
        }
        text
    }

    /// The rules as the text has them: with its names, and with spaces for the tabs.
    fn rules(&self, text: &str) -> String {
        self.renamed(text).replace('\t', "    ")
    }

    /// The calls that only the helper makes. All but the stops are reads.
    fn helper_alone(&self) -> Vec<(&'static str, String)> {
        // A `reverse` of any plan asks for the process of the undo that a timer of the first name starts.
        let process = "seawall-reverse-p1";
        let unit = self.renamed(match self.step {
            StepType::FirewallRestrictPort => "seawall-undo-firewall@p1",
            StepType::AccountLock => process,
            _ => "seawall-undo-ssh@p1",
        });
        let mut alone = Vec::new();
        for phase in ["apply", "confirm", "undo"] {
            for call in [
                format!("systemctl show -p LoadState --value {unit}.timer"),
                format!("systemctl show -p LoadState --value {unit}.service"),
                format!("systemctl show -p MainPID --value {process}.service"),
            ] {
                alone.push((phase, call));
            }
        }
        match self.step {
            // The plan has no guard, so the text has no timer.
            StepType::AccountLock => {
                alone.push(("undo", format!("systemctl stop {unit}.timer")));
                alone.push(("undo", format!("systemctl stop {unit}.service")));
            }
            StepType::FirewallRestrictPort => {
                for phase in ["apply", "confirm"] {
                    for call in [
                        "systemctl is-enabled seawall-firewall.service",
                        "systemctl show -p DropInPaths --value nftables.service",
                    ] {
                        alone.push((phase, call.to_string()));
                    }
                }
                alone.push(("apply", format!("fact listening {}", self.port())));
                alone.push(("confirm", "nft list tables".to_string()));
            }
            _ => {}
        }
        alone
    }

    /// The calls that only the text makes, each once and in this order.
    fn hand_alone(&self) -> Vec<Alone> {
        use Etc::{After, Before, Kept};
        let own_table = "nft list table inet manual-port-@";
        let calls: Vec<(&'static str, &str, &str, Etc)> = match self.step {
            StepType::AccountLock => vec![
                ("apply", "id -un", "getent passwd ", Before),
                ("apply", "logname", "id -un", Before),
                ("apply", "sync -f /root", "getent shadow ", Kept),
            ],
            StepType::FirewallRestrictPort => vec![
                (
                    "apply",
                    "nft -c -f /etc/seawall-manual/port-@.nft",
                    own_table,
                    After,
                ),
                (
                    "confirm",
                    own_table,
                    "systemctl stop undo-port-@.service",
                    Before,
                ),
                ("confirm", "systemctl daemon-reload", own_table, After),
                (
                    "confirm",
                    "systemctl enable manual-port-@.service",
                    "systemctl daemon-reload",
                    After,
                ),
                ("confirm", "sync -f /etc", "systemctl enable ", After),
                (
                    "undo",
                    "systemctl disable --now manual-port-@.service",
                    "sync -f /etc",
                    Before,
                ),
                (
                    "undo",
                    "systemctl daemon-reload",
                    "systemctl disable ",
                    After,
                ),
                ("undo", "sync -f /etc", "systemctl daemon-reload", After),
                ("undo", own_table, "nft list tables", After),
            ],
            _ => vec![
                ("apply", "sync -f /root", "", Kept),
                ("apply", "sync -f /etc", "systemd-run ", After),
                (
                    "confirm",
                    "sshd -T",
                    "systemctl stop undo-p1.service",
                    Before,
                ),
                (
                    "undo",
                    "sync -f /etc",
                    "systemctl try-reload-or-restart ",
                    After,
                ),
            ],
        };
        let port = self.args.first().copied().unwrap_or_default();
        calls
            .into_iter()
            .map(|(phase, call, follows, etc)| Alone {
                phase,
                call: call.replace('@', port),
                follows: follows.replace('@', port),
                etc,
            })
            .collect()
    }

    /// The apply, the confirm and the reverse of the helper, with the names of the text.
    fn helper(&self) -> Side {
        let mut fake = live(self.letter, self.expiry);
        if self.step == StepType::FirewallRestrictPort {
            let port = format!("listening {}", self.port());
            fake = fake.fact(&port, &["non-local firewall=restricted"]);
        }
        if self.drop_in {
            std::fs::write(fake.drop_in(), YES).unwrap();
            chmod(&fake.drop_in(), 0o640);
        }
        let mut side = Side {
            calls: Vec::new(),
            etc: Vec::new(),
            root: Vec::new(),
            table_file: None,
        };
        for phase in ["apply", "confirm", "undo"] {
            fake.start(&Fault::None);
            let result = match phase {
                "apply" => apply_old(&fake, self.step, &self.args, self.guard()),
                "confirm" if self.guard().is_none() => continue,
                "confirm" => confirm(&fake, None, P),
                _ => reverse(&fake, None, P),
            };
            assert_eq!(result, Ok(()), "{self:?}: {phase}");
            side.calls.extend(self.entries(&fake, phase));
            if phase == "confirm" && self.step == StepType::FirewallRestrictPort {
                side.table_file = file(&fake.table_file()).map(|text| self.rules(&text));
            }
        }
        fsops::sync_log::start(0..0);
        side
    }

    /// The events of a mode. A sync counts only where a recipe has it as an action. The runner syncs
    /// each file that it writes or removes, and the text does it with the calls `sync -f` of
    /// [`Case::hand_alone`].
    fn entries(&self, fake: &Fake, phase: &'static str) -> Vec<Entry> {
        let mut drop_ins = fake.drop_ins().into_iter();
        let mut entries = Vec::new();
        for event in fake.events() {
            let (call, input, drop_in) = match event {
                Event::Sync(folder) if folder == "accounts" => {
                    ("sync /etc".to_string(), None, None)
                }
                Event::Sync(_) => continue,
                Event::Call(call, input) => (call, input, drop_ins.next().unwrap()),
            };
            let call = match call.as_str() {
                // The text shows the `Match` blocks with `grep` (`a_match_block_is_seen`).
                "fact ssh_password_login" => "sshd -T",
                // The text asks for its own table by name.
                "nft list tables" if phase == "apply" => "nft list table inet seawall-p1",
                // The fake machine adds this to the call.
                call => call.strip_suffix(" [saved=true]").unwrap_or(call),
            };
            entries.push(Entry {
                phase,
                call: self.renamed(call),
                // The file of the text has the two lines that let it load twice.
                input: input.map(|rules| {
                    let head = "table inet seawall-p1\ndelete table inet seawall-p1\n";
                    self.rules(&format!("{head}{rules}"))
                }),
                drop_in,
            });
        }
        entries
    }
}

/// The mode and the text of a file, or `None` without one.
pub(super) fn file(path: &Path) -> Option<String> {
    Some(format!("{:o}\n{}", mode(path)?, text(path)))
}

/// The mode of a file or a folder, or `None` without one.
fn mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(std::fs::metadata(path).ok()?.permissions().mode() & 0o7777)
}

/// What the commands of one part exited with and printed.
type Answers = Vec<(Option<i32>, String)>;

/// A machine in a temporary folder with the stand-ins, for the printed text.
struct Machine {
    root: PathBuf,
    /// The umask of the person.
    umask: &'static str,
}

impl Machine {
    fn new(case: &Case) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "seawall-by-hand-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let machine = Self { root, umask: "022" };
        // A shell writes the stand-ins. A program that this process has written cannot start while a
        // child of another test still holds the file open.
        let folders = "root etc/ssh/sshd_config.d etc/systemd/system live/log live/tables live/units \
            usr/sbin";
        let setup = format!(
            "set -e; umask 022; mkdir '{0}'; cd '{0}'; mkdir -p {folders}; echo '{1}' >live/letter; \
             echo 'Include /etc/ssh/sshd_config.d/*.conf' >etc/ssh/sshd_config; \
             echo '{2}' >live/expiry; echo 0 >live/busy; \
             printf %s \"$1\" >usr/sbin/sudo; chmod 755 usr/sbin/sudo; \
             for name in {PROGRAMS}; do [ $name = sudo ] || ln usr/sbin/sudo usr/sbin/$name; done",
            machine.root.display(),
            case.letter,
            case.expiry
        );
        let stand_in = STAND_IN.replace("@@", machine.root.to_str().unwrap());
        let made = Command::new("/bin/sh")
            .args(["-c", &setup, "sh", &stand_in])
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        if case.drop_in {
            std::fs::write(machine.drop_in(), YES).unwrap();
            chmod(&machine.drop_in(), 0o640);
        }
        machine
    }

    /// The place of a path of a server.
    fn at(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    fn drop_in(&self) -> PathBuf {
        self.at("/etc/ssh/sshd_config.d/00-seawall.conf")
    }

    /// Makes the next deletes of a table, and looks at one table, fail.
    fn busy(&self, calls: u32) {
        std::fs::write(self.root.join("live/busy"), calls.to_string()).unwrap();
    }

    /// Runs one command as it is printed, with its paths under the folder of the machine. The shell of
    /// the person expands no pattern, as when only root can list the folder.
    fn sh(&self, phase: &str, command: &str) -> (Option<i32>, String) {
        std::fs::write(self.root.join("live/phase"), phase).unwrap();
        let mut command = command.to_string();
        for dir in ["etc/", "root/", "usr/sbin/"] {
            command = command.replace(&format!("/{dir}"), &format!("\u{1}{dir}"));
        }
        let command = command.replace('\u{1}', &format!("{}/", self.root.display()));
        let path = format!("{}:/usr/bin:/bin", self.root.join("usr/sbin").display());
        let out = Command::new("/bin/sh")
            .args(["-c", &format!("umask {}; set -f\n{command}", self.umask)])
            .env("PATH", path)
            .env("LC_ALL", "C")
            .output()
            .unwrap();
        let text = [out.stdout, out.stderr].concat();
        (out.status.code(), String::from_utf8(text).unwrap())
    }

    /// Runs the parts in order, one command after the other.
    fn run<'a>(&self, parts: impl IntoIterator<Item = &'a Part>) -> Vec<(&'a Part, Answers)> {
        let mut phase = "apply";
        let mut answers = Vec::new();
        for part in parts {
            phase = match part.kind {
                Kind::Confirm => "confirm",
                Kind::Undo => "undo",
                _ => phase,
            };
            let ran = part.commands.iter().map(|command| self.sh(phase, command));
            answers.push((part, ran.collect()));
        }
        answers
    }

    /// The calls of the stand-ins so far, with the paths of a server.
    fn calls(&self) -> Vec<Entry> {
        let log = self.root.join("live/log");
        let count = std::fs::read_dir(&log).unwrap().count();
        let entry = |number: usize| {
            let read =
                |name: &str| std::fs::read_to_string(log.join(format!("{number:04}/{name}")));
            Entry {
                phase: match read("phase").unwrap().as_str() {
                    "apply" => "apply",
                    "confirm" => "confirm",
                    _ => "undo",
                },
                call: read("call")
                    .unwrap()
                    .replace(&format!("{}/", self.root.display()), "/"),
                input: read("input").ok(),
                drop_in: read("drop_in").ok(),
            }
        };
        (0..count).map(entry).collect()
    }

    /// The checksums of the files of a folder, `etc` or `root`, at each call.
    fn files(&self, dir: &str) -> Vec<String> {
        let read = |number| text(&self.root.join(format!("live/log/{number:04}/{dir}")));
        (0..self.calls().len()).map(read).collect()
    }

    /// Everything that a form can leave: the folders that it writes with their files, the loaded tables
    /// and units, and the values of the account.
    fn state(&self) -> String {
        let out = Command::new("/bin/sh")
            .arg("-c")
            .arg("find root etc -type d | sort; find root etc live/tables live/units -type f -exec stat -c '%n %a' {} + -exec cat {} + | sort; cat live/letter live/expiry")
            .current_dir(&self.root)
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Runs the whole text on the machine: the change, the confirm and then the undo.
fn hand(machine: &Machine, by_hand: &ByHand) -> Side {
    let (undo, change) = by_hand.parts.split_last().unwrap();
    machine.run(change);
    let port = by_hand.parts.iter().flat_map(|part| &part.commands);
    let rules = port
        .filter_map(|command| command.strip_prefix("sudo nft -f "))
        .next();
    let table_file = rules.and_then(|path| file(&machine.at(path)));
    machine.run([undo]);
    Side {
        calls: machine.calls(),
        etc: machine.files("etc"),
        root: machine.files("root"),
        table_file,
    }
}

/// The first thing that the text does not do as the helper does it.
fn compare(case: &Case, helper: &Side, hand: &Side) -> Result<(), String> {
    let helper_alone = case.helper_alone();
    let helper_calls: Vec<&Entry> = helper
        .calls
        .iter()
        .filter(|e| !helper_alone.contains(&(e.phase, e.call.clone())))
        .collect();
    let places = case.hand_alone();
    let (alone, both): (Vec<usize>, Vec<usize>) = (0..hand.calls.len()).partition(|at| {
        let e = &hand.calls[*at];
        places
            .iter()
            .any(|p| (p.phase, &p.call) == (e.phase, &e.call))
    });
    let hand_calls: Vec<&Entry> = both.iter().map(|at| &hand.calls[*at]).collect();
    for at in 0..helper_calls.len().max(hand_calls.len()) {
        let (helper, hand) = (helper_calls.get(at), hand_calls.get(at));
        if helper != hand {
            return Err(format!(
                "the helper does {helper:#?}\nand the text {hand:#?}"
            ));
        }
    }
    let of_text = alone.iter().map(|at| &hand.calls[*at]);
    if !of_text
        .clone()
        .map(|e| (e.phase, &e.call))
        .eq(places.iter().map(|p| (p.phase, &p.call)))
    {
        let calls: Vec<_> = of_text.map(|e| (e.phase, &e.call)).collect();
        return Err(format!("the text alone does {calls:?}"));
    }
    for (at, place) in alone.into_iter().zip(&places) {
        let before = at.checked_sub(1).map_or("", |at| &hand.calls[at].call);
        let in_phase = |at: &usize| hand.calls[*at].phase == place.phase;
        // The first call of a phase finds what the last call of the phase before found.
        let first = (0..at).find(in_phase).unwrap_or(at.saturating_sub(1));
        let last = (at..hand.calls.len()).rfind(in_phase).unwrap_or(at);
        let end = if place.etc == Etc::After { last } else { first };
        if !before.starts_with(&place.follows)
            || place.follows.is_empty() != before.is_empty()
            || hand.etc[at] != hand.etc[end]
            || (place.etc == Etc::Kept && hand.root[at] != hand.root[last])
        {
            return Err(format!(
                "{place:?} comes after {before:?} and finds {}",
                hand.etc[at]
            ));
        }
    }
    if helper.table_file != hand.table_file {
        return Err(format!(
            "the table file of the helper is {:?}\nand that of the text {:?}",
            helper.table_file, hand.table_file
        ));
    }
    Ok(())
}

/// Whether each look for something that a run before left says so, and whether none does.
fn looks(answers: &[(&Part, Answers)]) -> (bool, bool) {
    let found: Vec<bool> = answers
        .iter()
        .filter(|(part, _)| {
            part.sentences
                .concat()
                .contains("It must say \"No such file\"")
        })
        .flat_map(|(_, answers)| answers)
        .map(|(_, printed)| !printed.contains("No such file"))
        .collect();
    assert!(!found.is_empty());
    (found.iter().all(|f| *f), !found.contains(&true))
}

/// Every command of the change works, and a command of the undo fails only with a word that the text
/// calls fine. No command prints the hash of a password.
fn assert_works(answers: &[(&Part, Answers)]) {
    for (part, answers) in answers {
        for (command, (code, printed)) in part.commands.iter().zip(answers) {
            let sentences = part.sentences.join(" ");
            let fine = *code == Some(0)
                || ["not loaded", "does not exist", "No such file"]
                    .iter()
                    .any(|word| printed.contains(word) && sentences.contains(word));
            assert!(fine, "{command}: {code:?}: {printed}");
            assert!(!printed.contains("SECRET"), "{command}: {printed}");
        }
    }
}

/// The text does what the helper does: the same calls with the same words and rules in the same order,
/// and the same files at each call, but for the listed differences.
#[test]
fn same_calls() {
    let mut cases = vec![Case::ssh(false), Case::ssh(true)];
    for letter in ["P", "NP", "L"] {
        for expiry in ["", "19500"] {
            cases.push(Case::account(letter, expiry));
        }
    }
    cases.push(Case::firewall("1", "10.0.0.0/8,192.0.2.1"));
    cases.push(Case::firewall("65535", "2001:db8::/32"));
    cases.push(Case::firewall("22", "2001:db8::/32,192.0.2.1"));
    for case in &cases {
        let machine = Machine::new(case);
        let hand = hand(&machine, &case.by_hand());
        if let Err(why) = compare(case, &case.helper(), &hand) {
            panic!("{case:?}: {why}");
        }
    }
}

/// The first look stops a second run, and the undo makes a new run possible: after a whole run, and
/// after the timer has undone the change. Each undo leaves the machine as it was: it removes the folders
/// that the text made, and keeps an empty one that was there before. Deletes of a table fail, as
/// beside another program that changes the rules: the timer tries again, and UNDO keeps the timer. The
/// person has a strict umask, and the first look of a person who is not root must still see into the
/// folder of the rules.
#[test]
fn a_second_run_stops_and_the_undo_makes_room() {
    let [ssh, account, firewall] = Case::each();
    let cases = [
        (ssh, false),
        (account, false),
        (firewall.clone(), false),
        (firewall, true),
    ];
    for (case, drop_in_folder) in cases {
        let mut machine = Machine::new(&case);
        machine.umask = "027";
        if drop_in_folder {
            std::fs::create_dir(machine.at("/etc/systemd/system/nftables.service.d")).unwrap();
        }
        let before = machine.state();
        let by_hand = case.by_hand();
        let (undo, change) = by_hand.parts.split_last().unwrap();
        let first = machine.run(change);
        assert_works(&first);
        if case.step == StepType::FirewallRestrictPort {
            assert_eq!(mode(&machine.at("/etc/seawall-manual")), Some(0o755));
        }
        assert!(looks(&first).1, "{case:?}: {first:?}");
        let looked: Vec<_> = change.iter().filter(|p| p.kind == Kind::Look).collect();
        let second = machine.run(looked.iter().copied());
        assert!(looks(&second).0, "{case:?}: {second:?}");
        assert_works(&machine.run([undo]));
        assert_eq!(machine.state(), before, "{case:?}");

        // The timer runs its command before the person confirms.
        let confirm = change.iter().position(|p| p.kind == Kind::Confirm);
        if let Some(confirm) = confirm {
            assert!(looks(&machine.run(&change[..confirm])).1, "{case:?}");
            let mut commands = change.iter().flat_map(|part| &part.commands);
            let timer = commands.find(|c| c.starts_with("sudo systemd-run "));
            let (_, command) = timer.unwrap().split_once(" --collect ").unwrap();
            if case.step == StepType::FirewallRestrictPort {
                // The delete of UNDO fails, and then its look too: the list shows the table, and the
                // timer stays.
                let left = ["tables/manual-port-22", "units/undo-port-22.timer"];
                let left = left.map(|name| machine.at("live").join(name));
                for busy in [1, 2] {
                    machine.busy(busy);
                    let answers = machine.run([undo]);
                    let listed =
                        |(_, printed): &(_, String)| printed.contains("table inet manual-port-22");
                    assert!(answers[0].1.iter().any(listed), "{answers:?}");
                    assert!(left.iter().all(|path| path.exists()), "{busy}: {left:?}");
                }
            }
            // Only the last of the five deletes works.
            machine.busy(4);
            assert_eq!(machine.sh("undo", command).0, Some(0), "{case:?}");
            std::fs::remove_dir_all(machine.at("live/units")).unwrap();
            std::fs::create_dir(machine.at("live/units")).unwrap();
            let calls = machine.calls().len();
            assert_works(&machine.run([undo]));
            assert_eq!(machine.state(), before, "{case:?}");
            // A table that is gone counts as done, so UNDO comes to the stop of the timer.
            let stops = |e: &Entry| e.call.starts_with("systemctl stop undo-");
            assert!(machine.calls()[calls..].iter().any(stops), "{case:?}");
        }
        let again = machine.run(change);
        assert_works(&again);
        assert!(looks(&again).1, "{case:?}: {again:?}");

        // The rules of a second port share the folders. The undo of the first port keeps them.
        if case.step == StepType::FirewallRestrictPort {
            let other = Case::firewall("1", "10.0.0.0/8").by_hand();
            let (other_undo, other_change) = other.parts.split_last().unwrap();
            assert_works(&machine.run(other_change));
            assert_works(&machine.run([undo]));
            assert!(machine.at("/etc/seawall-manual/port-1.nft").exists());
            assert_works(&machine.run([other_undo]));
            assert_eq!(machine.state(), before, "{case:?}");
        }
    }
}

/// A run that stopped before the undo script leaves a copy. The next run must not put it back.
#[test]
fn an_old_copy_is_not_put_back() {
    let case = Case::ssh(false);
    let machine = Machine::new(&case);
    let before = machine.state();
    std::fs::write(machine.at("/root/seawall-p1.before"), YES).unwrap();
    assert_works(&machine.run(&case.by_hand().parts));
    assert_eq!(machine.state(), before);
}

/// The undo of an account with a letter that no recipe knows stops before it changes something, and
/// keeps its two files.
#[test]
fn an_unknown_letter_stops_the_undo() {
    let case = Case::account("X", "");
    let machine = Machine::new(&case);
    let by_hand = case.by_hand();
    let (undo, change) = by_hand.parts.split_last().unwrap();
    machine.run(change);
    let before = (machine.state(), machine.calls());
    let answers = machine.run([undo]);
    assert_eq!(answers[0].1.last().unwrap().0, Some(1), "{answers:?}");
    assert_eq!((machine.state(), machine.calls()), before);
}

/// When a program of the undo fails, or answers that it worked and changes nothing, the undo stops
/// before it removes the values from before, and its timer stays. So the undo can run again.
#[test]
fn an_undo_that_fails_keeps_the_values_and_the_timer() {
    let account = Case::account("P", "19500");
    let ssh = Case::ssh(true);
    // `chage` changes the date only, and `usermod` the letter only. The `cp` is one that a stop ends
    // after it has emptied its file.
    let cut = "for to; do :; done; : >\"$to\"; exit 1";
    for (case, program, script) in [
        (&account, "chage", ""),
        (&account, "usermod", ""),
        (&ssh, "sshd", "exit 1"),
        (&ssh, "cp", cut),
    ] {
        let machine = Machine::new(case);
        let before = machine.state();
        let by_hand = case.by_hand();
        let (undo, change) = by_hand.parts.split_last().unwrap();
        let confirm = change.iter().position(|p| p.kind == Kind::Confirm);
        let drop_in = file(&machine.drop_in());
        machine.run(&change[..confirm.unwrap_or(change.len())]);
        let changed = file(&machine.drop_in());
        let mut files = ["undo", "before"]
            .map(|end| machine.at(&format!("/root/seawall-p1.{end}")))
            .to_vec();
        files.extend(confirm.map(|_| machine.at("live/units/undo-p1.timer")));
        let kept: Vec<_> = files.iter().map(|path| Some(file(path).unwrap())).collect();
        let stand_in = machine.at("/usr/sbin").join(program);
        let replace = |command: &str| {
            let made = Command::new("/bin/sh")
                .args(["-c", command, script])
                .current_dir(machine.at("/usr/sbin"))
                .env("name", program)
                .status();
            assert!(made.unwrap().success(), "{program}: {command}");
        };
        let own = stand_in.exists();
        replace("rm -f $name; printf '#!/bin/sh\n%s\n' \"$0\" >$name; chmod 755 $name");
        let answers = machine.run([undo]);
        assert_eq!(answers[0].1.last().unwrap().0, Some(1), "{answers:?}");
        let left: Vec<_> = files.iter().map(|path| file(path)).collect();
        assert_eq!(left, kept, "{program}");
        let now = file(&machine.drop_in());
        assert!(now == drop_in || now == changed, "{program}: {now:?}");

        replace(if own { "ln -f sudo $name" } else { "rm $name" });
        assert_works(&machine.run([undo]));
        assert_eq!(machine.state(), before, "{program}");
    }
}

/// The first look shows a drop-in that is a link, which the helper refuses. The undo could not put the
/// link back.
#[test]
fn a_drop_in_that_is_a_link_is_seen() {
    let case = Case::ssh(false);
    let machine = Machine::new(&case);
    std::os::unix::fs::symlink("missing.conf", machine.drop_in()).unwrap();
    let by_hand = case.by_hand();
    let answers = machine.run(by_hand.parts.iter().filter(|p| p.kind == Kind::Look));
    let mut printed = answers.iter().flat_map(|(_, answers)| answers);
    let link = |line: &str| line.starts_with('l') && line.contains("-> missing.conf");
    assert!(printed.any(|(_, line)| link(line)), "{answers:?}");
}

/// The check before the reload shows what turns a password on again for some people, which `sshd -T`
/// alone does not show: the `Match` blocks of each file, and the `Include` lines that name more files.
#[test]
fn a_match_block_is_seen() {
    let case = Case::ssh(false);
    let by_hand = case.by_hand();
    let reload = |part: &Part| {
        part.commands
            .concat()
            .starts_with("sudo systemctl try-reload")
    };
    let reload = by_hand.parts.iter().position(reload).unwrap();
    for (path, lines) in [
        (
            "/etc/ssh/sshd_config",
            "Include more/*.conf\nMatch User guest\n    PasswordAuthentication yes\n",
        ),
        (
            "/etc/ssh/sshd_config.d/50-local.conf",
            "match all\n\tkbdinteractiveauthentication yes\n\tChallengeResponseAuthentication=yes\n\
             \tSKeyAuthentication yes\n",
        ),
    ] {
        let machine = Machine::new(&case);
        std::fs::write(machine.at(path), lines).unwrap();
        let answers = machine.run(&by_hand.parts[..reload]);
        let checks = answers.iter().filter(|(part, _)| part.kind == Kind::Check);
        let printed: String = checks
            .flat_map(|(_, answers)| answers)
            .map(|(_, printed)| printed.as_str())
            .collect();
        for line in lines.lines() {
            assert!(printed.contains(line), "{path}: {line}: {printed}");
        }
    }
}

/// The comparison finds a text that differs from the recipe in one place.
#[test]
fn a_broken_recipe_is_found() {
    let [ssh, account, firewall] = Case::each();
    /// A change of the commands of a text.
    type Break = fn(&mut Vec<Part>);
    fn replace(parts: &mut [Part], old: &str, new: &str) {
        let commands = parts.iter_mut().flat_map(|part| &mut part.commands);
        let mut found = 0;
        for command in commands.filter(|command| command.contains(old)) {
            *command = command.replacen(old, new, 1);
            found += 1;
        }
        assert!(found > 0, "{old}");
    }
    fn at(parts: &[Part], command: &str) -> usize {
        let has = |part: &Part| part.commands.iter().any(|c| c.starts_with(command));
        parts.iter().position(has).unwrap()
    }
    let broken: [(&str, &Case, Break); 13] = [
        ("a word", &account, |p| replace(p, "-L -e 1 ", "-L -e 2 ")),
        ("a line of the drop-in", &ssh, |p| {
            replace(p, "KbdInteractiveAuthentication no\n", "")
        }),
        ("a line of the rules", &firewall, |p| {
            replace(p, "    iif \"lo\" accept\n", "")
        }),
        ("the mode", &ssh, |p| replace(p, "-m 0600", "-m 0644")),
        ("a call is gone", &ssh, |p| {
            let reload = at(p, "sudo systemctl try-reload");
            p[reload].commands.clear();
        }),
        ("the stop of the service is gone", &firewall, |p| {
            let confirm = at(p, "sudo systemctl stop");
            p[confirm].commands.remove(1);
        }),
        ("the enable is gone", &firewall, |p| {
            let enable = at(p, "sudo systemctl enable");
            p[enable].commands.pop();
        }),
        ("two calls in the other order", &firewall, |p| {
            let (timer, load) = (at(p, "sudo systemd-run"), at(p, "sudo nft -f"));
            p.swap(timer, load);
        }),
        ("a call that no list names", &ssh, |p| {
            let reload = at(p, "sudo systemctl try-reload");
            let restart = "sudo systemctl restart ssh.service".to_string();
            p[reload].commands.push(restart);
        }),
        ("the sync comes before the write", &ssh, |p| {
            let write = at(p, "sudo install");
            p[write].commands.rotate_right(1);
        }),
        ("the sync comes before the undo script", &account, |p| {
            let script = at(p, "sudo tee /root/");
            p[script].commands.rotate_right(1);
        }),
        ("the unit goes before its disable", &firewall, |p| {
            let commands = &mut p.last_mut().unwrap().commands;
            let place = |word: &str| commands.iter().position(|c| c.starts_with(word));
            let disable = place("sudo systemctl disable").unwrap();
            let remove = place("sudo rm -f").unwrap();
            commands.swap(disable, remove);
        }),
        ("the last look comes before the stop", &firewall, |p| {
            let confirm = at(p, "sudo systemctl stop");
            p[confirm].commands.rotate_right(1);
        }),
    ];
    for (name, case, change) in broken {
        let mut by_hand = case.by_hand();
        change(&mut by_hand.parts);
        let hand = hand(&Machine::new(case), &by_hand);
        assert!(compare(case, &case.helper(), &hand).is_err(), "{name}");
    }

    let hand = hand(&Machine::new(&ssh), &ssh.by_hand());
    let mut helper = ssh.helper();
    assert_eq!(compare(&ssh, &helper, &hand), Ok(()));
    let reload = helper.calls.iter_mut().find(|e| e.call.contains("reload"));
    reload.unwrap().call = "systemctl restart ssh.service".to_string();
    assert!(
        compare(&ssh, &helper, &hand).is_err(),
        "a word of the helper"
    );
}
