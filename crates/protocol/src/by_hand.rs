//! The shell form of a recipe: the commands with which a person makes the change of a plan, and takes
//! it back, without Seawall. `seawall fix manual` prints it.
//!
//! The commands come from the [`Recipe`] of the step, which the helper carries out: its words, inputs,
//! file contents, paths and modes. Each [`Action`], [`Call`] and [`Check`] of a recipe has an arm here that
//! gives its commands, or none with the reason, so a new one does not compile without one. Only the
//! parts that a recipe has no action for are written here: the first look, the undo script, and the
//! unit that loads a firewall table after a restart. [`Recipe::differences`] lists what is not the same as
//! with Seawall.
//!
//! Nothing here starts a program or writes a file. The test `same_calls` of the helper compares the
//! commands with what the helper does.

use crate::plan_block::{PlanBlock, format_utc};
use crate::recipe::{
    Action, Call, Check, DROP_IN_DIR, Difference, Folder, Guard, HELPER_PATH, Keep, NFTABLES_UNIT,
    Place, PlanId, Prior, Recipe, Table, UndoTimer,
};
use crate::steps::StepType;
use crate::tables::Program;

/// The folder of the rules files that a person writes.
const RULES_DIR: &str = "/etc/seawall-manual";
/// The mark that says that the commands made the folder of the drop-in of `nftables.service`. The tables of
/// all ports share it, so it goes with the folder and not with the first table.
const MADE_DROP_IN_DIR: &str = "/etc/seawall-manual/made-nftables.service.d";
/// The main configuration file of the SSH server, which includes the files of [`DROP_IN_DIR`].
const SSHD_CONFIG: &str = "/etc/ssh/sshd_config";
/// The lines that can turn a password on again for some people, outside comments: those that
/// `parse::sshd::match_flags` reads.
const MATCH_LINES: &str = "\"^[^#]*(match|include|passwordauthentication|\
    kbdinteractiveauthentication|challengeresponseauthentication|skeyauthentication)\"";
/// The folder of the units of a server.
const UNITS_DIR: &str = "/etc/systemd/system";
/// The orders of the unit of a hand-made table: those of `helper/seawall-firewall.service`, whose
/// comments say why it waits for no mount and names the services.
const UNIT_ORDER: &str = "After=nftables.service\n\
    Before=systemd-networkd.service NetworkManager.service networking.service connman.service \
    dhcpcd.service wicked.service shutdown.target\n";
/// The prefix of a command that a person runs. A script of root has none.
const SUDO: &str = "sudo ";
/// What to do when the first look finds something.
const STOP: &str = "It must say \"No such file\". Otherwise somebody ran these commands already, \
    so stop here. To start again, do UNDO first.";
/// The sentences look for English words, and `ls` answers in the language of the session. `sudo` keeps
/// this variable.
const ENGLISH: &str = "export LC_ALL=C";
/// Writes the changed files of `/etc` to the disk, as the helper does for each file.
const SYNC: &str = "sync -f /etc";
/// Writes the undo script and what it puts back to the disk.
const SYNC_UNDO: &str = "sync -f /root";
/// The longest line of a sentence in the text.
const WIDTH: usize = 78;

/// What a part of the text is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A look before the first change, which says whether to go on.
    Look,
    /// A step of the change.
    Step,
    /// A check of the change.
    Check,
    /// The end of the undo timer.
    Confirm,
    /// The way back.
    Undo,
}

impl Kind {
    /// The word in the JSON of `seawall fix manual`.
    pub fn word(self) -> &'static str {
        match self {
            Self::Look => "look",
            Self::Step => "step",
            Self::Check => "check",
            Self::Confirm => "confirm",
            Self::Undo => "undo",
        }
    }
}

/// One part of the text: some sentences, and the commands that belong to them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    /// What the part is for.
    pub kind: Kind,
    /// Its place in the order. The undo has none, because it is not the next step.
    pub number: Option<usize>,
    /// What it does and what to look for.
    pub sentences: Vec<String>,
    /// The commands for `/bin/sh`. One can have several lines.
    pub commands: Vec<String>,
}

/// The change of one plan by hand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByHand {
    /// The target of the plan.
    pub target: String,
    /// The plan id.
    pub plan_id: String,
    /// [`Recipe::title`].
    pub title: String,
    /// The end of the plan's validity, as a UTC time.
    pub not_after: String,
    /// Why nobody may approve the plan after the change by hand, and how long it stays open. For a
    /// declined plan, what Seawall does not do.
    pub warning: String,
    /// Whether an approver declined the plan ([`Self::declined`]).
    declined: bool,
    /// [`Recipe::why`].
    pub why: &'static str,
    /// [`Recipe::worst_effect`].
    pub worst_effect: &'static str,
    /// What somebody with the rights of the fix can do.
    pub rights: &'static str,
    /// What is not the same as with Seawall.
    pub differences: Vec<Difference>,
    /// The parts, in order. The last one is the undo.
    pub parts: Vec<Part>,
}

impl ByHand {
    /// The shell form of the plan. An error for a block whose recipe is not one of this program, and for a guard delay
    /// that does not fit the step: the commands never have an invented delay, and never leave the
    /// timer out without a word.
    pub fn new(block: &PlanBlock) -> Result<Self, String> {
        let words: Vec<&str> = block.args.iter().map(String::as_str).collect();
        let no_recipe = || "this program does not have the recipe of the plan".to_string();
        let recipe = Recipe::of_block(block).ok_or_else(no_recipe)?;
        let plan = PlanId::new(&block.plan_id).ok_or_else(no_recipe)?;
        let delay = block.guard.and_then(|delay| u32::try_from(delay).ok());
        let form = |port| Form { plan: &plan, port };
        let mut parts = match (block.step, words.as_slice(), delay) {
            (StepType::SshDisablePasswordLogin, [], Some(delay)) => form("").ssh(&recipe, delay),
            (StepType::AccountLock, [account], None) if block.guard.is_none() => {
                form("").account(&recipe, account)
            }
            (StepType::FirewallRestrictPort, [port, addresses], Some(delay)) => {
                form(port).firewall(&recipe, addresses, delay)
            }
            _ => return Err("the guard delay of the plan does not fit its step".to_string()),
        };
        parts.insert(0, english());
        // The undo can run later, in another session.
        if let Some(undo) = parts.last_mut() {
            undo.commands.insert(0, ENGLISH.to_string());
        }
        let numbered = parts.iter_mut().filter(|part| part.kind != Kind::Undo);
        for (at, part) in numbered.enumerate() {
            part.number = Some(at + 1);
        }
        let not_after = format_utc(block.not_after).map_err(|e| e.to_string())?;
        Ok(Self {
            target: block.target.clone(),
            plan_id: block.plan_id.clone(),
            title: recipe.title.clone(),
            warning: warning(block, &not_after),
            declined: false,
            not_after,
            why: recipe.why,
            worst_effect: recipe.worst_effect,
            rights: recipe.rights.sentence,
            differences: recipe.differences(),
            parts,
        })
    }

    /// The form for a plan that an approver declined: it can never run, so its text has no time limit
    /// and no advice about an applied or an unknown plan. It has no date, because the record line of
    /// the decline holds the SHA-256 of [`Self::text`], which is made before the line has its time.
    #[must_use]
    pub fn declined(mut self) -> Self {
        self.declined = true;
        self.warning =
            "This plan is declined and can never run. Seawall takes no part in this change, \
                        and \"seawall fix reverse\" does not undo it."
                .to_string();
        self
    }

    /// The whole text, as a person reads and pastes it.
    pub fn text(&self) -> String {
        let mut text = format!("BY HAND ON {}: {}\n", self.target, self.title);
        if self.declined {
            text.push_str(&format!(
                "Plan {}, declined. Later, ask for a new plan first.\n",
                self.plan_id
            ));
        } else {
            text.push_str(&format!(
                "Plan {}, valid until {}. Later, ask for a new plan first.\n\
                 Do not run these when Seawall has applied this plan.\n",
                self.plan_id, self.not_after
            ));
            // Nobody knows whether the step of such a plan is applied.
            let settle = format!(
                "If the state of this plan is unknown, run \"seawall fix settle {}\" first. Go on only \
                 when the state is then failed or reversed.",
                self.target
            );
            text.push_str(&wrapped(&settle, "", ""));
        }
        text.push_str(&wrapped(&self.warning, "", ""));
        text.push_str(
            "Save this whole text before step 1, because UNDO is in it. You cannot print it\n\
             again after the gateway restarts.\n\
             Keep this session open until the end. Run the steps one by one.\n\n",
        );
        for (name, sentence) in [
            ("Why", self.why),
            ("Worst effect", self.worst_effect),
            ("Rights", self.rights),
        ] {
            text.push_str(&wrapped(&format!("{name}: {sentence}"), "", "  "));
        }
        text.push_str("Not the same as with Seawall:\n");
        for difference in &self.differences {
            text.push_str(&wrapped(difference.sentence(), "- ", "  "));
        }
        for part in &self.parts {
            let name = match part.number {
                Some(number) => format!("{number}. "),
                None => String::new(),
            };
            text.push('\n');
            text.push_str(&wrapped(&(name + &part.sentences.join(" ")), "# ", "# "));
            for command in &part.commands {
                text.push_str(command);
                text.push('\n');
            }
        }
        text.push_str(&format!(
            "\nThen: seawall check --target {}\n\
             Show this again: seawall fix manual {}\n\
             This works only while the gateway holds the plan, so not after its restart.\n",
            self.target, self.plan_id
        ));
        text
    }
}

/// The gateway does not see the change by hand, so the plan stays pending until an approver declines it. An
/// approval does not look for the finding again, and the helper then saves the changed state as the
/// one from before.
fn warning(block: &PlanBlock, not_after: &str) -> String {
    let (plan, target) = (&block.plan_id, &block.target);
    format!(
        "Do not approve this plan after you start, and tell the other approvers. Otherwise Seawall \
         takes your change as the earlier state. A later \"seawall fix reverse\" then does not bring \
         back the old setting. An approver ends the plan with \"seawall fix decline {plan}\". While nobody \
         approves it, it stays open until {not_after}. Until then, Seawall makes and reverses no \
         other fix for {target}."
    )
}

/// The text in lines of at most 78 characters, with a prefix for the first and the other lines. The
/// screen of `seawall fix approve` uses it too.
pub fn wrapped(text: &str, first: &str, other: &str) -> String {
    let mut out = first.to_string();
    let mut length = first.len();
    let mut starts = true;
    for word in text.split(' ') {
        if !starts && length + 1 + word.len() > WIDTH {
            out.push('\n');
            out.push_str(other);
            length = other.len();
            starts = true;
        }
        if !starts {
            out.push(' ');
            length += 1;
        }
        out.push_str(word);
        length += word.len();
        starts = false;
    }
    out.push('\n');
    out
}

/// The word as `/bin/sh` reads it back.
fn quoted(word: &str) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c);
    if !word.is_empty() && word.chars().all(safe) {
        return word.to_string();
    }
    format!("'{}'", word.replace('\'', r"'\''"))
}

/// A program by its name, with its words.
fn line(program: Program, words: &[String]) -> String {
    let words = words.iter().map(|word| quoted(word));
    std::iter::once(program.name().to_string())
        .chain(words)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The command that writes the text to the file.
fn tee(path: &str, text: &str) -> String {
    format!("{SUDO}tee {path} >/dev/null <<'EOF'\n{text}EOF")
}

fn part(kind: Kind, sentences: &[&str], commands: Vec<String>) -> Part {
    Part {
        kind,
        number: None,
        sentences: sentences
            .iter()
            .filter(|sentence| !sentence.is_empty())
            .map(|sentence| sentence.to_string())
            .collect(),
        commands,
    }
}

/// The part that makes the answers of the programs English.
fn english() -> Part {
    part(
        Kind::Look,
        &[
            "Sets the messages of this session to English, because the next steps look for English words.",
        ],
        vec![ENGLISH.to_string()],
    )
}

/// The names of the shell form of one plan. `port` is empty for a step without a firewall table.
struct Form<'a> {
    plan: &'a PlanId,
    port: &'a str,
}

impl Form<'_> {
    /// The copy or the values from before the change.
    fn before(&self) -> String {
        format!("/root/seawall-{}.before", self.plan)
    }

    /// The undo script.
    fn script(&self) -> String {
        format!("/root/seawall-{}.undo", self.plan)
    }

    /// The hand-made table, which also gives its unit and the drop-in of `nftables.service` their names.
    fn table(&self) -> String {
        format!("manual-port-{}", self.port)
    }

    fn rules(&self) -> String {
        format!("{RULES_DIR}/port-{}.nft", self.port)
    }

    fn unit(&self) -> String {
        format!("{UNITS_DIR}/{}.service", self.table())
    }

    fn drop_in_dir(&self) -> String {
        format!("{UNITS_DIR}/{NFTABLES_UNIT}.d")
    }

    fn drop_in(&self) -> String {
        format!("{}/{}.conf", self.drop_in_dir(), self.table())
    }

    /// The command that makes the folder of the drop-in when it is missing, after the mark: when the
    /// command stops between the two, a second run still knows the folder as its own. The mode of the
    /// folder does not depend on the umask of the person.
    fn make_drop_in_dir(&self) -> String {
        let dir = self.drop_in_dir();
        format!(
            "{SUDO}test -d {dir} || {{ {SUDO}touch {MADE_DROP_IN_DIR} && \
             {SUDO}install -d -m 0755 {dir}; }}"
        )
    }

    /// The commands that remove the folders that the text made, when they are empty. The mark goes only
    /// when its folder is gone, because the drop-in of another port can still be there.
    fn remove_folders(&self) -> Vec<String> {
        let dir = self.drop_in_dir();
        let rmdir = "rmdir --ignore-fail-on-non-empty";
        vec![
            format!(
                "{SUDO}test ! -e {MADE_DROP_IN_DIR} || {SUDO}test ! -d {dir} || {SUDO}{rmdir} {dir}"
            ),
            format!("{SUDO}test -d {dir} || {SUDO}rm -f {MADE_DROP_IN_DIR}"),
            format!("{SUDO}test ! -d {RULES_DIR} || {SUDO}{rmdir} {RULES_DIR}"),
        ]
    }

    /// The undo timer and its service, without the end of the name.
    fn timer(&self) -> String {
        if self.port.is_empty() {
            format!("undo-{}", self.plan)
        } else {
            format!("undo-port-{}", self.port)
        }
    }

    /// What the undo timer runs. systemd starts it, so the program has its whole path. Another program
    /// that changes the rules can make a delete of the table fail, and nobody runs the timer again. So
    /// it tries up to 5 times. The text has no `$`, `%` or single quote, which systemd or the quotes
    /// of the printed command would change.
    fn timer_command(&self) -> Vec<String> {
        if self.port.is_empty() {
            return vec!["/bin/sh".to_string(), self.script()];
        }
        let delete = Call::DeleteTable(Table::of_plan(self.plan));
        let mut words = vec![delete.program().path().debian.to_string()];
        words.extend(self.words(&delete).unwrap_or_default());
        let delete = words.join(" ");
        let tries = format!("for i in 1 2 3 4 5; do sleep 1; {delete} && break; done");
        vec!["/bin/sh".to_string(), "-c".to_string(), tries]
    }

    /// A sentence of the recipe with the names of the shell form.
    fn renamed(&self, sentence: &str) -> String {
        if self.port.is_empty() {
            return sentence.to_string();
        }
        let table = Table::of_plan(self.plan);
        sentence
            .replace(&Place::TableFile(table.clone()).path(), &self.rules())
            .replace(table.as_str(), &self.table())
    }

    /// The words of a call. `None` for a call that the shell form does not print.
    fn words(&self, call: &Call) -> Option<Vec<String>> {
        let mut words = call.words();
        match call {
            Call::TestSshd
            | Call::ReloadSsh(_)
            | Call::FindAccount(_)
            | Call::ReadExpiry(_)
            | Call::ReadPasswordStatus(_)
            | Call::LockAccount(_)
            | Call::UnlockPassword(_)
            | Call::ClearPassword(_)
            | Call::SetExpiry(..)
            | Call::ListTables => {}
            // The same timer with another name and another command.
            Call::StartTimer(..) => {
                words[0] = format!("--unit={}", self.timer());
                words.truncate(words.iter().position(|word| word == HELPER_PATH)?);
                words.extend(self.timer_command());
            }
            Call::StopUnit(_, guard) => {
                let end = match guard {
                    Guard::Timer => "timer",
                    Guard::Service => "service",
                };
                words[1] = format!("{}.{end}", self.timer());
            }
            // The rules come from the file and not from the standard input.
            Call::LoadRules(_) | Call::TestRules(_) => {
                for word in words.iter_mut().filter(|word| *word == "-") {
                    *word = self.rules();
                }
            }
            Call::FindTable(table) | Call::DeleteTable(table) => {
                for word in words.iter_mut().filter(|word| *word == table.as_str()) {
                    *word = self.table();
                }
            }
            // `systemctl stop` says itself that a unit is not loaded.
            Call::ReadLoadState(..) => return None,
            // Only the helper has to find out whether the timer started it.
            Call::ReadMainPid(_) => return None,
            // The hand-made table has its own unit and drop-in.
            Call::ReadBootUnit | Call::ReadDropIns => return None,
        }
        Some(words)
    }

    /// The command of a call, with the part of its output that counts. `getent shadow` prints the hash
    /// of the password, so only its field 8 gets through.
    fn call(&self, call: &Call, who: &str) -> Vec<String> {
        let Some(mut words) = self.words(call) else {
            return Vec::new();
        };
        let cut = match call {
            Call::ReadPasswordStatus(_) => " | cut -d ' ' -f 2",
            Call::ReadExpiry(_) => " | cut -d : -f 8",
            // The undo script has the date in a variable. An empty one is never, as in the recipe.
            Call::SetExpiry(..) => {
                let never = words.remove(1);
                let rest = line(call.program(), &words);
                let date = format!("-E \"${{expiry:-{never}}}\"");
                return vec![format!("{who}{}", rest.replacen("-E", &date, 1))];
            }
            _ => "",
        };
        vec![format!("{who}{}{cut}", line(call.program(), &words))]
    }

    /// The commands of a check. None for a check that has only a sentence, or that looks at a part of
    /// Seawall which the hand-made table does not use.
    fn check(&self, check: &Check, who: &str) -> Vec<String> {
        match check {
            // The helper refuses a drop-in that is a link, and the undo could not put it back.
            Check::DropInFolder => vec![
                format!("{who}ls -ld {DROP_IN_DIR}"),
                format!("{who}ls -ld {}", Place::SshDropIn.path()),
            ],
            // The fact of the helper also reads the `Match` blocks, which `sshd -T` does not show.
            Check::PasswordLoginOff => vec![
                format!(
                    "{who}{} | grep -E '^(password|kbdinteractive)authentication '",
                    line(Program::Sshd, &["-T".to_string()])
                ),
                // The shell of root expands the pattern, because only root may see into the folder.
                format!(
                    "{who}/bin/sh -c 'grep -inE {MATCH_LINES} {SSHD_CONFIG} {DROP_IN_DIR}/*.conf'"
                ),
            ],
            Check::AccountExists(account) => self.call(&Call::FindAccount(account.clone()), ""),
            Check::AccountLocked(account) => [
                self.call(&Call::ReadPasswordStatus(account.clone()), who),
                self.call(&Call::ReadExpiry(account.clone()), who),
            ]
            .concat(),
            Check::AccountAsSaved(account, ..) => {
                let letter = self.call(&Call::ReadPasswordStatus(account.clone()), who);
                let expiry = self.call(&Call::ReadExpiry(account.clone()), who);
                vec![format!(
                    "if [ \"$({})\" != \"$letter\" ] || [ \"$({})\" != \"$expiry\" ]\n\
                     then echo 'the account does not have its earlier state' >&2; exit 1\n\
                     fi",
                    letter.concat(),
                    expiry.concat()
                )]
            }
            // The helper reads a fact, which no single command gives.
            Check::PortRestricted(_) => Vec::new(),
            Check::TableAbsent(table) | Check::TableLoaded(table) => {
                self.call(&Call::FindTable(table.clone()), who)
            }
            Check::TableRemoved(_) => self.call(&Call::ListTables, who),
            // The unit and the drop-in of Seawall do not load the hand-made table.
            Check::TableLasts => Vec::new(),
            // The rules file is in another folder, which is made where only root can write.
            Check::TableFolder => Vec::new(),
            Check::NoFile(place) => match place {
                Place::SshDropIn => vec![format!("{who}ls {}", place.path())],
                Place::TableFile(_) => {
                    vec![
                        format!("{who}ls {}", self.rules()),
                        format!("{who}ls {}", self.unit()),
                    ]
                }
                // Only the loader of Seawall reads a mark.
                Place::TableMark(_) => Vec::new(),
            },
        }
    }

    /// What the answer to a check must be, and what to do else. Empty for a check with no command,
    /// except for the port, which the person tries out.
    fn answer(&self, check: &Check) -> String {
        match check {
            Check::DropInFolder => {
                "The first line must start with \"d\". The command does not show a link higher on \
                 the path. The second line is about the file that this fix writes. It must start \
                 with \"-\" or say \"No such file\". Otherwise stop here, because the undo cannot \
                 put a link back."
                    .to_string()
            }
            Check::PasswordLoginOff => {
                "The first command must print \"passwordauthentication no\" and \
                 \"kbdinteractiveauthentication no\". It does not show the \"Match\" blocks, which \
                 can turn the password on again for some people. The second command shows them. Below \
                 a \"Match\" line of the same file, there must be no line with \"yes\" and no \
                 \"Include\" line. When an \"Include\" line names other files, run the second command \
                 on them too. After an error or a wrong line, go to UNDO."
                    .to_string()
            }
            Check::AccountExists(_) => "It must print one line. Otherwise stop here.".to_string(),
            Check::AccountLocked(_) => {
                "It must print \"L\" and then \"1\". Otherwise go to UNDO.".to_string()
            }
            Check::PortRestricted(port) => format!(
                "Open a connection to port {port} from an allowed address, which must work, and from \
                 another address, which must fail. Otherwise go to UNDO."
            ),
            Check::TableAbsent(_) | Check::NoFile(Place::SshDropIn | Place::TableFile(_)) => {
                STOP.to_string()
            }
            Check::TableLoaded(_) => "It must print the table. Otherwise go to UNDO.".to_string(),
            Check::TableRemoved(_) => format!(
                "The list of the tables must not name {}. When it still does, the rules are still \
                 loaded. Run UNDO again.",
                self.table()
            ),
            Check::AccountAsSaved(..)
            | Check::TableLasts
            | Check::TableFolder
            | Check::NoFile(Place::TableMark(_)) => String::new(),
        }
    }

    /// The commands of an action. None for an action that the shell form does not print.
    fn action(&self, action: &Action, who: &str) -> Vec<String> {
        let before = self.before();
        match action {
            Action::Keep(Keep::DropIn) => {
                let path = Place::SshDropIn.path();
                vec![
                    format!("{who}rm -f {before}"),
                    format!("{who}test ! -e {path} || {who}cp -a {path} {before}"),
                ]
            }
            Action::Keep(Keep::Account(account)) => {
                let letter = self.call(&Call::ReadPasswordStatus(account.clone()), "");
                let expiry = self.call(&Call::ReadExpiry(account.clone()), "");
                vec![
                    format!(
                        "{who}/bin/sh <<'EOF'\numask 077\n{} >{before}\n{} >>{before}\nEOF",
                        letter.concat(),
                        expiry.concat()
                    ),
                    format!("{who}cat {before}"),
                ]
            }
            // The name of the table is in the commands.
            Action::Keep(Keep::Table(_)) => Vec::new(),
            Action::Write(place, text) => match place {
                Place::SshDropIn => {
                    let path = place.path();
                    vec![
                        format!("{who}install -m {:04o} /dev/null {path}", place.mode()),
                        tee(&path, text),
                        format!("{who}{SYNC}"),
                    ]
                }
                Place::TableFile(table) => {
                    // A shell can take a pasted tab as a key that completes a word. `nft` reads
                    // spaces as it reads tabs.
                    let text = text.replace(table.as_str(), &self.table());
                    vec![tee(&self.rules(), &text.replace('\t', "    "))]
                }
                // Only the loader of Seawall reads a mark.
                Place::TableMark(_) => Vec::new(),
            },
            Action::Remove(place) => match place {
                Place::SshDropIn => vec![format!("{who}rm -f {}", place.path())],
                Place::TableFile(_) => vec![format!(
                    "{who}rm -f {} {} {}",
                    self.unit(),
                    self.drop_in(),
                    self.rules()
                )],
                Place::TableMark(_) => Vec::new(),
            },
            // The timer can run the script while UNDO does, and UNDO then ends that run. So each run
            // copies to a name of its own and renames the copy: the file is never half written.
            Action::PutBack(place) => {
                let path = place.path();
                vec![format!(
                    "if [ -e {before} ]\n\
                     then\n    \
                         {who}cp -a {before} {path}.undo-$$\n    \
                         {who}mv -f {path}.undo-$$ {path}\n\
                     else {who}rm -f {path}\n\
                     fi"
                )]
            }
            Action::Run(call, _) => self.call(call, who),
            Action::Repeat(call, check) => {
                // The person sees the list of the tables and runs UNDO again.
                let mut commands = self.call(call, who);
                commands.extend(self.check(check, who));
                commands
            }
            Action::Check(check) => self.check(check, who),
            Action::MakeFolder(folder) => {
                let command = match folder {
                    Folder::DropIns | Folder::Accounts => format!("mkdir -p {}", folder.path()),
                    // The mode does not depend on the umask of the person.
                    Folder::Tables => format!("install -d -m 0755 {RULES_DIR}"),
                };
                vec![format!("{who}{command}")]
            }
            Action::SyncFolder(folder) => vec![format!("{who}sync {}", folder.path())],
            Action::StartTimer(timer, delay) => {
                self.call(&Call::StartTimer(timer.clone(), *delay), who)
            }
            Action::Stop(timer, guard) => self.call(&Call::StopUnit(timer.clone(), *guard), who),
            Action::Fail(why) => vec![format!("echo {} >&2; exit 1", quoted(why))],
        }
    }

    /// The part of an action, with its sentence from the recipe and more about it. `None` for an
    /// action that the shell form does not print.
    fn part(&self, action: &Action, more: &str) -> Option<Part> {
        let commands = self.action(action, SUDO);
        let (kind, answer) = match action {
            Action::Check(check) => (Kind::Check, self.answer(check)),
            _ => (Kind::Step, String::new()),
        };
        if commands.is_empty() && answer.is_empty() {
            return None;
        }
        let sentence = self.renamed(&action.sentence());
        Some(part(kind, &[&sentence, &answer, more], commands))
    }

    /// The looks of the recipe before the first change.
    fn looks(&self, recipe: &Recipe) -> Vec<Part> {
        let looks = recipe.before.iter().filter_map(|a| self.part(a, ""));
        looks
            .map(|look| Part {
                kind: Kind::Look,
                ..look
            })
            .collect()
    }

    /// The first look of a form that keeps files in `/root`. A second run would keep the changed state
    /// in place of the one from before.
    fn look_for_script(&self) -> Part {
        let commands = vec![format!("{SUDO}ls {}", self.script())];
        part(
            Kind::Look,
            &[
                "Look first. Is there an undo script of this plan already?",
                STOP,
            ],
            commands,
        )
    }

    fn write_script(&self, text: &str) -> Part {
        part(
            Kind::Step,
            &[
                "Writes down the undo, and changes nothing yet.",
                "The last command writes the files in /root to the disk, so that a power loss cannot \
                 lose the undo.",
                "After an error, stop here.",
            ],
            vec![tee(&self.script(), text), format!("{SUDO}{SYNC_UNDO}")],
        )
    }

    /// The part that starts the undo timer.
    fn start_timer(&self, delay: u32, restart: &str) -> Option<Part> {
        let more =
            format!("Do the next steps within this time. After an error, stop here. {restart}");
        self.part(&Action::StartTimer(self.undo_timer(), delay), &more)
    }

    /// The timer whose name and command [`Form::words`] replaces, the same for every fix.
    fn undo_timer(&self) -> UndoTimer {
        UndoTimer::Transient(self.plan.clone())
    }

    fn stop_timer(&self) -> Vec<String> {
        [Guard::Timer, Guard::Service]
            .iter()
            .flat_map(|guard| self.action(&Action::Stop(self.undo_timer(), *guard), SUDO))
            .collect()
    }

    /// The part that ends the undo timer. The timer stays loaded while its service runs, so the
    /// service is stopped too, and the first command of the check says whether the undo came first.
    fn confirm(&self, when: &str, check: &Check, prints: &str) -> Part {
        let mut commands = self.stop_timer();
        commands.extend(self.check(check, SUDO).into_iter().take(1));
        let undone = format!(
            "The first command must not say \"not loaded\", and the last one must print {prints}. \
             Otherwise the timer has undone the change. Go to UNDO, and then start again at step 1."
        );
        part(
            Kind::Confirm,
            &[
                when,
                "This stops the undo timer and its service, and looks at the change once more.",
                "For the service, \"not loaded\" is right.",
                &undone,
            ],
            commands,
        )
    }

    /// The command that runs the undo script, then the `more` commands, and then removes the files in
    /// `/root`, the script first. When the script fails, nothing else runs, so the timer and the files
    /// stay and it can run again.
    fn run_script(&self, more: &[String]) -> String {
        let script = self.script();
        let remove = format!("{SUDO}rm -f {script} {}", self.before());
        let then = match more {
            [] => remove,
            more => format!("{{ {}; {remove}; }}", more.join("; ")),
        };
        format!("{SUDO}/bin/sh {script} && {then}")
    }

    fn ssh(&self, recipe: &Recipe, delay: u32) -> Vec<Part> {
        let undo = recipe.undo(&Prior::default());
        let mut script = "set -e\n".to_string();
        for command in undo.actions.iter().flat_map(|a| self.action(a, "")) {
            script.push_str(&format!("{command}\n"));
        }
        // The sync comes last, so that the reload also comes when it fails.
        script.push_str(&format!("{SYNC}\n"));
        let mut parts = vec![self.look_for_script()];
        parts.extend(self.looks(recipe));
        parts.extend(recipe.save.iter().filter_map(|action| {
            let more = "The first command removes an old copy. After an error, stop here. Nothing is changed.";
            self.part(action, more)
        }));
        parts.push(self.write_script(&script));
        parts.extend(self.start_timer(
            delay,
            "The timer also works when you are locked out. A restart of the server ends the timer, \
             and the SSH change then stays. So do not restart the server before you stop the timer.",
        ));
        parts.extend(recipe.change.iter().filter_map(|action| {
            let more = match action {
                Action::Write(..) => {
                    "It first makes an empty file that only root can read, and then writes the settings. \
                     The last command writes the file to the disk, so that a power loss cannot lose it."
                }
                Action::Run(Call::TestSshd, _) => "No output is right. After an error, go to UNDO.",
                Action::Run(Call::ReloadSsh(_), _) => {
                    "After an error, go to UNDO. Then log in from a SECOND window with your key."
                }
                _ => "",
            };
            self.part(action, more)
        }));
        parts.push(self.confirm(
            "Go on only when the login from the second window works. Otherwise go to UNDO.",
            &Check::PasswordLoginOff,
            "the two lines with \"no\"",
        ));
        // A run of the timer that is ended here can leave its copy.
        let mut more = self.stop_timer();
        let copies = format!("{}.undo-*", Place::SshDropIn.path());
        more.push(format!("{SUDO}find {DROP_IN_DIR} -path '{copies}' -delete"));
        parts.push(part(
            Kind::Undo,
            &[
                "UNDO, now or later.",
                "The timer stops only after the undo has worked, so until then it can still do the undo.",
                "\"not loaded\" is fine for the timer and its service.",
                "\"No such file\" for the script means that there is nothing to undo.",
            ],
            vec![self.run_script(&more)],
        ));
        parts
    }

    /// The undo script has an arm for each letter that the recipe knows, and one for every other
    /// text, which stops before the first change.
    fn account(&self, recipe: &Recipe, account: &str) -> Vec<Part> {
        let undo = |letter: &str| {
            recipe.undo(&Prior {
                status: letter.to_string(),
                expire: Some(String::new()),
            })
        };
        let before = self.before();
        let mut script = format!(
            "set -e\nletter=$(sed -n 1p {before})\nexpiry=$(sed -n 2p {before})\ncase $letter in\n"
        );
        for letter in ["P", "NP", "L", "*"] {
            // What comes before the expiry date is what the letter decides.
            let own: Vec<String> = undo(letter)
                .actions
                .iter()
                .take_while(|a| !matches!(a, Action::Run(Call::SetExpiry(..), _)))
                .flat_map(|a| self.action(a, ""))
                .collect();
            let own = if own.is_empty() {
                ":".to_string()
            } else {
                own.join("; ")
            };
            script.push_str(&format!("{letter}) {own} ;;\n"));
        }
        script.push_str("esac\n");
        for command in undo("L").actions.iter().flat_map(|a| self.action(a, "")) {
            script.push_str(&format!("{command}\n"));
        }
        let mut parts = vec![self.look_for_script()];
        parts.extend(self.looks(recipe));
        let own_login = format!(
            "Neither command may print \"{account}\". Otherwise stop here, because you would lock \
             yourself out. When \"logname\" prints no name, remember which account you logged in \
             with."
        );
        parts.push(part(
            Kind::Look,
            &[
                "Which account do you use?",
                &own_login,
                "Then log in from a SECOND window with another account that can use sudo, and keep it \
                 open.",
                "sudo refuses an account that has expired, and the account takes no new login, so it \
                 cannot undo its own lock. No timer takes this change back.",
            ],
            vec!["id -un".to_string(), "logname".to_string()],
        ));
        parts.extend(recipe.save.iter().filter_map(|action| {
            let more = "The last command must print P, NP or L, and below it the expiry date, which can \
                be an empty line. Otherwise stop here. Nothing is changed.";
            self.part(action, more)
        }));
        parts.push(self.write_script(&script));
        parts.extend(recipe.change.iter().filter_map(|a| {
            let more = match a {
                Action::Run(..) => "After an error, go to UNDO.",
                _ => "",
            };
            self.part(a, more)
        }));
        parts.push(part(
            Kind::Undo,
            &[
                "UNDO, now or later, from another account or a root shell.",
                "\"No such file\" for the script means that there is nothing to undo.",
            ],
            vec![self.run_script(&[])],
        ));
        parts
    }

    fn firewall(&self, recipe: &Recipe, addresses: &str, delay: u32) -> Vec<Part> {
        let (rules, unit, drop_in) = (self.rules(), self.unit(), self.drop_in());
        let nft = Program::Nft.path().debian;
        let load = |start: &str| format!("{start}{nft} -f {rules}\n");
        let unit_text = format!(
            "[Unit]\nDescription=Port {} only for {addresses}\nDefaultDependencies=no\n\
             {UNIT_ORDER}Conflicts=shutdown.target\n\n\
             [Service]\nType=oneshot\nRemainAfterExit=yes\n{}\n\
             [Install]\nWantedBy=multi-user.target\n",
            self.port,
            load("ExecStart=")
        );
        let drop_in_text = format!(
            "[Service]\n{}{}{}",
            load("ExecStartPost=-"),
            load("ExecReload=-"),
            load("ExecStopPost=-")
        );
        let systemctl = |words: &str| format!("{SUDO}{} {words}", Program::Systemctl.name());
        let service = format!("{}.service", self.table());

        // The list `first` has no part: it makes the folder of Seawall, and these commands have a folder of
        // their own, which `keep` makes ([`Difference::OwnTable`]).
        let mut parts = self.looks(recipe);
        parts.push(part(
            Kind::Step,
            &[
                "Writes the rules to a file, and loads nothing yet.",
                "The first two lines of the file make it safe to load it twice.",
            ],
            recipe
                .keep
                .iter()
                .flat_map(|a| self.action(a, SUDO))
                .collect(),
        ));
        parts.push(part(
            Kind::Step,
            &[
                "Tests the file and loads nothing.",
                "No output is right. After an error, go to UNDO.",
            ],
            vec![format!("{SUDO}{} -c -f {rules}", Program::Nft.name())],
        ));
        parts.extend(self.start_timer(
            delay,
            "A restart of the server ends the timer, and it removes the rules too.",
        ));
        parts.extend(recipe.change.iter().filter_map(|action| {
            let more = match action {
                Action::Run(..) => "They work at once. After an error, go to UNDO.",
                _ => "",
            };
            self.part(action, more)
        }));
        parts.push(self.confirm(
            "Go on only when both connections were right.",
            &Check::TableLoaded(Table::of_plan(self.plan)),
            "the table",
        ));
        parts.push(part(
            Kind::Step,
            &[
                "Writes a unit that loads the rules after a restart of the server.",
                "Without this step and the next one, the rules are gone then.",
                "After an error, run this step again, or go to UNDO.",
            ],
            vec![tee(&unit, &unit_text)],
        ));
        parts.push(part(
            Kind::Step,
            &[
                "The system's own firewall service removes every table when it starts, reloads or \
                 stops, and these lines load yours again.",
                "The port is open for a moment while that service reloads. Seawall closes this gap, \
                 and these lines do not.",
                "The first command makes the folder of that service when it is missing, and leaves a \
                 mark for UNDO.",
                "The last command writes the files to the disk, so that a power loss cannot lose them.",
                "After an error, run this step again, or go to UNDO.",
            ],
            vec![
                self.make_drop_in_dir(),
                tee(&drop_in, &drop_in_text),
                systemctl("daemon-reload"),
                systemctl(&format!("enable {service}")),
                format!("{SUDO}{SYNC}"),
            ],
        ));

        let mut commands = vec![systemctl(&format!("disable --now {service}"))];
        let mut answer = String::new();
        for action in &recipe.undo(&Prior::default()).actions {
            let own = self.action(action, SUDO);
            let removes_unit = matches!(action, Action::Remove(_)) && !own.is_empty();
            commands.extend(own);
            if let Action::Repeat(_, check) = action {
                // The timer stops only when the table is gone. Until then, it can still remove it.
                let find = Call::FindTable(Table::of_plan(self.plan));
                commands.push(format!(
                    "if {} 2>&1 | grep -q \"No such file\"\nthen\n    {}\nfi",
                    self.call(&find, SUDO).concat(),
                    self.stop_timer().join("\n    ")
                ));
                answer = self.answer(check);
            }
            if removes_unit {
                commands.extend(self.remove_folders());
                commands.push(systemctl("daemon-reload"));
                commands.push(format!("{SUDO}{SYNC}"));
            }
        }
        parts.push(part(
            Kind::Undo,
            &[
                "UNDO, now or later.",
                "These errors are fine: \"not loaded\" for the timer and its service, \"does not \
                 exist\" for the unit, and \"No such file\" for the table. Run the lines after them \
                 too.",
                "UNDO also removes the folders that these commands made, when they are empty.",
                &answer,
            ],
            commands,
        ));
        parts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan_block::Finding;
    use crate::recipe::checksum_of;
    use crate::release::Family;

    /// A declined plan is neither applied nor unknown and does not wait, so no such sentence stays.
    #[test]
    fn the_text_of_a_declined_plan_speaks_of_no_other_state() {
        let id = "p0123456789abcdef";
        let block = PlanBlock {
            target: "web-1".into(),
            host_key: format!("SHA256:{}", "A".repeat(43)),
            plan_id: id.into(),
            finding: Finding {
                check: "ssh-password-login".into(),
                item: None,
            },
            step: StepType::SshDisablePasswordLogin,
            args: vec![],
            guard: Some(300),
            recipe: checksum_of(
                StepType::SshDisablePasswordLogin,
                &[],
                id,
                Some(300),
                Family::Debian,
            )
            .unwrap(),
            not_after: 1_798_000_000,
            nonce: "0".repeat(32),
        };
        let waiting = ByHand::new(&block).unwrap();
        let declined = waiting.clone().declined().text();
        let steps = |text: &str| text[text.find("Save this").unwrap()..].to_string();
        assert_eq!(steps(&declined), steps(&waiting.text()));
        let head = declined.split("Save this").next().unwrap();
        assert_eq!(
            head,
            format!(
                "BY HAND ON web-1: {}\n\
                 Plan {id}, declined. Later, ask for a new plan first.\n\
                 This plan is declined and can never run. Seawall takes no part in this change,\n\
                 and \"seawall fix reverse\" does not undo it.\n",
                waiting.title
            )
        );
    }

    /// A word with a sign of the shell reaches the program as the same word.
    #[test]
    fn a_word_is_quoted_for_the_shell() {
        for word in ["", "a b", "it's", "$HOME", "a\"b", "*", "a\nb", "a;b", "~"] {
            let out = std::process::Command::new("/bin/sh")
                .args(["-c", &format!("printf '<%s>' {}", quoted(word))])
                .output()
                .unwrap();
            assert_eq!(String::from_utf8(out.stdout).unwrap(), format!("<{word}>"));
        }
    }

    /// A network service that only one of the two units names would start before the other's rules.
    #[test]
    fn the_unit_has_the_orders_of_the_boot_unit() {
        let unit = include_str!("../../../helper/seawall-firewall.service");
        let orders: String = unit
            .lines()
            .filter(|l| l.starts_with("After=") || l.starts_with("Before="))
            .map(|l| format!("{l}\n"))
            .collect();
        assert_eq!(UNIT_ORDER, orders);
    }
}
