//! The parts by hand: the commands for `/bin/sh` that leave the same server as the installer, with a
//! check and a way back. They come from the steps of [`crate::parts`], so a change of a step changes
//! both.

use protocol::by_hand::wrapped;
use protocol::recipe::HELPER_PATH;
use protocol::setup_file::{READ_ACCOUNT, SetupFile};
use protocol::tables::UNITS_DIR;

use crate::install::{TEMPORARY, call_words, enable_calls};
use crate::parts::{
    HELPER_MODE, KEY_FILE, KEY_FILE_MODE, LOGIN_DIR, PARTS, Part, READ_HOME, SOCKET_DIR, SSH_DIR,
    Step, TARGET_DIR, UNIT_MODE, Unit,
};

/// The line before the first command of the install.
pub const INSTALL: &str = "# INSTALL";
/// The line before the check.
pub const CHECK: &str = "# CHECK";
/// The line before the way back.
pub const UNDO: &str = "# UNDO";
/// The last line.
pub const END: &str = "# END";

/// The folder of the drop-ins with which `nftables.service` starts the helper.
const NFTABLES_DROP_INS: &str = "/etc/systemd/system/nftables.service.d";

/// The whole text for a part, as a person reads and pastes it. INSTALL has only `steps`, the ones that
/// are still to do, because `useradd` fails for an account that is there. `now` is false while the first
/// part, which this one needs, is not installed.
pub fn text(part: &Part, steps: &[Step], setup: &SetupFile, now: bool) -> String {
    let say = |text: &str| wrapped(text, "# ", "# ");
    let mut out = format!("# BY HAND: {}\n", part.title);
    out += &say(if now {
        "Run these commands as root in another terminal, in the folder in which you started this \
         program. Do not run them while this program installs. Save the whole text, because \
         UNDO is in it."
    } else {
        "Do not run these commands yet. They need part 1, which is not installed. Save the whole \
         text, because UNDO is in it. After this program has installed part 1 and ended, run the \
         commands as root, in the folder in which you started the program."
    });
    out += &say(
        "Stop when one of them prints an error. Repair the cause, start the program again and take the \
         new commands: they are only the steps that are still missing.",
    );
    out += &format!("{INSTALL}\n{}\n", install(steps, setup).join("\n"));
    out += &format!("{CHECK}\n");
    out += &say("It must print \"enabled\" and \"active\" for each socket, then the facts.");
    out += &format!("{}\n{UNDO}\n", check(part).join("\n"));
    out += &say(
        "Not now, only to take the part back. If userdel names a process, wait until it ends and \
         run UNDO again.",
    );
    out += &format!("{}\n{END}\n", undo(part).join("\n"));
    out
}

/// The commands of these steps of an install.
pub fn install(steps: &[Step], setup: &SetupFile) -> Vec<String> {
    steps
        .iter()
        .flat_map(|step| commands(step, setup))
        .collect()
}

fn commands(step: &Step, setup: &SetupFile) -> Vec<String> {
    match step {
        Step::Folders(folders, group, mode) => vec![format!(
            "install -d -o root -g {group} -m {mode:04o} {}",
            folders.join(" ")
        )],
        Step::Account(account) => {
            let words: Vec<String> = account.words().into_iter().map(quoted).collect();
            vec![format!("useradd {}", words.join(" "))]
        }
        Step::Helper => vec![
            "arch=$(uname -m)".to_string(),
            format!(
                "grep \"  seawall-helper-$arch\\$\" SHA256SUMS | sha256sum -c - &&\n  \
                 install -o root -g root -m {HELPER_MODE:04o} \"seawall-helper-$arch\" {HELPER_PATH}"
            ),
        ],
        Step::Units(units) => {
            let names: Vec<String> = units
                .iter()
                .flat_map(Unit::files)
                .map(|(name, _)| name)
                .collect();
            let links: Vec<String> = units.iter().map(Unit::start_link).collect();
            vec![
                format!("rm -f {}", links.join(" ")),
                format!(
                    "install -o root -g root -m {UNIT_MODE:04o} {} {UNITS_DIR}/",
                    names.join(" ")
                ),
            ]
        }
        Step::Enable(units) => enable_calls(units)
            .iter()
            .map(|words| format!("systemctl {}", words.join(" ")))
            .collect(),
        Step::KeyFile => vec![
            format!(
                "install -o root -g {READ_ACCOUNT} -m {KEY_FILE_MODE:04o} /dev/null {KEY_FILE}"
            ),
            format!(
                "printf '%s\\n' {} >{KEY_FILE}",
                quoted(&setup.authorized_key())
            ),
        ],
    }
}

/// The word as `/bin/sh` reads it back.
fn quoted(word: &str) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || "_-./".contains(c);
    if !word.is_empty() && word.chars().all(safe) {
        return word.to_string();
    }
    format!("'{}'", word.replace('\'', r"'\''"))
}

/// The commands that show whether the part works.
pub fn check(part: &Part) -> Vec<String> {
    let sockets: Vec<String> = part.units.iter().map(Unit::socket_file).collect();
    let sockets = sockets.join(" ");
    let mut commands = vec![
        format!("systemctl is-enabled {sockets}"),
        format!("systemctl is-active {sockets}"),
    ];
    let calls = part.calls.iter();
    commands.extend(calls.map(|fact| format!("runuser {}", call_words(fact).join(" "))));
    commands
}

/// The commands that take the part back. They also work after some of the steps, and a second time.
pub fn undo(part: &Part) -> Vec<String> {
    if !part.is_first() {
        return undo_own(part);
    }
    let own = undo_own(part).join("\n");
    let folders = [SSH_DIR, READ_HOME, LOGIN_DIR, TARGET_DIR].join(" ");
    vec![format!(
        "(\n{}\n{own}\nrm -f {KEY_FILE} {SSH_DIR}/{TEMPORARY}* /usr/local/sbin/{TEMPORARY}*\n\
         for folder in {folders}; do\n  \
         if [ -d $folder ]; then\n    \
         rmdir --ignore-fail-on-non-empty $folder\n    \
         if [ -d $folder ]; then echo \"Kept $folder: it is not empty.\"; fi\n  \
         fi\n\
         done\n{}\n)",
        others_first(),
        undo_helper()
    )]
}

/// Ends the UNDO of the first part while a unit file of another part is there.
fn others_first() -> String {
    let names: Vec<&str> = PARTS
        .iter()
        .filter(|part| !part.is_first())
        .flat_map(|part| part.units)
        .map(|unit| unit.name)
        .collect();
    format!(
        "for name in {}; do\n  \
         for file in {UNITS_DIR}/seawall-$name.socket {UNITS_DIR}/seawall-$name@.service; do\n    \
         if [ -e $file ]; then\n      \
         echo \"Nothing was changed: $file is there. Do the UNDO of the other parts first.\"\n      \
         exit 1\n    \
         fi\n  \
         done\n\
         done",
        names.join(" ")
    )
}

/// Removes the accounts, the units and the sockets of the part.
fn undo_own(part: &Part) -> Vec<String> {
    let join = |words: Vec<String>| words.join(" ");
    let units = part.units.iter();
    let sockets = join(units.clone().map(Unit::socket_file).collect());
    let instances = join(units.clone().map(|u| quoted(&u.instances())).collect());
    let links = units.clone().map(Unit::start_link);
    let files = units
        .clone()
        .flat_map(Unit::files)
        .map(|(name, _)| format!("{UNITS_DIR}/{name}"));
    let files = join(files.chain(links).collect());
    let socket_files = join(units.map(Unit::socket_path).collect());
    let mut commands = vec![
        format!(
            "for socket in {sockets}; do\n  \
             if [ -e {UNITS_DIR}/$socket ]; then systemctl disable --now $socket; fi\n\
             done"
        ),
        format!("systemctl stop {instances}"),
    ];
    if !part.accounts.is_empty() {
        let names = join(part.accounts.iter().map(|a| a.name.to_string()).collect());
        commands.push(format!(
            "for account in {names}; do\n  \
             if grep -q \"^$account:\" /etc/passwd; then userdel $account; fi\n  \
             if ! grep -q \"^$account:\" /etc/passwd && grep -q \"^$account:\" /etc/group; then \
             groupdel $account; fi\n\
             done"
        ));
    }
    commands.extend([
        format!("rm -f {files} {UNITS_DIR}/{TEMPORARY}*"),
        "systemctl daemon-reload".to_string(),
        format!("rm -f {socket_files}"),
        format!("if [ -d {SOCKET_DIR} ]; then rmdir --ignore-fail-on-non-empty {SOCKET_DIR}; fi"),
    ]);
    commands
}

/// Removes the helper when nothing can still start it. A look that fails keeps it too.
fn undo_helper() -> String {
    format!(
        "keep=\n\
         for file in {UNITS_DIR}/seawall-* {NFTABLES_DROP_INS}/00-seawall.conf \
         {NFTABLES_DROP_INS}/seawall.conf; do\n  \
         if [ -e \"$file\" ]; then keep=\"$file is there\"; fi\n\
         done\n\
         timers=$(systemctl list-timers --all --no-legend 'seawall-reverse-*' \
         'seawall-undo-ssh@*' 'seawall-undo-firewall@*') || \
         keep=\"systemctl list-timers failed\"\n\
         if [ -n \"$timers\" ]; then keep=\"an undo timer of a fix waits\"; fi\n\
         if [ -e /var/lib/seawall-pending ]; then\n  \
         plans=$(find /var/lib/seawall-pending -type f) || keep=\"find failed\"\n  \
         if [ -n \"$plans\" ]; then keep=\"a plan waits in /var/lib/seawall-pending\"; fi\n\
         fi\n\
         if [ -n \"$keep\" ]; then\n  \
         echo \"Kept {HELPER_PATH}: $keep.\"\n\
         else\n  \
         rm -f {HELPER_PATH}\n\
         fi"
    )
}
