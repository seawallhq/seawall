//! The Rust port of `helper/seawall-helper`, read and write sides, as
//! docs/designs/check_library.md, "The Rust helper", says. [`parse_args`] checks the words of a
//! call as the shell helper does, in its order and with its reasons. [`parse_batch`] checks the
//! standard input of `inspect batch`, a list of facts. On Linux, [`inspect`] reads the helper's
//! facts, alone or as a batch, and [`write`] runs `apply`, `confirm` and `reverse` of the 3 step
//! types, `undo` for the timers of the SSH fix and the firewall fix, `apply cancel`, `load-tables` and
//! `load-ruleset`. [`signature`] checks the signed plan
//! block that `apply` and `apply cancel` read on their standard input, and keeps the nonces of the
//! used blocks.
//!
//! The argument checks and the checks of a signed plan are portable, so `cargo test --workspace`
//! runs them on every host. The modules that run programs and read files are Linux only.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::io::Read;

use protocol::args::{
    ArgError, valid_account_name, valid_addresses, valid_guard_delay, valid_plan_id, valid_port,
};
use protocol::batch::{self, BATCH, BatchError, MAX_BYTES, UNKNOWN_FACT};
use protocol::facts::Fact;
use protocol::steps::StepType;
use protocol::tables::{ACCOUNTS, NEVER_LOCKED};

pub use protocol::kind;

use crate::kind::Kind;

#[cfg(target_os = "linux")]
mod family;
#[cfg(target_os = "linux")]
mod files;
#[cfg(target_os = "linux")]
pub mod filter;
#[cfg(target_os = "linux")]
pub mod fsops;
#[cfg(target_os = "linux")]
pub mod inspect;
#[cfg(target_os = "linux")]
mod mounts;
#[cfg(target_os = "linux")]
pub mod program_reader;
#[cfg(target_os = "linux")]
pub mod reader;
pub mod rpmdb;
#[cfg(test)]
#[path = "../../protocol/tests/support/rpmdb_file.rs"]
mod rpmdb_file;
#[cfg(target_os = "linux")]
pub mod run;
#[cfg(target_os = "linux")]
pub mod runner;
#[cfg(target_os = "linux")]
pub mod sandbox;
#[cfg(target_os = "linux")]
mod saved;
#[cfg(target_os = "linux")]
mod scan;
pub mod signature;
#[cfg(all(test, target_os = "linux"))]
#[path = "../../cli/tests/support/skip.rs"]
mod skip;
#[cfg(target_os = "linux")]
mod tries;
pub mod way_in;
#[cfg(target_os = "linux")]
pub mod write;

/// The prefix of the one stderr line of a refusal or a failure.
pub const PREFIX: &str = "seawall-helper: ";

/// A call that the helper refuses with exit 64. The reason has no [`PREFIX`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal(pub String);

impl Refusal {
    fn new(reason: &str) -> Self {
        Self(reason.to_string())
    }
}

/// A call that passed the argument checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `inspect <fact> [<argument>...]`
    Inspect {
        /// The fact to read.
        fact: Fact,
        /// The argument words of the fact, checked by [`Fact::check_arguments`].
        arguments: Vec<String>,
    },
    /// `apply <step type> <parameter>... <plan id> [<guard delay>]`
    Apply {
        /// The step type.
        step: StepType,
        /// The parameter words of the step type, checked by [`check_step`].
        words: Vec<String>,
        /// The plan id.
        plan_id: String,
        /// The guard delay in seconds, from 30 to 3600.
        delay: Option<u32>,
    },
    /// `apply cancel <step type> <parameter>... <plan id> [<guard delay>]`: uses up the signed
    /// block of the same `apply` and changes nothing else. The fields are those of
    /// [`Command::Apply`].
    Cancel {
        /// The step type.
        step: StepType,
        /// The parameter words of the step type, checked by [`check_step`].
        words: Vec<String>,
        /// The plan id.
        plan_id: String,
        /// The guard delay in seconds, from 30 to 3600.
        delay: Option<u32>,
    },
    /// `inspect batch`: the facts come on standard input, read by [`read_batch`] and checked by
    /// [`parse_batch`].
    InspectBatch,
    /// `confirm [<kind>] <plan id>`
    Confirm {
        /// The kind of the fix. `None` is a direct call that looks in every kind.
        kind: Option<Kind>,
        /// The plan id.
        plan_id: String,
    },
    /// `reverse [<kind>] <plan id>`
    Reverse {
        /// The kind of the fix. `None` is a direct call that looks in every kind.
        kind: Option<Kind>,
        /// The plan id.
        plan_id: String,
    },
    /// `undo ssh <plan id>` or `undo firewall <plan id>`: the `reverse` that the undo timer of such a fix
    /// starts, in the service `seawall-undo-<kind>@<plan id>.service`. No service behind a socket runs this
    /// mode.
    Undo {
        /// The kind of the fix.
        kind: Kind,
        /// The plan id.
        plan_id: String,
    },
    /// A verb of a guard, only from the fix of its kind and the undo service of that fix: one fixed call
    /// of systemd ([`way_in::guard_call`]).
    Guard(way_in::Guarded),
    /// `read <path>`, only from the check service to the file reader or the SSH reader: a file of the
    /// closed list of that reader (`reader::List`).
    Read {
        /// The path, not checked yet.
        path: String,
    },
    /// `meta <folder id>`, only from the check service to the same two readers: the names and the
    /// metadata of a folder of that list.
    Meta {
        /// The id, not checked yet.
        folder: String,
    },
    /// `effective`, `text` or `json`, only from the check service to the SSH reader or the firewall
    /// reader: one fixed run of a program.
    RunProgram(way_in::Call),
    /// `load-tables`: loads the table files, for the boot unit `seawall-firewall.service` and the
    /// drop-in of `nftables.service`. No service behind a socket runs this mode.
    LoadTables,
    /// `load-ruleset <file>` or `load-ruleset none`: loads the operator's ruleset file and the table
    /// files as one transaction, for the drop-in of `nftables.service`. No service behind a socket
    /// runs this mode.
    LoadRuleset {
        /// The path of the operator's file, checked by [`valid_ruleset_path`]. `None` is the word
        /// `none`: an empty ruleset in place of the file.
        file: Option<String>,
    },
}

/// The words of the call after the program name, as text. A word that is not UTF-8 gets U+FFFD in
/// place of each invalid byte. No mode, fact name or argument form accepts that character, so such a
/// word is refused with the reason of its position.
pub fn words_from_os(args: impl IntoIterator<Item = OsString>) -> Vec<String> {
    args.into_iter()
        .map(|w| w.to_string_lossy().into_owned())
        .collect()
}

/// Checks the words of a call, the mode first. The reasons and their order are those of
/// `helper/seawall-helper`.
pub fn parse_args(words: &[&str]) -> Result<Command, Refusal> {
    let Some((&mode, rest)) = words.split_first() else {
        return Err(Refusal::new("no mode"));
    };
    match mode {
        "inspect" => parse_inspect(rest),
        "apply" => parse_apply(rest),
        "confirm" => {
            let (kind, plan_id) = kind_and_plan_id(mode, rest)?;
            Ok(Command::Confirm { kind, plan_id })
        }
        "reverse" => {
            let (kind, plan_id) = kind_and_plan_id(mode, rest)?;
            Ok(Command::Reverse { kind, plan_id })
        }
        "undo" => match rest {
            ["ssh", rest @ ..] => Ok(Command::Undo {
                kind: Kind::Ssh,
                plan_id: one_plan_id("undo ssh", rest)?,
            }),
            ["firewall", rest @ ..] => Ok(Command::Undo {
                kind: Kind::Firewall,
                plan_id: one_plan_id("undo firewall", rest)?,
            }),
            _ => Err(Refusal::new("undo takes ssh or firewall, and one plan id")),
        },
        "load-tables" => {
            if !rest.is_empty() {
                return Err(Refusal(format!("{mode} takes no argument")));
            }
            Ok(Command::LoadTables)
        }
        "load-ruleset" => {
            let [file] = rest else {
                return Err(Refusal(format!("{mode} takes the path of a file or none")));
            };
            if *file == "none" {
                return Ok(Command::LoadRuleset { file: None });
            }
            if !valid_ruleset_path(file) {
                return Err(Refusal::new("the path of the ruleset file is not valid"));
            }
            Ok(Command::LoadRuleset {
                file: Some(file.to_string()),
            })
        }
        _ => Err(Refusal::new("unknown mode")),
    }
}

/// Whether `load-ruleset` may name the file to `nft` in an `include` line: an absolute path of at most
/// 255 characters, with no quote, no blank and no character of a glob.
fn valid_ruleset_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 255
        && path
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._/+@:-".contains(&c))
}

/// The checks of `inspect`: a fact, `batch` with no further word, a known fact, then its
/// argument words.
fn parse_inspect(words: &[&str]) -> Result<Command, Refusal> {
    let Some((&name, arguments)) = words.split_first() else {
        return Err(Refusal::new("inspect needs a fact"));
    };
    if name == BATCH {
        if !arguments.is_empty() {
            return Err(Refusal(format!("{BATCH} takes no argument")));
        }
        return Ok(Command::InspectBatch);
    }
    let Some(fact) = Fact::from_name(name) else {
        return Err(Refusal::new(UNKNOWN_FACT));
    };
    fact.check_arguments(arguments)
        .map_err(|e| Refusal(argument_reason(fact, e)))?;
    Ok(Command::Inspect {
        fact,
        arguments: arguments.iter().map(|a| a.to_string()).collect(),
    })
}

/// One entry of `inspect batch`: a line that passed its checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchEntry {
    /// A known fact and its argument words, checked as for a single `inspect`.
    Fact {
        /// The fact to read.
        fact: Fact,
        /// The argument words of the fact.
        arguments: Vec<String>,
    },
    /// A line whose first word is no fact the helper knows. Its entry gets status 64, and the
    /// batch goes on.
    Unknown,
    /// A known fact with an id, a key or a service that its table does not hold
    /// ([`Fact::is_unknown_id`]). Its entry gets status 64 with the reason of a single `inspect`,
    /// and the batch goes on.
    UnknownId {
        /// The fact: `file_meta`, `glob_meta`, `config_value`, `pam_stack`, `audit_ruleset`,
        /// `audit_ruleset_persisted`, `mount` or `mount_persisted`.
        fact: Fact,
    },
}

/// Reads the standard input of `inspect batch`: at most one byte more than a batch can have, so
/// that a longer input is refused and never read to its end.
pub fn read_batch(reader: impl Read) -> Result<Vec<u8>, Refusal> {
    let limit = u64::try_from(MAX_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut input = Vec::new();
    reader
        .take(limit)
        .read_to_end(&mut input)
        .map_err(|_| Refusal(BatchError::Unreadable.reason()))?;
    Ok(input)
}

/// Checks the input of `inspect batch`: first the whole input (its size, UTF-8, at least one
/// line, at most 512 lines), then each line in input order, its spacing before its fact and
/// argument checks. The first line that fails refuses the whole batch with
/// `batch line <n>: <reason>`. A line whose first word is no known fact is an
/// [`BatchEntry::Unknown`] entry, not a refusal. So is a well-formed id that the table of
/// `file_meta`, `glob_meta`, `config_value`, `pam_stack`, `audit_ruleset`,
/// `audit_ruleset_persisted`, `mount` or `mount_persisted` does not hold, a
/// [`BatchEntry::UnknownId`], because a later tool can know it.
pub fn parse_batch(input: &[u8]) -> Result<Vec<BatchEntry>, Refusal> {
    let refused = |e: BatchError| Refusal(e.reason());
    let lines = batch::check_input(input).map_err(refused)?;
    let mut entries = Vec::with_capacity(lines.len());
    for (i, line) in lines.into_iter().enumerate() {
        let number = i + 1;
        let words = batch::words(line, number).map_err(refused)?;
        let Some((&name, arguments)) = words.split_first() else {
            return Err(refused(BatchError::Spacing { line: number }));
        };
        if name == BATCH {
            return Err(Refusal(batch::line_reason(number, "batch cannot nest")));
        }
        let Some(fact) = Fact::from_name(name) else {
            entries.push(BatchEntry::Unknown);
            continue;
        };
        if fact.is_unknown_id(arguments) {
            entries.push(BatchEntry::UnknownId { fact });
            continue;
        }
        fact.check_arguments(arguments)
            .map_err(|e| Refusal(batch::line_reason(number, &argument_reason(fact, e))))?;
        entries.push(BatchEntry::Fact {
            fact,
            arguments: arguments.iter().map(|a| a.to_string()).collect(),
        });
    }
    Ok(entries)
}

/// The word after `apply` that asks for [`Command::Cancel`]. No step type has this name.
pub const CANCEL: &str = "cancel";

/// `apply`, or `apply cancel` with the same words after it.
fn parse_apply(words: &[&str]) -> Result<Command, Refusal> {
    if let Some((&CANCEL, rest)) = words.split_first() {
        let (step, words, plan_id, delay) = apply_words(rest)?;
        return Ok(Command::Cancel {
            step,
            words,
            plan_id,
            delay,
        });
    }
    let (step, words, plan_id, delay) = apply_words(words)?;
    Ok(Command::Apply {
        step,
        words,
        plan_id,
        delay,
    })
}

/// The step type, its parameter words, the plan id and the guard delay of an `apply`.
type ApplyWords = (StepType, Vec<String>, String, Option<u32>);

/// The checks of `apply`, in the shell's order: a step type, a known step type, the number of
/// words, the step's parameters ([`check_step`]), the plan id, then the guard delay.
fn apply_words(words: &[&str]) -> Result<ApplyWords, Refusal> {
    let Some((&name, rest)) = words.split_first() else {
        return Err(Refusal::new("apply needs a step type"));
    };
    let Some(step) = StepType::implemented(name) else {
        return Err(Refusal::new("unknown step type"));
    };
    let np = step.words().len();
    if rest.len() != np + 1 && rest.len() != np + 2 {
        return Err(Refusal(format!(
            "{name} takes {np} parameters, a plan id and an optional guard delay"
        )));
    }
    let (parameters, rest) = rest.split_at(np);
    check_step(step, parameters)?;
    let plan_id = rest[0];
    if !valid_plan_id(plan_id) {
        return Err(Refusal::new("the plan id is not valid"));
    }
    let delay = match rest.get(1) {
        None => None,
        Some(&d) => match d.parse::<u32>() {
            Ok(seconds) if valid_guard_delay(d) => Some(seconds),
            _ => {
                return Err(Refusal::new(
                    "the guard delay is not a number of seconds from 30 to 3600",
                ));
            }
        },
    };
    Ok((
        step,
        parameters.iter().map(|w| w.to_string()).collect(),
        plan_id.to_string(),
        delay,
    ))
}

/// The words of `confirm` and `reverse`. A plan id can be the word `ssh`, so the number of the words says
/// whether the first one is a kind.
fn kind_and_plan_id(mode: &str, words: &[&str]) -> Result<(Option<Kind>, String), Refusal> {
    let (kind, plan_id) = match words {
        [_] => (None, words),
        [name, plan_id @ ..] if plan_id.len() == 1 => {
            let kind = Kind::from_name(name)
                .ok_or_else(|| Refusal::new("the kind of fix is not ssh, account or firewall"))?;
            (Some(kind), plan_id)
        }
        _ => {
            return Err(Refusal(format!(
                "{mode} takes a kind of fix and one plan id"
            )));
        }
    };
    Ok((kind, one_plan_id(mode, plan_id)?))
}

/// The one plan id of `confirm`, `reverse` and `undo`: the shell's `write_mode_plan` checks.
fn one_plan_id(mode: &str, words: &[&str]) -> Result<String, Refusal> {
    let [plan_id] = words else {
        return Err(Refusal(format!("{mode} takes one plan id")));
    };
    if !valid_plan_id(plan_id) {
        return Err(Refusal::new("the plan id is not valid"));
    }
    Ok(plan_id.to_string())
}

/// Checks the parameter words of a step type against the input rules of `apply`, as the shell's
/// `check_step` does, and returns the step line: the step type and its words, one blank between
/// them. `apply` and the check of a saved step file in `reverse` both call it.
pub fn check_step(step: StepType, words: &[&str]) -> Result<String, Refusal> {
    match step {
        StepType::SshDisablePasswordLogin => {
            if !words.is_empty() {
                return Err(Refusal::new(
                    "ssh_disable_password_login takes no parameter",
                ));
            }
        }
        StepType::AccountLock => {
            let [name] = words else {
                return Err(Refusal::new("account_lock takes one account name"));
            };
            check_account(name)?;
        }
        StepType::FirewallRestrictPort => {
            let [port, addresses] = words else {
                return Err(Refusal::new(
                    "firewall_restrict_port takes a port and a list of allowed addresses",
                ));
            };
            if !valid_port(port) {
                return Err(Refusal::new("the port is not valid"));
            }
            if !valid_addresses(addresses) {
                return Err(Refusal::new("the list of allowed addresses is not valid"));
            }
        }
        // A step type that the helper does not perform.
        _ => return Err(Refusal::new("unknown step type")),
    }
    let mut line = step.name().to_string();
    for word in words {
        line.push(' ');
        line.push_str(word);
    }
    Ok(line)
}

/// Whether `account_lock` may lock the account: the shell's `check_account`, with the closed
/// account list of `protocol::tables`.
fn check_account(name: &str) -> Result<(), Refusal> {
    if !valid_account_name(name) {
        return Err(Refusal::new("the account name is not valid"));
    }
    if NEVER_LOCKED.contains(&name) {
        return Err(Refusal(format!("the account {name} may not be locked")));
    }
    if ACCOUNTS.contains(&name) {
        return Ok(());
    }
    Err(Refusal(format!(
        "the account {name} is not in the helper's account list"
    )))
}

/// The reason for an argument error of a fact, in the words of the shell helper's reasons. The words
/// of each fact are in its record in crates/protocol: the gateway reads the reason of an unknown id
/// as a table from before the id, so both take it from there.
pub fn argument_reason(fact: Fact, error: ArgError) -> String {
    match (error, fact.argument_refusal()) {
        (ArgError::Form { .. }, Some(reason)) => reason.to_string(),
        _ => format!("{} takes {}", fact.name(), fact.takes()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reason(words: &[&str]) -> String {
        match parse_args(words) {
            Err(Refusal(r)) => r,
            Ok(c) => panic!("accepted {words:?}: {c:?}"),
        }
    }

    /// The words of each fact are in the refused cases of its file in `tests/common/facts/`.
    #[test]
    fn argument_errors_map_to_the_shells_reasons() {
        let count = ArgError::Count {
            expected: 1,
            got: 2,
        };
        let form = |index| ArgError::Form { index };
        let pair = "the file id with its key is not valid";
        for (fact, error, want) in [
            (Fact::Pending, count, "pending takes no argument"),
            (
                Fact::AccountState,
                count,
                "account_state takes one account name",
            ),
            (Fact::AccountState, form(1), "the account name is not valid"),
            (
                Fact::ConfigValue,
                count,
                "config_value takes a file id and a key",
            ),
            (Fact::ConfigValue, form(1), pair),
            (Fact::ConfigValue, form(2), pair),
        ] {
            assert_eq!(argument_reason(fact, error), want, "{fact:?} {error:?}");
        }
    }

    /// A word that is not UTF-8 holds U+FFFD and is refused with the reason of its position.
    #[test]
    fn a_replaced_character_is_refused_in_each_position() {
        let r = "\u{FFFD}";
        let cases: [(&[&str], &str); 10] = [
            (&[r], "unknown mode"),
            (&["inspect", r], "unknown fact"),
            (&["inspect", "pending", r], "pending takes no argument"),
            (
                &["inspect", "os_release", r],
                "os_release takes no argument",
            ),
            (
                &["inspect", "account_state", "adm\u{FFFD}n"],
                "the account name is not valid",
            ),
            (
                &["inspect", "listening", "2\u{FFFD}"],
                "the port is not valid",
            ),
            (
                &["inspect", "package_version", "vim\u{FFFD}"],
                "the package name is not valid",
            ),
            (
                &["inspect", "sshd_option", "banner\u{FFFD}"],
                "the keyword is not valid",
            ),
            (
                &["inspect", "unit", "ssh\u{FFFD}.service"],
                "the unit name is not valid",
            ),
            (&["\u{FFFD}inspect", "pending"], "unknown mode"),
        ];
        for (words, want) in cases {
            assert_eq!(reason(words), want, "{words:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn words_from_os_replaces_invalid_bytes() {
        use std::os::unix::ffi::OsStringExt;
        let words = words_from_os([
            OsString::from("inspect"),
            OsString::from_vec(b"pend\xffing".to_vec()),
        ]);
        assert_eq!(words, ["inspect", "pend\u{FFFD}ing"]);
        let refs: Vec<&str> = words.iter().map(String::as_str).collect();
        assert_eq!(reason(&refs), "unknown fact");
    }

    #[test]
    fn the_arguments_are_kept() {
        assert_eq!(
            parse_args(&["inspect", "listening", "22"]),
            Ok(Command::Inspect {
                fact: Fact::Listening,
                arguments: vec!["22".to_string()],
            })
        );
        assert_eq!(
            parse_args(&["inspect", "pending"]),
            Ok(Command::Inspect {
                fact: Fact::Pending,
                arguments: Vec::new(),
            })
        );
        assert_eq!(
            parse_args(&["inspect", "config_value", "faillock", "deny"]),
            Ok(Command::Inspect {
                fact: Fact::ConfigValue,
                arguments: vec!["faillock".to_string(), "deny".to_string()],
            })
        );
    }
}
