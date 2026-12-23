//! The Rust port of `helper/seawall-helper`, read and write sides, as
//! docs/designs/check_library.md, "The Rust helper", says. [`parse_args`] checks the words of a
//! call as the shell helper does, in its order and with its reasons. [`parse_batch`] checks the
//! standard input of `inspect batch`, a list of facts. On Linux, [`inspect`] reads the helper's 29
//! facts, alone or as a batch, and [`write`] runs `apply`, `confirm` and `reverse` of the 3 step
//! types, and `load-tables`. [`signature`] checks the signed plan block that `apply` reads on its standard input, and keeps
//! the nonces of the blocks that it used.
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

#[cfg(target_os = "linux")]
mod files;
#[cfg(target_os = "linux")]
pub mod fsops;
#[cfg(target_os = "linux")]
pub mod inspect;
#[cfg(target_os = "linux")]
pub mod run;
pub mod signature;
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
    /// `inspect batch`: the facts come on standard input, read by [`read_batch`] and checked by
    /// [`parse_batch`].
    InspectBatch,
    /// `confirm <plan id>`
    Confirm {
        /// The plan id.
        plan_id: String,
    },
    /// `reverse <plan id>`
    Reverse {
        /// The plan id.
        plan_id: String,
    },
    /// `load-tables`: loads the table files, for the boot unit `seawall-firewall.service`. The sudo
    /// rule of the two accounts does not name this mode.
    LoadTables,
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
        "confirm" => Ok(Command::Confirm {
            plan_id: one_plan_id(mode, rest)?,
        }),
        "reverse" => Ok(Command::Reverse {
            plan_id: one_plan_id(mode, rest)?,
        }),
        "load-tables" => {
            if !rest.is_empty() {
                return Err(Refusal(format!("{mode} takes no argument")));
            }
            Ok(Command::LoadTables)
        }
        _ => Err(Refusal::new("unknown mode")),
    }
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
        /// The fact: `file_meta`, `glob_meta`, `config_value` or `pam_stack`.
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
/// `file_meta`, `glob_meta`, `config_value` or `pam_stack` does not hold, a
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

/// The checks of `apply`, in the shell's order: a step type, a known step type, the number of
/// words, the step's parameters ([`check_step`]), the plan id, then the guard delay.
fn parse_apply(words: &[&str]) -> Result<Command, Refusal> {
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
    Ok(Command::Apply {
        step,
        words: parameters.iter().map(|w| w.to_string()).collect(),
        plan_id: plan_id.to_string(),
        delay,
    })
}

/// The one plan id of `confirm` and `reverse`: the shell's `write_mode_plan` checks.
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

/// The reason for an argument error of a fact, in the words of the shell helper's reasons.
pub fn argument_reason(fact: Fact, error: ArgError) -> String {
    // The gateway reads this reason as a table from before the id, so both take it from
    // crates/protocol.
    let unknown_id = fact.unknown_id_reason().unwrap_or_default();
    let (count, form) = match fact {
        Fact::AccountState => ("one account name", "the account name is not valid"),
        Fact::Listening => ("one port", "the port is not valid"),
        Fact::PackageVersion => ("one package name", "the package name is not valid"),
        Fact::SshdOption => ("one keyword", "the keyword is not valid"),
        Fact::Unit => ("one unit name", "the unit name is not valid"),
        Fact::FileMeta => ("one path id", unknown_id),
        Fact::GlobMeta => ("one glob id", unknown_id),
        Fact::ConfigValue => ("a file id and a key", unknown_id),
        Fact::PamStack => ("one PAM service", unknown_id),
        Fact::Limits => ("one limit item", "the limit item is not valid"),
        Fact::SshPasswordLogin
        | Fact::HelperChecksum
        | Fact::Pending
        | Fact::OsRelease
        | Fact::ApproverKeys
        | Fact::SshdMatchKeywords
        | Fact::ListeningPorts
        | Fact::FirewallInput
        | Fact::SeawallTables
        | Fact::ActiveUnits
        | Fact::Accounts
        | Fact::Groups
        | Fact::Shells
        | Fact::RootPath
        | Fact::ShellSettings
        | Fact::SudoDefaults
        | Fact::SudoRules
        | Fact::PackageVersions
        | Fact::AptSources => {
            return format!("{} takes no argument", fact.name());
        }
    };
    match error {
        ArgError::Count { .. } => format!("{} takes {count}", fact.name()),
        ArgError::Form { .. } => form.to_string(),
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

    #[test]
    fn argument_errors_map_to_the_shells_reasons() {
        let count = ArgError::Count {
            expected: 1,
            got: 2,
        };
        let form = ArgError::Form { index: 1 };
        let cases = [
            (
                Fact::AccountState,
                count,
                "account_state takes one account name",
            ),
            (Fact::AccountState, form, "the account name is not valid"),
            (Fact::Listening, count, "listening takes one port"),
            (Fact::Listening, form, "the port is not valid"),
            (
                Fact::PackageVersion,
                count,
                "package_version takes one package name",
            ),
            (Fact::PackageVersion, form, "the package name is not valid"),
            (Fact::FileMeta, count, "file_meta takes one path id"),
            (Fact::FileMeta, form, "the path id is not valid"),
            (Fact::GlobMeta, count, "glob_meta takes one glob id"),
            (Fact::GlobMeta, form, "the glob id is not valid"),
            (
                Fact::ConfigValue,
                count,
                "config_value takes a file id and a key",
            ),
            (
                Fact::ConfigValue,
                form,
                "the file id with its key is not valid",
            ),
            (
                Fact::ConfigValue,
                ArgError::Form { index: 2 },
                "the file id with its key is not valid",
            ),
            (Fact::PamStack, count, "pam_stack takes one PAM service"),
            (Fact::PamStack, form, "the PAM service is not valid"),
            (Fact::Limits, count, "limits takes one limit item"),
            (Fact::Limits, form, "the limit item is not valid"),
            (
                Fact::SshPasswordLogin,
                count,
                "ssh_password_login takes no argument",
            ),
            (
                Fact::HelperChecksum,
                count,
                "helper_checksum takes no argument",
            ),
            (Fact::Pending, count, "pending takes no argument"),
            (Fact::OsRelease, count, "os_release takes no argument"),
            (Fact::ApproverKeys, count, "approver_keys takes no argument"),
            (Fact::SshdOption, count, "sshd_option takes one keyword"),
            (Fact::SshdOption, form, "the keyword is not valid"),
            (
                Fact::SshdMatchKeywords,
                count,
                "sshd_match_keywords takes no argument",
            ),
            (
                Fact::ListeningPorts,
                count,
                "listening_ports takes no argument",
            ),
            (
                Fact::FirewallInput,
                count,
                "firewall_input takes no argument",
            ),
            (
                Fact::SeawallTables,
                count,
                "seawall_tables takes no argument",
            ),
            (Fact::Unit, count, "unit takes one unit name"),
            (Fact::Unit, form, "the unit name is not valid"),
            (Fact::ActiveUnits, count, "active_units takes no argument"),
            (Fact::Accounts, count, "accounts takes no argument"),
            (Fact::Groups, count, "groups takes no argument"),
            (Fact::Shells, count, "shells takes no argument"),
            (Fact::RootPath, count, "root_path takes no argument"),
            (
                Fact::ShellSettings,
                count,
                "shell_settings takes no argument",
            ),
            (Fact::SudoDefaults, count, "sudo_defaults takes no argument"),
            (Fact::SudoRules, count, "sudo_rules takes no argument"),
            (
                Fact::PackageVersions,
                count,
                "package_versions takes no argument",
            ),
            (Fact::AptSources, count, "apt_sources takes no argument"),
        ];
        for (fact, error, want) in cases {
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
