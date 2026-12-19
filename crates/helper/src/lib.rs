//! The Rust port of `helper/seawall-helper`, read side: CL0 task 5 of
//! docs/designs/check_library.md. [`parse_args`] checks the words of a call as the shell helper
//! does, in its order and with its reasons. On Linux, [`inspect`] reads the first slice's 7 facts.
//! The write modes come with CL0 task 6. Until then, `apply`, `confirm` and `reverse` are
//! refused.
//!
//! The argument checks are portable, so `cargo test --workspace` runs them on every host. The
//! modules that run programs and read files are Linux only.

#![forbid(unsafe_code)]

use std::ffi::OsString;

use protocol::args::ArgError;
use protocol::facts::Fact;

#[cfg(target_os = "linux")]
pub mod fsops;
#[cfg(target_os = "linux")]
pub mod inspect;
#[cfg(target_os = "linux")]
pub mod run;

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
    /// `inspect <fact> [<argument>]`
    Inspect {
        /// The fact to read.
        fact: Fact,
        /// The argument word of the fact, for a fact that takes one.
        argument: Option<String>,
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
        "apply" | "confirm" | "reverse" => Err(Refusal::new("this build has no write modes")),
        _ => Err(Refusal::new("unknown mode")),
    }
}

/// The checks of `inspect`: a fact, a known fact, then its argument words.
fn parse_inspect(words: &[&str]) -> Result<Command, Refusal> {
    let Some((&name, arguments)) = words.split_first() else {
        return Err(Refusal::new("inspect needs a fact"));
    };
    let Some(fact) = Fact::from_name(name) else {
        return Err(Refusal::new("unknown fact"));
    };
    fact.check_arguments(arguments)
        .map_err(|e| Refusal(argument_reason(fact, e)))?;
    Ok(Command::Inspect {
        fact,
        argument: arguments.first().map(|a| a.to_string()),
    })
}

/// The shell's reason for an argument error of a fact.
pub fn argument_reason(fact: Fact, error: ArgError) -> String {
    let what = match fact {
        Fact::AccountState => ("one account name", "the account name"),
        Fact::Listening => ("one port", "the port"),
        Fact::PackageVersion => ("one package name", "the package name"),
        Fact::SshPasswordLogin | Fact::HelperChecksum | Fact::Pending | Fact::OsRelease => {
            return format!("{} takes no argument", fact.name());
        }
    };
    match error {
        ArgError::Count { .. } => format!("{} takes {}", fact.name(), what.0),
        ArgError::Form { .. } => format!("{} is not valid", what.1),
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
        ];
        for (fact, error, want) in cases {
            assert_eq!(argument_reason(fact, error), want, "{fact:?} {error:?}");
        }
    }

    /// A word that is not UTF-8 holds U+FFFD and is refused with the reason of its position.
    #[test]
    fn a_replaced_character_is_refused_in_each_position() {
        let r = "\u{FFFD}";
        let cases: [(&[&str], &str); 8] = [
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
    fn the_argument_is_kept() {
        assert_eq!(
            parse_args(&["inspect", "listening", "22"]),
            Ok(Command::Inspect {
                fact: Fact::Listening,
                argument: Some("22".to_string()),
            })
        );
        assert_eq!(
            parse_args(&["inspect", "pending"]),
            Ok(Command::Inspect {
                fact: Fact::Pending,
                argument: None,
            })
        );
    }
}
