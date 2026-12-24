//! `seawall-helper`: the thin binary. [`helper::parse_args`] checks the words. On Linux,
//! [`helper::inspect`] reads a fact and [`helper::write`] runs `apply`, `confirm`, `reverse`,
//! `load-tables` and `load-ruleset`, and `apply cancel`, which uses up a signed plan block.
//! `inspect batch` reads its list of facts on standard input, refuses the whole batch with exit 64
//! when the list breaks a rule, and otherwise prints each fact behind its header and exits 0, or
//! exits 1 when stdout cannot be written.
//! `apply` and `apply cancel` read their standard input, a signed plan block, after the words
//! passed.
//! A write mode prints nothing on stdout: it exits 0, or prints one stderr line and exits 1 or 2,
//! or 3 when `apply` finds another run holding the plan id or its nonce.
//! Off Linux, it prints one line and exits 64.

#![forbid(unsafe_code)]

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    use std::io::{Read, Write};

    use helper::signature::{MAX_INPUT, Reason};
    use helper::write::{self, Failure, RealTarget};
    use helper::{
        Command, PREFIX, Refusal, inspect, parse_args, parse_batch, read_batch, words_from_os,
    };
    use protocol::{EXIT_CANNOT, EXIT_OK, EXIT_REFUSED};

    // writeln! on a locked handle: a failed write, such as EPIPE on a closed stdout, exits 1
    // instead of a panic, which ends the helper on SIGABRT under panic = "abort".
    fn line(to_stdout: bool, text: &str) -> bool {
        if to_stdout {
            writeln!(std::io::stdout().lock(), "{text}").is_ok()
        } else {
            writeln!(std::io::stderr().lock(), "{text}").is_ok()
        }
    }
    let code = |c: i32| ExitCode::from(u8::try_from(c).unwrap_or(1));
    // A write mode prints nothing on stdout. A failure prints its one line, and a failed write of
    // that line still exits with the mode's code.
    let finish = |result: Result<(), Failure>| match result {
        Ok(()) => code(EXIT_OK),
        Err(Failure { code: c, reason }) => {
            line(false, &format!("{PREFIX}{reason}"));
            code(c)
        }
    };

    // The standard input of `apply` and `apply cancel`: at most one byte more than a signed plan
    // can have, so that a longer input is refused and never read to its end.
    let signed_input = || {
        let mut input = Vec::new();
        let limit = u64::try_from(MAX_INPUT)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        match std::io::stdin().lock().take(limit).read_to_end(&mut input) {
            Ok(_) => Ok(input),
            Err(_) => Err(Failure {
                code: EXIT_REFUSED,
                reason: format!("refused: {}", Reason::PlanMalformed.name()),
            }),
        }
    };

    let words = words_from_os(std::env::args_os().skip(1));
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    match parse_args(&words) {
        Err(Refusal(reason)) => {
            line(false, &format!("{PREFIX}{reason}"));
            code(EXIT_REFUSED)
        }
        Ok(Command::Inspect { fact, arguments }) => match inspect::run(fact, &arguments) {
            Ok(value) => {
                if line(true, &value) && std::io::stdout().flush().is_ok() {
                    code(EXIT_OK)
                } else {
                    line(false, &format!("{PREFIX}cannot write {}", fact.name()));
                    code(EXIT_CANNOT)
                }
            }
            Err(inspect::Cannot(reason)) => {
                line(
                    false,
                    &format!("{PREFIX}cannot read {}: {reason}", fact.name()),
                );
                code(EXIT_CANNOT)
            }
        },
        Ok(Command::InspectBatch) => {
            let entries = match read_batch(std::io::stdin().lock()).and_then(|i| parse_batch(&i)) {
                Ok(entries) => entries,
                Err(Refusal(reason)) => {
                    line(false, &format!("{PREFIX}{reason}"));
                    return code(EXIT_REFUSED);
                }
            };
            let mut out = std::io::stdout().lock();
            if inspect::batch(&entries, &mut out)
                .and_then(|()| out.flush())
                .is_ok()
            {
                code(EXIT_OK)
            } else {
                line(false, &format!("{PREFIX}cannot write batch"));
                code(EXIT_CANNOT)
            }
        }
        Ok(Command::Apply {
            step,
            words,
            plan_id,
            delay,
        }) => finish(
            signed_input()
                .and_then(|input| write::apply(&RealTarget, step, &words, &plan_id, delay, &input)),
        ),
        Ok(Command::Cancel {
            step,
            words,
            plan_id,
            delay,
        }) => {
            finish(signed_input().and_then(|input| {
                write::cancel(&RealTarget, step, &words, &plan_id, delay, &input)
            }))
        }
        Ok(Command::Confirm { plan_id }) => finish(write::confirm(&RealTarget, &plan_id)),
        Ok(Command::Reverse { plan_id }) => finish(write::reverse(&RealTarget, &plan_id)),
        Ok(Command::LoadTables) => finish(write::load_tables(&RealTarget)),
        Ok(Command::LoadRuleset { file }) => {
            finish(write::load_ruleset(&RealTarget, file.as_deref()))
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    use std::io::Write;

    let _ = writeln!(std::io::stderr().lock(), "seawall-helper: Linux only");
    ExitCode::from(64)
}
