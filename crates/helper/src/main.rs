//! `seawall-helper`: the thin binary. [`helper::parse_args`] checks the words. On Linux,
//! [`helper::inspect`] reads a fact and [`helper::write`] runs `apply`, `confirm` and `reverse`.
//! A write mode prints nothing on stdout: it exits 0, or prints one stderr line and exits 1 or 2.
//! Off Linux, it prints one line and exits 64.

#![forbid(unsafe_code)]

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    use std::io::Write;

    use helper::write::{self, Failure, RealTarget};
    use helper::{Command, PREFIX, Refusal, inspect, parse_args, words_from_os};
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

    let words = words_from_os(std::env::args_os().skip(1));
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    match parse_args(&words) {
        Err(Refusal(reason)) => {
            line(false, &format!("{PREFIX}{reason}"));
            code(EXIT_REFUSED)
        }
        Ok(Command::Inspect { fact, argument }) => match inspect::run(fact, argument.as_deref()) {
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
        Ok(Command::Apply {
            step,
            words,
            plan_id,
            delay,
        }) => finish(write::apply(&RealTarget, step, &words, &plan_id, delay)),
        Ok(Command::Confirm { plan_id }) => finish(write::confirm(&RealTarget, &plan_id)),
        Ok(Command::Reverse { plan_id }) => finish(write::reverse(&RealTarget, &plan_id)),
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    use std::io::Write;

    let _ = writeln!(std::io::stderr().lock(), "seawall-helper: Linux only");
    ExitCode::from(64)
}
