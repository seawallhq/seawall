//! `seawall-helper`: the thin binary. [`helper::parse_args`] checks the words, and on Linux
//! [`helper::inspect`] reads the fact. Off Linux, it prints one line and exits 64.

#![forbid(unsafe_code)]

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    use std::io::Write;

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
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    use std::io::Write;

    let _ = writeln!(std::io::stderr().lock(), "seawall-helper: Linux only");
    ExitCode::from(64)
}
