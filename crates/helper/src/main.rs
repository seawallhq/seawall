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
//!
//! `ask <word>...` and `serve <service>` are the two halves of the way in from an SSH key
//! ([`helper::way_in`]). `ask` exits as the mode behind the socket does, or 4 when the answer was cut.
//! A call that comes through the sudo rule of an earlier version is refused before its words are read.
//! Off Linux, it prints one line and exits 64.

#![forbid(unsafe_code)]

use std::process::ExitCode;

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{self, Read, Write};
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;
    use std::path::Path;

    use helper::inspect::{self, PENDING_DIR};
    use helper::signature::{MAX_INPUT, Reason};
    use helper::way_in::{self, Front, Service, fail};
    use helper::write::{self, Failure, RealTarget};
    use helper::{Command, Refusal, fsops, parse_args, parse_batch, read_batch, words_from_os};
    use helper::{reader, sandbox};
    use protocol::{EXIT_CANNOT, EXIT_OK, EXIT_REFUSED};

    /// The standard input of `apply` and `apply cancel`: at most one byte more than a signed plan can
    /// have, so that a longer input is refused and never read to its end.
    fn signed_input(input: &mut dyn Read) -> Result<Vec<u8>, Failure> {
        let mut bytes = Vec::new();
        let limit = u64::try_from(MAX_INPUT)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        match input.take(limit).read_to_end(&mut bytes) {
            Ok(_) => Ok(bytes),
            Err(_) => Err(Failure {
                code: EXIT_REFUSED,
                reason: format!("refused: {}", Reason::PlanMalformed.name()),
            }),
        }
    }

    /// Who reads the facts of a call.
    #[derive(Clone, Copy)]
    enum Reads {
        /// This process, as root.
        Root,
        /// This process as the check service, which has no rights.
        Check,
        /// This process as the root service, which reads one fact for the check service.
        CheckRoot,
    }

    /// Runs a command and gives its exit code: for a direct call with the streams of the process, and
    /// for `serve` with those of the connection. A write that fails, such as EPIPE on a closed stdout,
    /// is an exit code and never a panic, which ends the helper on SIGABRT under panic = "abort".
    fn perform(
        reads: Reads,
        command: &Command,
        input: &mut dyn Read,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> i32 {
        // A write mode prints nothing on stdout. A failure prints its one line, and a failed write of
        // that line still exits with the mode's code.
        let target = RealTarget::default();
        let result = match command {
            Command::Inspect { fact, arguments } => {
                let value = match reads {
                    Reads::Root => inspect::run(*fact, arguments),
                    Reads::Check => inspect::service::run(*fact, arguments),
                    Reads::CheckRoot => {
                        let mut left = Vec::new();
                        // An input that cannot be read is no time.
                        let _ = input.read_to_end(&mut left);
                        let (value, left) = inspect::service::run_as_root(*fact, arguments, &left);
                        way_in::write_retry_left(err, left);
                        value
                    }
                };
                return match value {
                    Ok(value) => {
                        if writeln!(out, "{value}").and_then(|()| out.flush()).is_ok() {
                            EXIT_OK
                        } else {
                            fail(err, EXIT_CANNOT, &format!("cannot write {}", fact.name()))
                        }
                    }
                    Err(inspect::Cannot(reason)) => {
                        let reason = format!("cannot read {}: {reason}", fact.name());
                        fail(err, EXIT_CANNOT, &reason)
                    }
                };
            }
            Command::InspectBatch => {
                let entries = match read_batch(input).and_then(|i| parse_batch(&i)) {
                    Ok(entries) => entries,
                    Err(Refusal(reason)) => return fail(err, EXIT_REFUSED, &reason),
                };
                let written = match reads {
                    // The root service takes no batch.
                    Reads::Root | Reads::CheckRoot => inspect::batch(&entries, out),
                    Reads::Check => inspect::service::batch(&entries, out),
                };
                return match written.and_then(|()| out.flush()) {
                    Ok(()) => EXIT_OK,
                    Err(_) => fail(err, EXIT_CANNOT, "cannot write batch"),
                };
            }
            Command::Read { path } => return copied(reader::read(path), "the file", out, err),
            Command::Meta { folder } => {
                return copied(reader::meta(folder), "the folder", out, err);
            }
            Command::Apply {
                step,
                words,
                plan_id,
                delay,
            } => signed_input(input)
                .and_then(|input| write::apply(&target, *step, words, plan_id, *delay, &input)),
            Command::Cancel {
                step,
                words,
                plan_id,
                delay,
            } => signed_input(input)
                .and_then(|input| write::cancel(&target, *step, words, plan_id, *delay, &input)),
            Command::Confirm { plan_id } => write::confirm(&target, plan_id),
            Command::Reverse { plan_id } => write::reverse(&target, plan_id),
            Command::LoadTables => write::load_tables(&target),
            Command::LoadRuleset { file } => write::load_ruleset(&target, file.as_deref()),
        };
        match result {
            Ok(()) => EXIT_OK,
            Err(Failure { code, reason }) => fail(err, code, &reason),
        }
    }

    /// Writes an answer of the file reader. The path of the request is not in a reason.
    fn copied(
        answer: Result<Vec<u8>, String>,
        what: &str,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> i32 {
        let written = answer.and_then(|answer| {
            let result = out.write_all(&answer).and_then(|()| out.flush());
            result.map_err(|_| "it cannot be passed on".to_string())
        });
        match written {
            Ok(()) => EXIT_OK,
            Err(why) if why == reader::NOT_REGULAR => fail(err, EXIT_CANNOT, &why),
            Err(why) => fail(err, EXIT_CANNOT, &format!("cannot read {what}: {why}")),
        }
    }

    /// `serve <service>` on standard input, which systemd makes the connection. A service that has other
    /// rights than its unit gives answers with that and reads no request.
    fn serve(words: &[&str], err: &mut dyn Write) -> i32 {
        let service = match Service::from_words(words) {
            Ok(service) => service,
            Err(Refusal(reason)) => return fail(err, EXIT_REFUSED, &reason),
        };
        let stream = match io::stdin().as_fd().try_clone_to_owned() {
            Ok(fd) => UnixStream::from(fd),
            Err(e) => return fail(err, EXIT_CANNOT, &format!("no connection: {e}")),
        };
        let cgroup = fsops::read_self_cgroup().unwrap_or_default();
        let uid = way_in::client_uid(service, &cgroup);
        if let Err(reason) = sandbox::check(service) {
            way_in::refuse(service, uid, &stream, err, &reason);
            return EXIT_CANNOT;
        }
        let reads = match service {
            Service::Check => Reads::Check,
            Service::CheckRoot => Reads::CheckRoot,
            _ => Reads::Root,
        };
        way_in::serve(
            service,
            uid,
            way_in::REQUEST_WAIT,
            &stream,
            err,
            &mut |command, input, out, err| perform(reads, command, input, out, err),
        );
        EXIT_OK
    }

    /// The whole program. It gives the exit code.
    pub fn main() -> i32 {
        let (mut input, mut out) = (io::stdin(), io::stdout());
        let err = &mut io::stderr();
        let sudo_user = std::env::var_os("SUDO_USER");
        if let Some(Refusal(reason)) = way_in::refuse_old_way_in(sudo_user.as_deref()) {
            return fail(err, EXIT_REFUSED, &reason);
        }
        let words = words_from_os(std::env::args_os().skip(1));
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        match words.split_first() {
            Some((&"ask", words)) => {
                let front = Front {
                    sockets: Path::new(way_in::SOCKET_DIR),
                    pending: Path::new(PENDING_DIR),
                    hello: way_in::HELLO_WAIT,
                    answer: way_in::ANSWER_WAIT,
                };
                let local: way_in::Run =
                    &mut |command, input, out, err| perform(Reads::Root, command, input, out, err);
                way_in::ask(&front, words, &mut input, &mut out, err, local)
            }
            Some((&"serve", words)) => serve(words, err),
            _ => match parse_args(&words) {
                Ok(command) => perform(Reads::Root, &command, &mut input, &mut out, err),
                Err(Refusal(reason)) => fail(err, EXIT_REFUSED, &reason),
            },
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    ExitCode::from(u8::try_from(linux::main()).unwrap_or(1))
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    use std::io::Write;

    let _ = writeln!(std::io::stderr().lock(), "seawall-helper: Linux only");
    ExitCode::from(64)
}
