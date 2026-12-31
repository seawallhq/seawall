//! `seawall-helper`: the thin binary. [`helper::parse_args`] checks the words. On Linux,
//! [`helper::inspect`] reads a fact and [`helper::write`] runs `apply`, `confirm`, `reverse`, `undo`,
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
//! The helper starts itself with `look` to follow the `Include` lines of the SSH server. This mode
//! exits 0, or prints its reason on stdout and exits 1.
//! A call that comes through the sudo rule of an earlier version is refused before its words are read.
//! Off Linux, it prints one line and exits 64.

#![forbid(unsafe_code)]

use std::process::ExitCode;

#[cfg(target_os = "linux")]
mod linux {
    use std::cell::OnceCell;
    use std::io::{self, Read, Write};
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;
    use std::path::Path;

    use helper::inspect::{self, PENDING_DIR};
    use helper::kind::Kind;
    use helper::reader::{self, List};
    use helper::runner;
    use helper::signature::{MAX_INPUT, Reason};
    use helper::way_in::{self, Front, Guarded, Service, fail};
    use helper::write::{self, Failure, FirstLock, RealTarget};
    use helper::{
        Command, Refusal, filter, fsops, parse_args, parse_batch, read_batch, words_from_os,
    };
    use helper::{program_reader, sandbox};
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
        /// This process as the service of a closed list of files, which reads no fact.
        List(&'static List),
    }

    /// Runs a command and gives its exit code: for a direct call with the streams of the process, and
    /// for `serve` with those of the connection. A write that fails, such as EPIPE on a closed stdout,
    /// is an exit code and never a panic, which ends the helper on SIGABRT under panic = "abort".
    /// `target` is the machine as this process can reach it ([`machine`]).
    fn perform(
        reads: Reads,
        target: &RealTarget,
        command: &Command,
        input: &mut dyn Read,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> i32 {
        // A write mode prints nothing on stdout. A failure prints its one line, and a failed write of
        // that line still exits with the mode's code.
        let result = match command {
            Command::Inspect { fact, arguments } => {
                let value = match reads {
                    Reads::Check => inspect::service::run(*fact, arguments),
                    _ => inspect::run(*fact, arguments),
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
                    Reads::Check => inspect::service::batch(&entries, out),
                    _ => inspect::batch(&entries, out),
                };
                return match written.and_then(|()| out.flush()) {
                    Ok(()) => EXIT_OK,
                    Err(_) => fail(err, EXIT_CANNOT, "cannot write batch"),
                };
            }
            Command::Read { path } => {
                let answer = listed(reads).and_then(|list| list.read(path));
                return copied(answer, "cannot read the file: ", out, err);
            }
            Command::Meta { folder } => {
                let answer = listed(reads).and_then(|list| list.meta(folder));
                return copied(answer, "cannot read the folder: ", out, err);
            }
            Command::RunProgram(call) => {
                return copied(program_reader::answer(*call), "", out, err);
            }
            Command::Guard(asked) => return guard(asked, out, err),
            Command::Apply {
                step,
                words,
                plan_id,
                delay,
            } => signed_input(input)
                .and_then(|input| write::apply(target, *step, words, plan_id, *delay, &input)),
            Command::Cancel {
                step,
                words,
                plan_id,
                delay,
            } => signed_input(input)
                .and_then(|input| write::cancel(target, *step, words, plan_id, *delay, &input)),
            Command::Confirm { plan_id } => write::confirm(target, plan_id),
            Command::Reverse { plan_id } => write::reverse(target, plan_id),
            Command::Undo { kind, plan_id } => write::undo(target, *kind, plan_id),
            Command::LoadTables => write::load_tables(target),
            Command::LoadRuleset { file } => write::load_ruleset(target, file.as_deref()),
        };
        match result {
            Ok(()) => EXIT_OK,
            Err(Failure { code, reason }) => fail(err, code, &reason),
        }
    }

    /// The machine for the write modes. `limited` is the kind of the fix when this process is in the
    /// sandbox of one ([`sandbox::check`]), where a write mode reaches systemd through the guard only.
    ///
    /// The SSH fix has the user id of root, and the firewall fix can open files of root that others wait
    /// for. So each takes its locks and then sets the filter that refuses every other one, before it reads
    /// a request. Without a lock it still sets the filter and goes on: a `cancel` needs no lock, and every
    /// other mode gives the reason. `timer` is for the undo, which waits with no limit and which no
    /// service ends.
    fn machine(limited: Option<Kind>, timer: bool) -> Result<RealTarget, String> {
        let target = if timer {
            RealTarget::new(limited)
        } else {
            RealTarget::in_a_fix(limited)
        };
        let Some(kind @ (Kind::Ssh | Kind::Firewall)) = limited else {
            return Ok(target);
        };
        let lock = FirstLock::take(&target, kind, timer);
        filter::set().map_err(|what| format!("sandbox_missing: {what}"))?;
        Ok(target.with_first_lock(lock))
    }

    /// Makes the call that a service asked its guard for, and gives the output and the exit code of the program. A line on `err`
    /// says that there is no result of the program.
    fn guard(asked: &Guarded, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
        let result = runner::run_for_guard(asked).map_err(|e| e.to_string());
        let ended = result.and_then(|output| {
            let code = output.code.ok_or("a signal ended the program")?;
            let written = out.write_all(&output.stdout).and_then(|()| out.flush());
            written.map(|()| code).map_err(|e| e.to_string())
        });
        ended.unwrap_or_else(|why| fail(err, EXIT_CANNOT, &why))
    }

    fn listed(reads: Reads) -> Result<&'static List, String> {
        match reads {
            Reads::List(list) => Ok(list),
            _ => Err("no list".to_string()),
        }
    }

    /// Writes an answer of a reader. The path of the request is not in a reason, which starts with `what`.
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
            Err(why) => fail(err, EXIT_CANNOT, &format!("{what}{why}")),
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
        // In the sandbox of a fix, `/proc/self` is this process, also for its programs. `nft`
        // 1.0.9 looks at the type of `/dev/stdin` before it reads its input, and refuses a socket there.
        if let Err(e) = fsops::null_stdin() {
            return fail(err, EXIT_CANNOT, &format!("no standard input: {e}"));
        }
        let cgroup = fsops::read_self_cgroup().unwrap_or_default();
        let uid = way_in::client_uid(service, &cgroup);
        if let Err(reason) = sandbox::check(service) {
            way_in::refuse(service, uid, &stream, err, &reason);
            return EXIT_CANNOT;
        }
        let reads = match service {
            Service::Check => Reads::Check,
            _ => List::of(service).map_or(Reads::Root, Reads::List),
        };
        let target = OnceCell::new();
        way_in::serve(
            service,
            uid,
            service.request_wait(),
            &stream,
            err,
            &mut || machine(service.limited(), false).map(|made| drop(target.set(made))),
            &mut |command, input, out, err| match target.get() {
                Some(target) => perform(reads, target, command, input, out, err),
                None => fail(err, EXIT_CANNOT, "the service is not ready"),
            },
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
                let target = RealTarget::new(None);
                let local: way_in::Run = &mut |command, input, out, err| {
                    perform(Reads::Root, &target, command, input, out, err)
                };
                way_in::ask(&front, words, &mut input, &mut out, err, local)
            }
            Some((&"serve", words)) => serve(words, err),
            Some((&runner::LOOK, more @ ([] | [runner::BY_HAND]))) => {
                match runner::look(more.is_empty()) {
                    Ok(()) => EXIT_OK,
                    Err(why) => {
                        let _ = writeln!(out, "{why}").and_then(|()| out.flush());
                        EXIT_CANNOT
                    }
                }
            }
            _ => match parse_args(&words) {
                // The undo runs with the limits of the fix of its kind, also when somebody calls it.
                Ok(command @ Command::Undo { kind, .. }) => {
                    let ready = sandbox::check_undo(kind).map(|open| {
                        if let Some(line) = open {
                            let _ = writeln!(err, "{}{line}", helper::PREFIX);
                        }
                    });
                    match ready.and_then(|()| machine(Some(kind), true)) {
                        Ok(target) => {
                            perform(Reads::Root, &target, &command, &mut input, &mut out, err)
                        }
                        Err(reason) => fail(err, EXIT_CANNOT, &reason),
                    }
                }
                Ok(command) => {
                    let target = RealTarget::new(None);
                    perform(Reads::Root, &target, &command, &mut input, &mut out, err)
                }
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
