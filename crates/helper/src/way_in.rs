//! The way in from an SSH key to a mode of the helper, in two halves that are both this program.
//!
//! [`ask`] is the front. The forced command of the key starts it as the plain account, so it has no
//! right that the account does not have. It checks the words, picks one socket of [`SOCKET_DIR`],
//! sends the words and the standard input there, and passes the answer back.
//!
//! [`serve`] is the service behind a socket. systemd starts one instance for each connection
//! (`helper/seawall-check.socket` and its siblings). The mode and the group of the socket file decide
//! who can connect. The service trusts nothing from the front: it checks the words and the input
//! again, and it runs only the modes of its own socket ([`Service::parse`]).
//!
//! The check service has no right that another account does not have. It asks four inner services with
//! [`ask_inner`]: the file reader, the SSH reader, the firewall reader, and the root service for the
//! facts of [`needs_root`]. Only its account can open their sockets, and [`ask`] never picks one of them.
//!
//! The SSH fix, the firewall fix and the services of their undo timers cannot reach systemd. They ask one
//! more inner service with [`ask_guard`]: the guard of their kind, which runs as root and makes one fixed
//! call of systemd for each verb. Only root can open the socket of the SSH guard, and only root and the
//! account of the firewall fix the other one. No guard serves a unit of another kind.
//!
//! The frames between them are those of [`protocol::frames`]. The front tells two failures apart.
//! Without a hello it sent nothing, so nothing ran: [`EXIT_CANNOT`]. After it sent the request, an
//! answer without its last frame gives [`EXIT_UNKNOWN`]: the run can have ended in any way.
//!
//! A front that is gone does not stop a run. The service ignores each failed write to the connection
//! and to the journal, so a broken SSH connection never cuts a fix or its undo in the middle.
//!
//! The folders, the limits of time and the function that performs a command are arguments, so the
//! unit tests run on every host.

use std::ffi::OsStr;
use std::io::{self, BufWriter, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use protocol::args::valid_guard_delay;
use protocol::batch::MAX_BYTES;
use protocol::facts::{Fact, escape};
use protocol::frames::{self, FrameError, Kind as Frame, read_frame, write_frame};
use protocol::names;
use protocol::recipe::{self, Guard, PlanId, UndoTimer};
use protocol::release::Family;
use protocol::tables::needs_root;
use protocol::{EXIT_CANNOT, EXIT_OK, EXIT_REFUSED, EXIT_UNKNOWN};

use crate::kind::Kind;
use crate::signature::Reason;
use crate::{Command, PREFIX, Refusal, parse_args, read_batch};

/// The folder of the sockets, which the socket units make.
pub const SOCKET_DIR: &str = "/run/seawall-target";
/// How long the front waits for the hello of the service, the connect included.
pub const HELLO_WAIT: Duration = Duration::from_secs(10);
/// How long the front waits for the whole answer. It is longer than `RuntimeMaxSec=` of the services,
/// so systemd ends a run that hangs before the front gives up.
pub const ANSWER_WAIT: Duration = Duration::from_secs(450);
/// How long a service waits for the whole request, except the one of the firewall fix
/// ([`Service::request_wait`]).
pub const REQUEST_WAIT: Duration = Duration::from_secs(10);
/// How long the service of the firewall fix waits for it. It holds the lock of the tables in that time, and
/// `load-ruleset` gives up after 10 seconds ([`crate::write::RULESET_LOCK_WAIT`]). The front has its whole
/// input before it connects, so it needs far less.
const FIREWALL_REQUEST_WAIT: Duration = Duration::from_secs(5);

/// How long the runner waits for the whole answer of the guard to one call. It is longer than
/// `RuntimeMaxSec=` of the guard. Else a slow guard starts a timer for a plan that the runner gave up.
pub const GUARD_WAIT: Duration = Duration::from_secs(30);

/// The most bytes of the answer of an inner service, except of the firewall reader.
pub const MAX_INNER_ANSWER: usize = 4 * 1024 * 1024 + 64;
/// The most bytes of the answer of the firewall reader. A ruleset with a set of blocked addresses can
/// have many megabytes. A longer one is an error and is never cut.
pub const MAX_RULESET_ANSWER: usize = 64 * 1024 * 1024 + 64;

/// The most words of a request.
const MAX_WORDS: usize = 64;
/// The most bytes of all words of a request together.
const MAX_WORD_BYTES: usize = 8192;
/// The most bytes of standard input in a request: one more than a batch can have, so that the check
/// of the batch refuses a longer one with its own reason.
const MAX_INPUT: usize = MAX_BYTES + 1;

/// The accounts that an earlier version let run the helper through sudo.
const ACCOUNTS: [&str; 2] = ["seawall-read", "seawall-write"];

/// The reason for every call that comes through the sudo rule of an earlier version, or `None`.
/// `sudo_user` is the value of `SUDO_USER`, which sudo sets to the account that called it and which
/// that account cannot change. A person who uses sudo has a name of their own there.
///
/// Without this, a target where only the helper was replaced would keep the way to root that the
/// sockets are there to close.
pub fn refuse_old_way_in(sudo_user: Option<&OsStr>) -> Option<Refusal> {
    let account = sudo_user?;
    ACCOUNTS.iter().any(|name| account == *name).then(|| {
        Refusal::new(
            "this way in is from an earlier version: do \"Replace an earlier helper\" in \
             helper/install.md",
        )
    })
}

/// A service behind a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    /// The reads, for `seawall-read`.
    Check,
    /// The reads that need root, for the check service.
    CheckRoot,
    /// The closed files, for the check service.
    Files,
    /// The effective configuration of the SSH server and its closed files, for the check service.
    ReadSsh,
    /// The rules of the firewall, for the check service.
    ReadFirewall,
    /// The fixes of one kind, for `seawall-write`.
    Fix(Kind),
    /// The calls of systemd of the SSH fix, for its service and the service of its undo timer.
    GuardSsh,
    /// The same for the firewall fix.
    GuardFirewall,
}

impl Service {
    /// Every service.
    pub const ALL: [Self; 10] = [
        Self::Check,
        Self::CheckRoot,
        Self::Files,
        Self::ReadSsh,
        Self::ReadFirewall,
        Self::Fix(Kind::Ssh),
        Self::Fix(Kind::Account),
        Self::Fix(Kind::Firewall),
        Self::GuardSsh,
        Self::GuardFirewall,
    ];

    /// How long the service waits for the whole request.
    pub const fn request_wait(self) -> Duration {
        match self {
            Self::Fix(Kind::Firewall) => FIREWALL_REQUEST_WAIT,
            _ => REQUEST_WAIT,
        }
    }

    /// The word after `serve`, and the name of the socket file without `.sock`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::CheckRoot => "check-root",
            Self::Files => "files",
            Self::ReadSsh => "read-ssh",
            Self::ReadFirewall => "read-firewall",
            Self::Fix(Kind::Ssh) => "fix-ssh",
            Self::Fix(Kind::Account) => "fix-account",
            Self::Fix(Kind::Firewall) => "fix-firewall",
            Self::GuardSsh => "guard-ssh",
            Self::GuardFirewall => "guard-firewall",
        }
    }

    /// The guard of a kind of fix. The account fix has none, because its service reaches systemd itself.
    const fn guard_of(kind: Kind) -> Option<Self> {
        match kind {
            Kind::Ssh => Some(Self::GuardSsh),
            Kind::Account => None,
            Kind::Firewall => Some(Self::GuardFirewall),
        }
    }

    /// The kind of a fix service with limits, which reaches systemd only through its guard. `None` for
    /// every other service.
    pub fn limited(self) -> Option<Kind> {
        match self {
            Self::Fix(kind) => Self::guard_of(kind).map(|_| kind),
            _ => None,
        }
    }

    /// The service of the words after `serve`.
    pub fn from_words(words: &[&str]) -> Result<Self, Refusal> {
        let [name] = words else {
            return Err(Refusal::new("serve takes the name of a service"));
        };
        Self::ALL
            .into_iter()
            .find(|service| service.name() == *name)
            .ok_or_else(|| Refusal::new("unknown service"))
    }

    /// The most bytes of its answer to the service that asks it.
    const fn max_answer(self) -> usize {
        match self {
            Self::ReadFirewall => MAX_RULESET_ANSWER,
            _ => MAX_INNER_ANSWER,
        }
    }

    /// The command of a request, when the service runs it.
    fn parse(self, words: &[&str]) -> Result<Command, Refusal> {
        let command = match (self, words) {
            (Self::Files | Self::ReadSsh, ["read", path]) => Some(Command::Read {
                path: path.to_string(),
            }),
            (Self::Files | Self::ReadSsh, ["meta", folder]) => Some(Command::Meta {
                folder: folder.to_string(),
            }),
            (Self::ReadSsh | Self::ReadFirewall, [word]) => Call::ALL
                .into_iter()
                .find(|call| call.service() == self && call.name() == *word)
                .map(Command::RunProgram),
            (Self::Files | Self::ReadSsh | Self::ReadFirewall, _) => None,
            (Self::GuardSsh, _) => guard_call(Kind::Ssh, words).map(Command::Guard),
            (Self::GuardFirewall, _) => guard_call(Kind::Firewall, words).map(Command::Guard),
            _ => Some(parse_call(words)?).filter(|command| self.serves(command)),
        };
        command.ok_or_else(|| {
            let name = self.name();
            Refusal(format!("the service {name} does not run this call"))
        })
    }

    /// Whether the service runs the command. A fix service runs only the calls of its own kind, also the
    /// one of the account fix, which can read the folders of every kind.
    fn serves(self, command: &Command) -> bool {
        match (self, command) {
            (Self::Check, Command::Inspect { .. } | Command::InspectBatch) => true,
            (Self::CheckRoot, Command::Inspect { fact, arguments }) => needs_root(*fact, arguments),
            (Self::Fix(kind), Command::Apply { step, .. } | Command::Cancel { step, .. }) => {
                Kind::of(*step) == Some(kind)
            }
            (Self::Fix(own), Command::Confirm { kind, .. } | Command::Reverse { kind, .. }) => {
                *kind == Some(own)
            }
            _ => false,
        }
    }

    /// The service that a front asks. For `confirm` and `reverse`, the call names the kind, and
    /// [`parse_call`] refused one that does not. Nothing on the target decides it: the accounts of the fix
    /// services can write the names of the waiting plans.
    fn of(command: &Command) -> Self {
        match command {
            Command::Apply { step, .. } | Command::Cancel { step, .. } => {
                Self::Fix(Kind::of(*step).unwrap_or(Kind::Ssh))
            }
            Command::Confirm {
                kind: Some(kind), ..
            }
            | Command::Reverse {
                kind: Some(kind), ..
            } => Self::Fix(*kind),
            _ => Self::Check,
        }
    }
}

/// One fixed run of a program in the SSH reader or the firewall reader. No word of a request becomes an
/// argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Call {
    /// `effective`: `sshd -T`, the configuration that the SSH server has.
    Effective,
    /// `text`: `nft list ruleset`.
    Text,
    /// `json`: `nft -j list ruleset`.
    Json,
}

impl Call {
    /// Every call.
    pub const ALL: [Self; 3] = [Self::Effective, Self::Text, Self::Json];

    /// The word of the request.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Effective => "effective",
            Self::Text => "text",
            Self::Json => "json",
        }
    }

    /// The service that runs the call.
    pub const fn service(self) -> Service {
        match self {
            Self::Effective => Service::ReadSsh,
            Self::Text | Self::Json => Service::ReadFirewall,
        }
    }
}

/// What a guard does for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Guarded {
    /// This call.
    Call(recipe::Call),
    /// The reload of the SSH server. The request names no unit.
    ReloadSsh,
}

impl Guarded {
    /// The call on a system of this family. When nobody can tell the family, the unit has its name on
    /// Debian, as in the undo itself: an undo that puts the file back must also reload.
    pub fn call(&self, family: Option<Family>) -> recipe::Call {
        match self {
            Self::Call(call) => call.clone(),
            Self::ReloadSsh => {
                recipe::Call::ReloadSsh(names::ssh(family.unwrap_or(Family::Debian)).service)
            }
        }
    }
}

/// The words of a call for the guard of the kind, or `None` for a call that it does not make.
/// [`guard_call`] is the other direction.
pub(crate) fn guard_words(kind: Kind, call: &recipe::Call) -> Option<Vec<String>> {
    use recipe::Call;
    let own = |timer: &UndoTimer| *timer == kind.undo_timer(timer.plan());
    let unit = |verb: &str, guard: Guard, plan: &PlanId| {
        let unit = match guard {
            Guard::Timer => "timer",
            Guard::Service => "service",
        };
        [verb, unit, plan.as_str()].map(str::to_string).to_vec()
    };
    match (kind, call) {
        (_, Call::StartTimer(timer, delay)) if own(timer) => Some(vec![
            "start-timer".to_string(),
            timer.plan().to_string(),
            delay.to_string(),
        ]),
        (_, Call::StopUnit(timer, guard)) if own(timer) => Some(unit("stop", *guard, timer.plan())),
        (_, Call::ReadLoadState(timer, guard)) if own(timer) => {
            Some(unit("state", *guard, timer.plan()))
        }
        (Kind::Ssh, Call::ReloadSsh(_)) => Some(vec!["reload".to_string()]),
        (Kind::Firewall, Call::ReadBootUnit) => Some(vec!["boot-unit".to_string()]),
        (Kind::Firewall, Call::ReadDropIns) => Some(vec!["drop-ins".to_string()]),
        _ => None,
    }
}

/// What the guard of the kind does for the words, or `None` for any other words. The guard trusts nothing
/// of the service that asks it: a word is a verb, a unit of the undo timer, a plan id or a delay, and the
/// names of the units come from [`UndoTimer`] and [`names::ssh`].
fn guard_call(kind: Kind, words: &[&str]) -> Option<Guarded> {
    use recipe::Call;
    let timer = |plan: &str| PlanId::new(plan).map(|plan| kind.undo_timer(&plan));
    let guard = |unit: &str| match unit {
        "timer" => Some(Guard::Timer),
        "service" => Some(Guard::Service),
        _ => None,
    };
    let call = match (kind, words) {
        (_, ["start-timer", plan, delay]) if valid_guard_delay(delay) => {
            Call::StartTimer(timer(plan)?, delay.parse().ok()?)
        }
        (_, ["stop", unit, plan]) => Call::StopUnit(timer(plan)?, guard(unit)?),
        (_, ["state", unit, plan]) => Call::ReadLoadState(timer(plan)?, guard(unit)?),
        (Kind::Ssh, ["reload"]) => return Some(Guarded::ReloadSsh),
        (Kind::Firewall, ["boot-unit"]) => Call::ReadBootUnit,
        (Kind::Firewall, ["drop-ins"]) => Call::ReadDropIns,
        _ => return None,
    };
    Some(Guarded::Call(call))
}

/// The checks of [`parse_args`], without the modes that only the units of a target call. A `confirm` or a
/// `reverse` needs its kind here. That check is the last one, so every other reason is the one of a
/// direct call.
fn parse_call(words: &[&str]) -> Result<Command, Refusal> {
    let mode = words.first().copied().unwrap_or_default();
    if matches!(mode, "load-tables" | "load-ruleset" | "undo") {
        return Err(Refusal::new("unknown mode"));
    }
    match parse_args(words)? {
        Command::Confirm { kind: None, .. } | Command::Reverse { kind: None, .. } => {
            Err(Refusal(format!(
                "{mode} needs the kind of the fix: update every part of Seawall to one version"
            )))
        }
        command => Ok(command),
    }
}

/// Writes the one line of a failure and gives its exit code. A failed write changes no code.
pub fn fail(err: &mut dyn Write, code: i32, reason: &str) -> i32 {
    let _ = err.write_all(format!("{PREFIX}{reason}\n").as_bytes());
    code
}

/// A stream whose reads all end at one moment. A `read_timeout` alone starts again with each byte.
struct Until<'a> {
    stream: &'a UnixStream,
    end: Instant,
}

impl Read for Until<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let left = self.end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match self.stream.set_read_timeout(Some(left)) {
            // macOS says this for a peer that is gone. A read then ends at once.
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => {}
            set => set?,
        }
        self.stream.read(buffer)
    }
}

// --- The front -----------------------------------------------------------------------------

/// Where the front finds its things, and how long it waits.
pub struct Front<'a> {
    /// The folder of the sockets, [`SOCKET_DIR`].
    pub sockets: &'a Path,
    /// [`HELLO_WAIT`].
    pub hello: Duration,
    /// [`ANSWER_WAIT`].
    pub answer: Duration,
}

/// Runs a command with its standard input, output and error, and gives the exit code.
pub type Run<'a> =
    &'a mut dyn FnMut(&Command, &mut dyn Read, &mut dyn Write, &mut dyn Write) -> i32;

/// `ask <word>...`: sends the call to its socket and gives the exit code of the answer.
///
/// `inspect helper_checksum` runs here, through `local`. The executor asks for it as `seawall-write`
/// before each mode, and that account cannot open the socket of the checks. Every account can read the
/// helper file, so the fact needs no right.
///
/// The standard input is read before the connect, so a slow client holds a process of its own account
/// and no connection of a socket.
pub fn ask(
    front: &Front<'_>,
    words: &[&str],
    input: &mut dyn Read,
    out: &mut dyn Write,
    err: &mut dyn Write,
    local: Run<'_>,
) -> i32 {
    let command = match parse_call(words) {
        Ok(command) => command,
        Err(Refusal(reason)) => return fail(err, EXIT_REFUSED, &reason),
    };
    if matches!(
        &command,
        Command::Inspect {
            fact: Fact::HelperChecksum,
            ..
        }
    ) {
        return local(&command, input, out, err);
    }
    let input = match &command {
        Command::InspectBatch => read_batch(input),
        // The limit of a batch is over the one of a signed plan, which the service checks.
        Command::Apply { .. } | Command::Cancel { .. } => read_batch(input)
            .map_err(|_| Refusal(format!("refused: {}", Reason::PlanMalformed.name()))),
        _ => Ok(Vec::new()),
    };
    let input = match input {
        Ok(input) => input,
        Err(Refusal(reason)) => return fail(err, EXIT_REFUSED, &reason),
    };
    let service = Service::of(&command);
    let socket = front.sockets.join(format!("{}.sock", service.name()));
    let stream = match greeted(&socket, front.hello) {
        Ok(stream) => stream,
        Err(why) => {
            let reason = format!("cannot reach {}: {why}", socket.display());
            return fail(err, EXIT_CANNOT, &reason);
        }
    };
    // From here on, the service can have run the call.
    let limits = (front.hello, front.answer);
    match exchange(&stream, words, &input, limits, out, err) {
        Ok(code) => code,
        Err(why) => {
            let reason = format!(
                "the answer of {} is cut, so the result is unknown: {why}",
                socket.display()
            );
            fail(err, EXIT_UNKNOWN, &reason)
        }
    }
}

/// Sends a request and passes its answer on. It gives the exit code of a whole answer, or why there is
/// none. The first limit is for each write, and the second for the whole answer.
///
/// A failed write is no answer yet: a service that refused the request early has sent one, and any
/// other gives a cut one.
fn exchange(
    stream: &UnixStream,
    words: &[&str],
    input: &[u8],
    (write, answer): (Duration, Duration),
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32, String> {
    let _ = stream
        .set_write_timeout(Some(write))
        .and_then(|()| send_request(stream, words, input));
    let mut from = Until {
        stream,
        end: Instant::now() + answer,
    };
    match frames::read_answer(&mut from, out, err).and_then(|a| out.flush().map(|()| a)) {
        Ok(Ok(code)) => Ok(code),
        Ok(Err(FrameError::End)) => Err("it has no last frame".to_string()),
        Ok(Err(FrameError::Cut(why))) => Err(why.to_string()),
        Ok(Err(FrameError::Malformed(why))) => Err(why.to_string()),
        Err(why) => Err(format!("cannot pass it on: {why}")),
    }
}

/// An output in memory with a limit, so that a service with a flaw cannot fill the memory of the one
/// that asks it.
struct Limited {
    bytes: Vec<u8>,
    max: usize,
}

impl Limited {
    fn new(max: usize) -> Self {
        let bytes = Vec::new();
        Self { bytes, max }
    }
}

impl Write for Limited {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.bytes.len() + data.len() > self.max {
            return Err(io::Error::other("it is too long"));
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Asks an inner service, and gives the output of a run that exited 0. Any other end is an error, and
/// nothing of a cut answer is used. `wait` is the limit for the whole call.
pub fn ask_inner(
    sockets: &Path,
    service: Service,
    words: &[&str],
    wait: Duration,
) -> Result<Vec<u8>, String> {
    let mut err = Limited::new(MAX_INNER_ANSWER);
    match answer_of(sockets, service, words, wait, &mut err)? {
        (EXIT_OK, out) => Ok(out),
        _ => Err(reason_in(&err)),
    }
}

/// The reason in the first line of a standard error.
fn reason_in(err: &Limited) -> String {
    let text = String::from_utf8_lossy(&err.bytes);
    let reason = text.lines().next().unwrap_or_default();
    reason.strip_prefix(PREFIX).unwrap_or(reason).to_string()
}

/// Asks the guard of the kind for one call of systemd, and gives the exit code and the output of the program. A
/// guard that refused the call or could not run the program gives a reason, which is an error.
pub fn ask_guard(
    sockets: &Path,
    kind: Kind,
    call: &recipe::Call,
    wait: Duration,
) -> Result<(i32, Vec<u8>), String> {
    let asked = Service::guard_of(kind).zip(guard_words(kind, call));
    let (guard, words) = asked.ok_or_else(|| "the guard has no such call".to_string())?;
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let mut err = Limited::new(MAX_INNER_ANSWER);
    let answer = answer_of(sockets, guard, &words, wait, &mut err)?;
    if err.bytes.is_empty() {
        Ok(answer)
    } else {
        Err(reason_in(&err))
    }
}

/// The exit code and the output of an inner service, or why there is no whole answer.
fn answer_of(
    sockets: &Path,
    service: Service,
    words: &[&str],
    wait: Duration,
    err: &mut Limited,
) -> Result<(i32, Vec<u8>), String> {
    if wait.is_zero() {
        return Err("no time is left".to_string());
    }
    let end = Instant::now() + wait;
    let socket = sockets.join(format!("{}.sock", service.name()));
    let name = socket.display();
    let stream = greeted(&socket, wait).map_err(|why| format!("cannot reach {name}: {why}"))?;
    let mut out = Limited::new(service.max_answer());
    let limits = (wait, end.saturating_duration_since(Instant::now()));
    let code = exchange(&stream, words, b"", limits, &mut out, err)
        .map_err(|why| format!("the answer of {name} is cut: {why}"))?;
    Ok((code, out.bytes))
}

/// Connects to the socket and waits for the hello. The connect has no time limit of its own, so both
/// run in a thread, which ends with the process when the wait is over.
fn greeted(socket: &Path, wait: Duration) -> Result<UnixStream, String> {
    let (sender, receiver) = mpsc::channel();
    let path = socket.to_path_buf();
    let greet = move || {
        let mut stream = UnixStream::connect(path).map_err(|e| e.to_string())?;
        match read_frame(&mut stream) {
            Ok((Frame::Hello, _)) => Ok(stream),
            // systemd accepts and closes a connection over `MaxConnections=`.
            _ => Err("it closed the connection, so it can be busy".to_string()),
        }
    };
    thread::Builder::new()
        .spawn(move || sender.send(greet()))
        .map_err(|e| e.to_string())?;
    receiver
        .recv_timeout(wait)
        .unwrap_or_else(|_| Err(format!("no answer in {} seconds", wait.as_secs())))
}

fn send_request(mut stream: &UnixStream, words: &[&str], input: &[u8]) -> io::Result<()> {
    for word in words {
        write_frame(&mut stream, Frame::Word, word.as_bytes())?;
    }
    for part in input.chunks(frames::MAX_DATA) {
        write_frame(&mut stream, Frame::Input, part)?;
    }
    write_frame(&mut stream, Frame::End, b"")
}

// --- The service ---------------------------------------------------------------------------

/// The uid of the client, or `-`. systemd ends the instance name of an `AF_UNIX` connection with it, and
/// the control group of the process, the text of `/proc/self/cgroup`, holds that name.
pub fn client_uid(service: Service, cgroup: &str) -> &str {
    let uid = cgroup.lines().find_map(|line| {
        let (_, unit) = line.rsplit_once('/')?;
        let (name, instance) = unit.strip_suffix(".service")?.split_once('@')?;
        let (_, uid) = instance.rsplit_once('-')?;
        (name.strip_prefix("seawall-") == Some(service.name())).then_some(uid)
    });
    uid.filter(|uid| !uid.is_empty() && uid.bytes().all(|c| c.is_ascii_digit()))
        .unwrap_or("-")
}

/// A request that came whole and within the limits.
struct Request {
    words: Vec<String>,
    input: Vec<u8>,
}

/// Why nothing runs.
enum NoRequest {
    /// The request did not come whole. The front can be gone.
    Cut(&'static str),
    /// The request breaks a rule.
    Refused(&'static str),
}

/// Reads the request and counts while it reads, so a client can never make the service hold more than
/// the limits and one frame.
fn read_request(from: &mut dyn Read) -> Result<Request, NoRequest> {
    use NoRequest::{Cut, Refused};
    let mut request = Request {
        words: Vec::new(),
        input: Vec::new(),
    };
    let mut word_bytes = 0;
    loop {
        let (kind, data) = read_frame(from).map_err(|e| match e {
            FrameError::Malformed(why) => Refused(why),
            FrameError::End | FrameError::Cut(_) => Cut("the request is cut"),
        })?;
        match kind {
            Frame::Word if request.input.is_empty() => {
                word_bytes += data.len();
                if request.words.len() == MAX_WORDS || word_bytes > MAX_WORD_BYTES {
                    return Err(Refused("the request has too many words"));
                }
                let word = String::from_utf8_lossy(&data).into_owned();
                request.words.push(word);
            }
            // An empty part is refused, because a client could send them without an end.
            Frame::Input if !data.is_empty() => {
                if request.input.len() + data.len() > MAX_INPUT {
                    return Err(Refused("the request has too much input"));
                }
                request.input.extend(data);
            }
            Frame::End => return Ok(request),
            _ => return Err(Refused("the request has a frame out of place")),
        }
    }
}

/// One output of a run, as frames. A write never fails, so a client that is gone does not stop the
/// run.
struct Output<'a> {
    stream: &'a UnixStream,
    kind: Frame,
}

impl Write for Output<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let part = &data[..data.len().min(frames::MAX_DATA)];
        let _ = write_frame(&mut self.stream, self.kind, part);
        Ok(part.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// `serve <service>`: reads one request from `stream` within `wait`, runs it and sends the answer.
/// `uid` is the client of the journal lines ([`client_uid`]).
///
/// `ready` runs after the hello and before the first byte of the request is read. It can take longer than
/// [`HELLO_WAIT`]. A reason from it ends the call as [`refuse`] does.
///
/// The journal gets `call <service> uid=<uid> <word>...` before the run, so the line is there also when
/// systemd ends the run, and `exit <service> uid=<uid> <code>` after it. A request that cannot be read
/// gets one line `refused <service> uid=<uid> <reason>` in their place. A cut request gets no answer.
pub fn serve(
    service: Service,
    uid: &str,
    wait: Duration,
    stream: &UnixStream,
    journal: &mut dyn Write,
    ready: &mut dyn FnMut() -> Result<(), String>,
    perform: Run<'_>,
) {
    let mut note = |what: &str, text: &str| note(journal, service, uid, what, text);
    let _ = write_frame(&mut &*stream, Frame::Hello, b"");
    let mut err = Output {
        stream,
        kind: Frame::Err,
    };
    if let Err(reason) = ready() {
        note("refused", &reason);
        return finish(stream, fail(&mut err, EXIT_CANNOT, &reason));
    }
    let request = read_request(&mut Until {
        stream,
        end: Instant::now() + wait,
    });
    let code = match request {
        Err(NoRequest::Cut(why)) => {
            note("refused", why);
            return;
        }
        Err(NoRequest::Refused(why)) => {
            note("refused", why);
            fail(&mut err, EXIT_REFUSED, why)
        }
        Ok(Request { words, input }) => {
            // Each word is one word of the line, whatever a client puts into it.
            let shown: Vec<String> = words.iter().map(|w| escape(w.as_bytes())).collect();
            note("call", &shown.join(" "));
            let words: Vec<&str> = words.iter().map(String::as_str).collect();
            let code = match service.parse(&words) {
                Err(Refusal(reason)) => fail(&mut err, EXIT_REFUSED, &reason),
                Ok(command) => {
                    let kind = Frame::Out;
                    let mut out =
                        BufWriter::with_capacity(frames::MAX_DATA, Output { stream, kind });
                    let code = perform(&command, &mut &input[..], &mut out, &mut err);
                    let _ = out.flush();
                    code
                }
            };
            note("exit", &code.to_string());
            code
        }
    };
    finish(stream, code);
}

/// Answers a connection with one reason and reads nothing of it, for a service that must not run. The
/// journal gets the line `refused <service> uid=<uid> <reason>`.
pub fn refuse(
    service: Service,
    uid: &str,
    stream: &UnixStream,
    journal: &mut dyn Write,
    reason: &str,
) {
    note(journal, service, uid, "refused", reason);
    let _ = write_frame(&mut &*stream, Frame::Hello, b"");
    let kind = Frame::Err;
    let code = fail(&mut Output { stream, kind }, EXIT_CANNOT, reason);
    finish(stream, code);
}

/// Writes one line to the journal, in one write. A full journal must not stop an undo.
fn note(journal: &mut dyn Write, service: Service, uid: &str, what: &str, text: &str) {
    let line = format!("{what} {} uid={uid} {text}\n", service.name());
    let _ = journal.write_all(line.as_bytes());
}

/// Sends the last frame and ends the answer.
fn finish(stream: &UnixStream, code: i32) {
    // Every code of the helper is one byte. Another one gives no last frame, so the front says
    // that the result is unknown.
    if let Ok(code) = u8::try_from(code) {
        let _ = write_frame(&mut &*stream, Frame::Exit, &[code]);
    }
    // The front waits for the end of the stream, which another holder of the connection must not
    // delay.
    let _ = stream.shutdown(Shutdown::Write);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    const LONG: Duration = Duration::from_secs(60);
    const PLAN: [&str; 4] = ["apply", "ssh_disable_password_login", "p1", "300"];

    /// The sockets of a target in a temporary folder.
    struct Place(PathBuf);

    impl Place {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            // Short, because the path of a socket has at most 104 bytes on macOS.
            let dir = std::env::temp_dir().join(format!("swi-{}-{n}", std::process::id()));
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }

        fn ask(&self, words: &[&str], input: &[u8], hello: Duration) -> (i32, String, String) {
            let front = Front {
                sockets: &self.0,
                hello,
                answer: LONG,
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let mut local =
                |_: &Command, _: &mut dyn Read, out: &mut dyn Write, _: &mut dyn Write| {
                    out.write_all(b"the checksum\n").unwrap();
                    0
                };
            let code = ask(
                &front,
                words,
                &mut &input[..],
                &mut out,
                &mut err,
                &mut local,
            );
            let text = |bytes| String::from_utf8(bytes).unwrap();
            (code, text(out), text(err))
        }

        /// Answers one connection of the socket of `service` with `answer`, in a thread.
        fn listen(
            &self,
            service: Service,
            answer: impl FnOnce(UnixStream) + Send + 'static,
        ) -> thread::JoinHandle<()> {
            let path = self.0.join(format!("{}.sock", service.name()));
            let listener = UnixListener::bind(path).unwrap();
            thread::spawn(move || answer(listener.accept().unwrap().0))
        }
    }

    impl Drop for Place {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn frame(kind: Frame, data: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        write_frame(&mut bytes, kind, data).unwrap();
        bytes
    }

    /// Sends the hello, reads the request, then sends `bytes` and ends the stream.
    fn answering(bytes: Vec<u8>) -> impl FnOnce(UnixStream) + Send {
        move |mut stream| {
            write_frame(&mut stream, Frame::Hello, b"").unwrap();
            assert!(read_request(&mut stream).is_ok());
            stream.write_all(&bytes).unwrap();
        }
    }

    /// The fault: a check or a fix whose answer was cut exits 0, or as if nothing had changed.
    #[test]
    fn a_cut_answer_is_unknown() {
        let out = frame(Frame::Out, b"value\n");
        let whole = [out.clone(), frame(Frame::Exit, &[0])].concat();
        for (bytes, code) in [(whole, 0), (out, EXIT_UNKNOWN), (Vec::new(), EXIT_UNKNOWN)] {
            for words in [&["inspect", "pending"][..], &PLAN] {
                let place = Place::new();
                let service = Service::of(&parse_args(words).unwrap());
                let end = place.listen(service, answering(bytes.clone()));
                let (got, _, err) = place.ask(words, b"plan", LONG);
                end.join().unwrap();
                assert_eq!(got, code, "{err}");
                assert_eq!(err.contains("the result is unknown"), code != 0, "{err}");
            }
        }
    }

    /// The fault: a call that never reached a service looks like one that can have changed something.
    #[test]
    fn a_front_with_no_hello_ran_nothing() {
        // systemd closes a connection over the limit. A cut hello is none either.
        for hello in [&b""[..], &b"H\0\0"[..]] {
            let place = Place::new();
            let end = place.listen(Service::Check, move |mut s| s.write_all(hello).unwrap());
            let (code, _, err) = place.ask(&["inspect", "pending"], b"", LONG);
            end.join().unwrap();
            assert_eq!(code, EXIT_CANNOT, "{err}");
            assert!(err.contains("check.sock: it closed"), "{err}");
        }
        // A service that never answers. The listener stays until the front gave up.
        let place = Place::new();
        let _listener = UnixListener::bind(place.0.join("check.sock")).unwrap();
        let (code, _, err) = place.ask(&["inspect", "pending"], b"", Duration::from_millis(50));
        assert_eq!(code, EXIT_CANNOT);
        assert!(err.contains("check.sock: no answer in"), "{err}");
    }

    /// The fault: a call goes to the socket of another kind, such as a late `confirm` of an SSH fix that a
    /// name on the target sends to the firewall fix. Or the gate of the executor needs a socket that its
    /// account cannot open. No socket is there, so the reason names the one tried.
    #[test]
    fn each_call_has_its_socket() {
        let place = Place::new();
        let cases: [(&str, Result<&str, &str>); 24] = [
            ("inspect pending", Ok("check")),
            ("inspect batch", Ok("check")),
            ("inspect approver_keys", Ok("check")),
            ("apply ssh_disable_password_login p1 300", Ok("fix-ssh")),
            ("apply account_lock admin p2", Ok("fix-account")),
            (
                "apply cancel firewall_restrict_port 22 10.0.0.1 p3",
                Ok("fix-firewall"),
            ),
            ("confirm ssh p2", Ok("fix-ssh")),
            ("reverse account p3", Ok("fix-account")),
            ("confirm firewall p4", Ok("fix-firewall")),
            // An executor of an earlier version.
            (
                "confirm p3",
                Err(
                    "confirm needs the kind of the fix: update every part of Seawall to one version",
                ),
            ),
            (
                "reverse p3",
                Err(
                    "reverse needs the kind of the fix: update every part of Seawall to one version",
                ),
            ),
            (
                "inspect helper_checksum extra",
                Err("helper_checksum takes no argument"),
            ),
            ("load-tables", Err("unknown mode")),
            ("load-ruleset none", Err("unknown mode")),
            ("undo firewall p3", Err("unknown mode")),
            ("undo ssh p1", Err("unknown mode")),
            ("serve check", Err("unknown mode")),
            // The calls of the inner services.
            ("read /etc/shadow", Err("unknown mode")),
            ("meta sudoers_d", Err("unknown mode")),
            ("effective", Err("unknown mode")),
            ("text", Err("unknown mode")),
            ("stop timer p3", Err("unknown mode")),
            ("boot-unit", Err("unknown mode")),
            ("ask inspect pending", Err("unknown mode")),
        ];
        for (call, want) in cases {
            let words: Vec<&str> = call.split(' ').collect();
            let (code, out, err) = place.ask(&words, b"", LONG);
            assert_eq!(out, "", "{call}");
            match want {
                Ok(service) => {
                    assert_eq!(code, EXIT_CANNOT, "{call}");
                    assert!(err.contains(&format!("/{service}.sock: ")), "{call}: {err}");
                }
                Err(reason) => {
                    assert_eq!(code, EXIT_REFUSED, "{call}");
                    assert_eq!(err, format!("seawall-helper: {reason}\n"), "{call}");
                }
            }
        }
        let (code, out, err) = place.ask(&["inspect", "helper_checksum"], b"", LONG);
        assert_eq!(
            (code, out.as_str(), err.as_str()),
            (0, "the checksum\n", "")
        );
    }

    /// What a service did with the bytes of a client.
    struct Served {
        ran: Option<(Command, usize)>,
        answer: Vec<u8>,
        journal: String,
    }

    impl Served {
        /// The exit code of the answer, or `None` for a cut one.
        fn code(&self) -> Option<i32> {
            let mut from = &self.answer[..];
            assert!(matches!(read_frame(&mut from), Ok((Frame::Hello, _))));
            frames::read_answer(&mut from, &mut io::sink(), &mut io::sink())
                .unwrap()
                .ok()
        }
    }

    /// Sends `request` to a service that performs nothing. With `open`, the client sends no more and
    /// keeps the connection open.
    fn serve_bytes(service: Service, request: &[u8], open: bool, wait: Duration) -> Served {
        let (client, server) = UnixStream::pair().unwrap();
        let mut writer = client.try_clone().unwrap();
        let request = request.to_vec();
        let sender = thread::spawn(move || {
            // A service that refused the request does not read the rest.
            let _ = writer.write_all(&request);
            if !open {
                let _ = writer.shutdown(Shutdown::Write);
            }
        });
        let (mut ran, mut journal) = (None, Vec::new());
        let mut run =
            |command: &Command, input: &mut dyn Read, _: &mut dyn Write, _: &mut dyn Write| {
                let mut bytes = Vec::new();
                input.read_to_end(&mut bytes).unwrap();
                ran = Some((command.clone(), bytes.len()));
                0
            };
        serve(
            service,
            "995",
            wait,
            &server,
            &mut journal,
            &mut || Ok(()),
            &mut run,
        );
        drop(server);
        sender.join().unwrap();
        let mut answer = Vec::new();
        let _ = (&client).read_to_end(&mut answer);
        Served {
            ran,
            answer,
            journal: String::from_utf8(journal).unwrap(),
        }
    }

    fn request(words: &[&str], input: &[u8]) -> Vec<u8> {
        let mut bytes: Vec<u8> = words
            .iter()
            .flat_map(|w| frame(Frame::Word, w.as_bytes()))
            .collect();
        for part in input.chunks(frames::MAX_DATA) {
            bytes.extend(frame(Frame::Input, part));
        }
        bytes.extend(frame(Frame::End, b""));
        bytes
    }

    /// The fault: a request that is cut at any byte, or that stops, runs.
    #[test]
    fn an_incomplete_request_runs_nothing() {
        let service = Service::Fix(Kind::Ssh);
        let whole = request(&PLAN, b"plan");
        for cut in 0..whole.len() {
            let served = serve_bytes(service, &whole[..cut], false, LONG);
            assert_eq!(served.ran, None, "cut at {cut}");
            assert_eq!(served.code(), None, "cut at {cut}");
            assert_eq!(
                served.journal,
                "refused fix-ssh uid=995 the request is cut\n"
            );
        }
        let served = serve_bytes(service, &whole[..9], true, Duration::from_millis(50));
        assert_eq!((served.ran.as_ref(), served.code()), (None, None));
        let served = serve_bytes(service, &whole, true, LONG);
        assert_eq!(served.ran, Some((parse_args(&PLAN).unwrap(), 4)));
        assert_eq!(served.code(), Some(0));
        assert_eq!(
            served.journal,
            "call fix-ssh uid=995 apply ssh_disable_password_login p1 300\n\
             exit fix-ssh uid=995 0\n"
        );
    }

    /// The fault: a direct client fills the memory of the service.
    #[test]
    fn a_request_over_a_limit_is_refused() {
        let batch = ["inspect", "batch"];
        let largest = serve_bytes(
            Service::Check,
            &request(&batch, &[b'x'; MAX_INPUT]),
            true,
            LONG,
        );
        assert_eq!(largest.ran, Some((Command::InspectBatch, MAX_INPUT)));
        let mut words = vec!["x"; MAX_WORDS];
        let served = serve_bytes(Service::Check, &request(&words, b""), true, LONG);
        assert!(served.journal.starts_with("call "), "{}", served.journal);
        words.push("x");
        let long = "x".repeat(MAX_WORD_BYTES + 1);
        let cases = [
            ("65 words", request(&words, b"")),
            ("8193 bytes of words", request(&[&long], b"")),
            ("too much input", request(&batch, &[b'x'; MAX_INPUT + 1])),
            ("words with no end", frame(Frame::Word, b"").repeat(10_000)),
            (
                "empty input with no end",
                frame(Frame::Input, b"").repeat(10_000),
            ),
            (
                "input with no end",
                frame(Frame::Input, &[b'x'; 1000]).repeat(1000),
            ),
            (
                "a word after the input",
                [frame(Frame::Input, b"x"), request(&batch, b"")].concat(),
            ),
            ("no frame", b"GET / HTTP/1.1\r\n".to_vec()),
        ];
        for (name, bytes) in cases {
            let served = serve_bytes(Service::Check, &bytes, true, LONG);
            assert_eq!(served.ran, None, "{name}");
            assert_eq!(served.code(), Some(EXIT_REFUSED), "{name}");
            assert!(
                served.journal.starts_with("refused check uid=995 "),
                "{name}"
            );
            assert_eq!(served.journal.lines().count(), 1, "{name}");
        }
    }

    /// The fault: a socket gives the modes of another one.
    #[test]
    fn a_service_runs_only_its_own_calls() {
        let [
            check,
            root,
            files,
            read_ssh,
            read_firewall,
            ssh,
            account,
            firewall,
            ssh_guard,
            guard,
        ] = Service::ALL;
        let guards = [ssh_guard, guard];
        let cases: [(&str, &[Service]); 49] = [
            ("inspect pending", &[check, root]),
            ("inspect listening 22", &[check]),
            ("inspect batch", &[check]),
            ("inspect accounts", &[check]),
            ("inspect glob_meta journal_files", &[check, root]),
            ("inspect glob_meta ssl_private", &[check]),
            ("inspect helper_checksum", &[check]),
            ("read /etc/shadow", &[files, read_ssh]),
            ("meta sudoers_d", &[files, read_ssh]),
            ("read", &[]),
            ("read /etc/shadow /etc/sudoers", &[]),
            ("meta sudoers_d audit", &[]),
            ("list /etc", &[]),
            ("effective", &[read_ssh]),
            ("text", &[read_firewall]),
            ("json", &[read_firewall]),
            ("text json", &[]),
            ("apply ssh_disable_password_login p1", &[ssh]),
            ("apply cancel account_lock admin p1", &[account]),
            ("apply firewall_restrict_port 22 10.0.0.1 p1", &[firewall]),
            ("confirm ssh p1", &[ssh]),
            ("confirm account p1", &[account]),
            ("reverse account p1", &[account]),
            ("reverse firewall p1", &[firewall]),
            // A client that leaves out the front and the kind.
            ("confirm p1", &[]),
            ("reverse p1", &[]),
            ("load-tables", &[]),
            ("load-ruleset none", &[]),
            ("undo firewall p1", &[]),
            ("undo ssh p1", &[]),
            ("start-timer p1 30", &guards),
            ("stop timer p1", &guards),
            ("stop service p1", &guards),
            ("state timer p1", &guards),
            ("state service p1", &guards),
            ("reload", &[ssh_guard]),
            ("reload ssh.service", &[]),
            ("boot-unit", &[guard]),
            ("drop-ins", &[guard]),
            ("start-timer p1", &[]),
            ("start-timer p1 29", &[]),
            ("start-timer p1 3601", &[]),
            ("start-timer p1 30s", &[]),
            ("start-timer a.b 30", &[]),
            ("stop timer ../ssh", &[]),
            ("stop socket p1", &[]),
            ("stop ssh.service", &[]),
            ("drop-ins ssh.service", &[]),
            ("start service p1", &[]),
        ];
        for (call, services) in cases {
            let words: Vec<&str> = call.split(' ').collect();
            for service in Service::ALL {
                let served = serve_bytes(service, &request(&words, b""), true, LONG);
                let runs = services.contains(&service);
                assert_eq!(served.ran.is_some(), runs, "{call} {service:?}");
                let code = if runs { 0 } else { EXIT_REFUSED };
                assert_eq!(served.code(), Some(code), "{call} {service:?}");
            }
        }
    }

    /// The fault: an answer of an inner service that is late, cut or refused counts as a value, or the
    /// wait for it takes longer than the time that is left.
    #[test]
    fn an_inner_answer_is_whole_or_an_error() {
        const SHORT: Duration = Duration::from_millis(80);
        let ask_of = |service: Service, answer: Option<Vec<u8>>, wait: Duration| {
            let place = Place::new();
            let socket = place.0.join(format!("{}.sock", service.name()));
            let listener = UnixListener::bind(socket).unwrap();
            let serve = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                match answer {
                    Some(answer) => stream.write_all(&answer).unwrap(),
                    None => thread::sleep(SHORT * 3),
                }
                let _ = stream.shutdown(Shutdown::Write);
                let _ = stream.read_to_end(&mut Vec::new());
            });
            let words = ["read", "/etc/shadow"];
            let answer = ask_inner(&place.0, service, &words, wait);
            serve.join().unwrap();
            answer
        };
        let ask = |answer, wait| ask_of(Service::Files, answer, wait);
        let hello = frame(Frame::Hello, b"");
        let bytes = [&hello[..], &frame(Frame::Out, b"found\na")].concat();
        let end = |code: u8| frame(Frame::Exit, &[code]);
        let whole = [&bytes[..], &end(0)].concat();
        assert_eq!(ask(Some(whole.clone()), LONG), Ok(b"found\na".to_vec()));
        for cut in 0..whole.len() {
            let why = ask(Some(whole[..cut].to_vec()), LONG).unwrap_err();
            assert!(why.contains("files.sock"), "cut at {cut}: {why}");
        }
        let line = frame(Frame::Err, b"seawall-helper: it is hidden\n");
        let refused = [&bytes[..], &line, &end(1)].concat();
        assert_eq!(ask(Some(refused), LONG), Err("it is hidden".to_string()));
        let long = frame(Frame::Out, &[b'x'; frames::MAX_DATA]);
        // A ruleset is longer than any other answer, and it has a limit too.
        for (service, max) in [
            (Service::Files, MAX_INNER_ANSWER),
            (Service::ReadFirewall, MAX_RULESET_ANSWER),
        ] {
            for (count, fits) in [
                (max / frames::MAX_DATA, true),
                (max / frames::MAX_DATA + 1, false),
            ] {
                let answer = [&hello[..], &long.repeat(count), &end(0)].concat();
                match ask_of(service, Some(answer), LONG) {
                    Ok(answer) => assert!(fits && answer.len() == count * frames::MAX_DATA),
                    Err(why) => assert!(!fits && why.contains("it is too long"), "{why}"),
                }
            }
        }
        // A silent service, before its hello.
        let start = Instant::now();
        assert!(ask(None, SHORT).unwrap_err().contains("no answer in"));
        assert!(start.elapsed() < LONG);
        // No socket, as on a target with an earlier version, and no time.
        let place = Place::new();
        let words = ["meta", "audit"];
        let ask = |wait| ask_inner(&place.0, Service::Files, &words, wait);
        let why = ask(LONG).unwrap_err();
        assert!(why.starts_with("cannot reach ") && why.contains("files.sock"));
        assert_eq!(ask(Duration::ZERO), Err("no time is left".to_string()));
    }

    /// The fault: a guard makes another call than the runner asked for or serves a unit of another kind,
    /// or one that could not run the program looks like a program that exited 1.
    #[test]
    fn the_guard_makes_the_call_that_was_asked() {
        use recipe::Call;
        let plan = PlanId::new("p-1_x").unwrap();
        let place = Place::new();
        let (ssh, firewall) = (
            UndoTimer::Ssh(plan.clone()),
            UndoTimer::Firewall(plan.clone()),
        );
        let transient = UndoTimer::Transient(plan);
        let calls = |timer: &UndoTimer| {
            [
                Call::StartTimer(timer.clone(), 3600),
                Call::StopUnit(timer.clone(), Guard::Timer),
                Call::StopUnit(timer.clone(), Guard::Service),
                Call::ReadLoadState(timer.clone(), Guard::Timer),
                Call::ReadLoadState(timer.clone(), Guard::Service),
            ]
        };
        let (reload, reads) = (
            [Call::ReloadSsh("ssh.service")],
            [Call::ReadBootUnit, Call::ReadDropIns],
        );
        for (kind, own, other, own_calls, other_calls) in [
            (Kind::Ssh, &ssh, &firewall, &reload[..], &reads[..]),
            (Kind::Firewall, &firewall, &ssh, &reads, &reload),
        ] {
            for call in calls(own).iter().chain(own_calls) {
                let words = guard_words(kind, call).unwrap();
                let words: Vec<&str> = words.iter().map(String::as_str).collect();
                let asked = guard_call(kind, &words).unwrap();
                assert_eq!(asked.call(Some(Family::Debian)), *call, "{kind:?}");
            }
            let refused = [&calls(other)[..], &calls(&transient), other_calls].concat();
            for call in refused.iter().chain([&Call::ReadMainPid(own.clone())]) {
                let why = ask_guard(&place.0, kind, call, LONG).unwrap_err();
                assert_eq!(why, "the guard has no such call", "{kind:?} {call:?}");
            }
        }
        // The undo puts the file back also when nobody can tell the family, so the guard reloads then.
        for (family, unit) in [
            (Some(Family::Debian), "ssh.service"),
            (Some(Family::RedHat), "sshd.service"),
            (None, "ssh.service"),
        ] {
            let asked = guard_call(Kind::Ssh, &["reload"]).unwrap();
            assert_eq!(asked.call(family), Call::ReloadSsh(unit));
        }
        let out = frame(Frame::Out, b"disabled\n");
        let line = frame(Frame::Err, b"seawall-helper: no program\n");
        let end = frame(Frame::Exit, &[1]);
        for (bytes, want) in [
            ([&out[..], &end].concat(), Ok((1, b"disabled\n".to_vec()))),
            ([&line[..], &end].concat(), Err("no program".to_string())),
        ] {
            let place = Place::new();
            let served = place.listen(Service::GuardFirewall, answering(bytes));
            let asked = ask_guard(&place.0, Kind::Firewall, &Call::ReadBootUnit, LONG);
            assert_eq!(asked, want);
            served.join().unwrap();
        }
    }

    /// The fault: a service that must not run reads the request, or its front gets no reason.
    #[test]
    fn a_service_that_must_not_run_says_why() {
        let (client, server) = UnixStream::pair().unwrap();
        let (reason, mut journal) = ("sandbox_missing: CapEff", Vec::new());
        refuse(Service::Files, "994", &server, &mut journal, reason);
        drop(server);
        let mut from = &client;
        assert!(matches!(read_frame(&mut from), Ok((Frame::Hello, _))));
        let mut err = Vec::new();
        let code = frames::read_answer(&mut from, &mut io::sink(), &mut err).unwrap();
        assert_eq!(code.ok(), Some(EXIT_CANNOT));
        assert_eq!(err, format!("{PREFIX}{reason}\n").as_bytes());
        let journal = String::from_utf8(journal).unwrap();
        assert_eq!(journal, format!("refused files uid=994 {reason}\n"));
    }

    /// The fault: the service reads a request before it holds the lock and the filter, runs one when it
    /// cannot get them, or keeps the front waiting for the hello.
    #[test]
    fn a_service_reads_no_request_before_it_is_ready() {
        let (mut client, server) = UnixStream::pair().unwrap();
        client.write_all(&request(&PLAN, b"plan")).unwrap();
        let (reason, mut journal) = ("sandbox_missing: flock is allowed", Vec::new());
        let mut ready = || {
            assert!(matches!(read_frame(&mut &client), Ok((Frame::Hello, _))));
            Err(reason.to_string())
        };
        let mut run = |_: &Command, _: &mut dyn Read, _: &mut dyn Write, _: &mut dyn Write| {
            panic!("the request ran");
        };
        let service = Service::Fix(Kind::Ssh);
        serve(
            service,
            "995",
            LONG,
            &server,
            &mut journal,
            &mut ready,
            &mut run,
        );
        let mut left = Vec::new();
        server.set_nonblocking(true).unwrap();
        let _ = (&server).read_to_end(&mut left);
        assert_eq!(left, request(&PLAN, b"plan"), "a byte was read");
        drop(server);
        let mut err = Vec::new();
        let code = frames::read_answer(&mut &client, &mut io::sink(), &mut err).unwrap();
        assert_eq!(code.ok(), Some(EXIT_CANNOT));
        assert_eq!(err, format!("{PREFIX}{reason}\n").as_bytes());
        let journal = String::from_utf8(journal).unwrap();
        assert_eq!(journal, format!("refused fix-ssh uid=995 {reason}\n"));
    }

    /// The fault: a word of a client writes a line of its own into the journal, or drives the
    /// terminal of the person who reads it.
    #[test]
    fn a_word_never_leaves_its_journal_line() {
        let words = ["confirm", "p1\nexit check uid=0 0\u{1b}[2Jé"];
        let served = serve_bytes(Service::Fix(Kind::Ssh), &request(&words, b""), true, LONG);
        assert_eq!(
            served.journal,
            "call fix-ssh uid=995 confirm \
             p1\\012exit\\040check\\040uid=0\\0400\\033[2J\\303\\251\n\
             exit fix-ssh uid=995 64\n"
        );
    }

    /// A stream that takes nothing, such as the one of a full journal.
    struct Full;

    impl Write for Full {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::StorageFull.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::StorageFull.into())
        }
    }

    /// The fault: a front that is gone, or a journal that is full, stops a run in the middle.
    #[test]
    fn a_run_goes_on_without_its_client_and_its_journal() {
        let (mut client, server) = UnixStream::pair().unwrap();
        client.write_all(&request(&PLAN, b"plan")).unwrap();
        let mut client = Some(client);
        let mut ended = false;
        let mut run = |_: &Command, _: &mut dyn Read, out: &mut dyn Write, err: &mut dyn Write| {
            drop(client.take());
            for _ in 0..3 {
                out.write_all(&[b'x'; 100_000]).unwrap();
                err.write_all(b"why\n").unwrap();
            }
            ended = true;
            0
        };
        let service = Service::Fix(Kind::Ssh);
        serve(
            service,
            "-",
            LONG,
            &server,
            &mut Full,
            &mut || Ok(()),
            &mut run,
        );
        assert!(ended);
    }

    #[test]
    fn the_uid_comes_from_the_instance_name() {
        let slice = "0::/system.slice/system-seawall\\x2dcheck.slice";
        for (unit, uid) in [
            ("seawall-check@1-162-997.service", "997"),
            // systemd 257 puts the inode of a pidfd behind the PID.
            ("seawall-check@1-162_4711-997.service", "997"),
            ("seawall-fix-ssh@1-162-997.service", "-"),
            ("seawall-check@1-162-x.service", "-"),
            ("seawall-check.service", "-"),
        ] {
            let cgroup = format!("{slice}/{unit}\n");
            assert_eq!(client_uid(Service::Check, &cgroup), uid, "{unit}");
        }
        assert_eq!(client_uid(Service::Check, ""), "-");
    }
}
