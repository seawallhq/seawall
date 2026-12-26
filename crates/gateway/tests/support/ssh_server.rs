//! The test SSH server on `127.0.0.1` that the integration tests in `gateway_tests.rs` and
//! `ssh_tests.rs`, the unit tests of `src/main.rs`, `src/health.rs` and `src/read.rs`, and the unit
//! tests of `src/connect.rs` of `crates/range-test` share. It never touches a real server or a key
//! of the user.
//!
//! It plays a target by default. With another user and a script for a command, it plays a server
//! that streams its output, such as a probe.
//!
//! Each crate that includes this file uses only part of it, so dead code is allowed here.

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use protocol::batch::{self, EntryStatus};
use protocol::sums::{Arch, HelperSums};
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, ChannelOpenFailure, ChannelWriteHalf, Disconnect, Preferred, kex};
use tokio::sync::oneshot;

/// What the test SSH server answers to a command.
#[derive(Clone)]
pub struct Reply {
    pub exit: u32,
    pub stdout: String,
    pub stderr: String,
}

impl Reply {
    pub fn checksum(sum: &str) -> Reply {
        Reply::value(sum)
    }

    /// Exit 0 with this value on one line.
    pub fn value(value: &str) -> Reply {
        Reply {
            exit: 0,
            stdout: format!("{value}\n"),
            stderr: String::new(),
        }
    }
}

/// One step of the script of a command. A script without `Exit` sends no exit status, and one
/// without `Close` leaves the channel open.
#[derive(Clone)]
pub enum Step {
    /// Sends these bytes on stdout, never in one packet with those of another step.
    Out(Vec<u8>),
    /// Sends these bytes on stderr.
    Err(Vec<u8>),
    /// Sends these bytes on stdout again and again, until the channel or the session ends.
    Flood(Vec<u8>),
    /// Waits for the first whole line of the input.
    WaitLine,
    /// Waits until the input has this many bytes.
    WaitInput(usize),
    Pause(Duration),
    /// Waits for [`SshServer::release_command`]. The test calls `hold_command` first.
    WaitRelease,
    Exit(u32),
    Close,
    /// Ends the whole session.
    Disconnect,
}

/// The replies of the test SSH server: one for each command it knows, and a default for every
/// other command.
#[derive(Clone)]
pub struct Replies {
    pub by_command: HashMap<String, Reply>,
    pub default: Reply,
}

/// The current line of one architecture in `helper/SHA256SUMS` of this repository, as 64
/// lower-case hex digits.
pub fn helper_checksum_of(arch: Arch) -> String {
    let sums = HelperSums::parse(
        include_str!("../../../../helper/SHA256SUMS"),
        include_str!("../../../../helper/SHA256SUMS.previous"),
    )
    .unwrap();
    sums.current[&arch]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The `x86_64` line of `helper/SHA256SUMS`: the architecture of the range, which the test
/// server answers with.
pub fn helper_checksum() -> String {
    helper_checksum_of(Arch::X86_64)
}

pub fn random_key() -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
}

/// The per-connection handler of the test SSH server. It accepts only one user, `seawall-read` by
/// default, with the test's read key.
#[derive(Clone)]
pub struct TestHandler {
    read_key: PublicKey,
    user: Arc<Mutex<String>>,
    replies: Arc<Mutex<Replies>>,
    commands: Arc<Mutex<Vec<String>>>,
    /// The channels whose end of input came.
    eofs: Arc<AtomicUsize>,
    /// When set, a command gets its reply only after the end of its input, as a helper mode that
    /// reads its standard input to the end does.
    after_eof: Arc<AtomicBool>,
    /// The replies that wait for the end of input, by channel.
    waiting: Arc<Mutex<HashMap<ChannelId, Reply>>>,
    /// The standard input of each command, in the order of the commands.
    inputs: Arc<Mutex<Vec<Vec<u8>>>>,
    /// The index in `inputs` of each channel's command.
    input_of: Arc<Mutex<HashMap<ChannelId, usize>>>,
    /// The channels of an `inspect batch` that the server answers itself, after the end of
    /// input.
    batches: Arc<Mutex<HashSet<ChannelId>>>,
    /// When set, a batch sends this many entries and the start of the next header, then keeps
    /// the channel open with no exit status.
    stall_after: Arc<Mutex<Option<usize>>>,
    /// How many stalled batches the client has the entries of.
    arrived: Arc<AtomicUsize>,
    /// When set, a batch sends this many entries and the start of the next header, then ends
    /// its output and closes the channel with no exit status, as a lost session does.
    close_after: Arc<Mutex<Option<usize>>>,
    /// The commands that get no reply. Their channel stays open with no exit status.
    stalled: Arc<Mutex<HashSet<String>>>,
    /// When set, the server neither accepts nor refuses a sign-in.
    hold_sign_ins: Arc<AtomicBool>,
    /// The sign-ins that the server holds.
    sign_ins_held: Arc<AtomicUsize>,
    /// When set, the server neither accepts nor refuses a channel open.
    hold_opens: Arc<AtomicBool>,
    /// The channel opens that the server holds, kept so that none is refused on drop.
    held: Arc<Mutex<Vec<ChannelOpenHandle>>>,
    /// The commands whose reply waits until the test releases them.
    holding: Arc<Mutex<HashSet<String>>>,
    /// The commands that run a script in place of a reply.
    scripts: Arc<Mutex<HashMap<String, Vec<Step>>>>,
    /// The commands that stop the server's side of the connection for ever.
    frozen: Arc<Mutex<HashSet<String>>>,
    /// The commands that the server refuses to start.
    refused: Arc<Mutex<HashSet<String>>>,
    /// When set, the server refuses each channel open.
    refuse_opens: Arc<AtomicBool>,
    /// The channels that the client closed.
    client_closes: Arc<AtomicUsize>,
    /// The channels of this connection that the client closed.
    closed: Arc<Mutex<HashSet<ChannelId>>>,
    /// The writing half of each open channel, for the scripts.
    writers: Arc<Mutex<HashMap<ChannelId, ChannelWriteHalf<Msg>>>>,
}

/// How often a held reply or a script looks whether what it waits for has come.
const HOLD_POLL: Duration = Duration::from_millis(10);

/// The command of a batch, which the server answers from its single replies.
pub const BATCH_COMMAND: &str = "inspect batch";

/// The entry of a batch for the single reply of a line. Exit 0 gives status 0 and the stdout
/// without its last line feed, and any other exit gives that status and the stderr's first line.
fn batch_entry(index: usize, reply: &Reply) -> Vec<u8> {
    let (status, bytes) = match reply.exit {
        0 => (
            EntryStatus::Ok,
            reply.stdout.strip_suffix('\n').unwrap_or(&reply.stdout),
        ),
        64 => (
            EntryStatus::Refused,
            reply.stderr.lines().next().unwrap_or(""),
        ),
        _ => (
            EntryStatus::Cannot,
            reply.stderr.lines().next().unwrap_or(""),
        ),
    };
    let mut entry = batch::header(index, status, bytes.len()).into_bytes();
    entry.extend_from_slice(bytes.as_bytes());
    entry.push(b'\n');
    entry
}

/// Sends the reply on the channel and closes it.
fn send_reply(channel: ChannelId, reply: Reply, session: &mut Session) -> Result<(), russh::Error> {
    if !reply.stdout.is_empty() {
        session.data(channel, reply.stdout.into_bytes())?;
    }
    if !reply.stderr.is_empty() {
        session.extended_data(channel, 1, reply.stderr.into_bytes())?;
    }
    session.exit_status_request(channel, reply.exit)?;
    session.eof(channel)?;
    session.close(channel)?;
    Ok(())
}

impl server::Handler for TestHandler {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if self.hold_sign_ins.load(Ordering::SeqCst) {
            self.sign_ins_held.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
        }
        if user == *self.user.lock().unwrap()
            && key.public_key.key_data() == self.read_key.key_data()
        {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.hold_opens.load(Ordering::SeqCst) {
            self.held.lock().unwrap().push(reply);
        } else if self.refuse_opens.load(Ordering::SeqCst) {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
        } else {
            let (_, writer) = channel.split();
            self.writers.lock().unwrap().insert(writer.id(), writer);
            reply.accept().await;
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).into_owned();
        let reply = {
            let replies = self.replies.lock().unwrap();
            replies
                .by_command
                .get(&command)
                .unwrap_or(&replies.default)
                .clone()
        };
        let batch = command == BATCH_COMMAND
            && !self
                .replies
                .lock()
                .unwrap()
                .by_command
                .contains_key(&command);
        let stalled = self.stalled.lock().unwrap().contains(&command);
        let held = !batch && self.holding.lock().unwrap().contains(&command);
        self.commands.lock().unwrap().push(command.clone());
        {
            let mut inputs = self.inputs.lock().unwrap();
            self.input_of.lock().unwrap().insert(channel, inputs.len());
            inputs.push(Vec::new());
        }
        if self.frozen.lock().unwrap().contains(&command) {
            // The session waits for this handler, so it answers nothing more.
            std::future::pending::<()>().await;
        }
        if self.refused.lock().unwrap().contains(&command) {
            return session.channel_failure(channel);
        }
        session.channel_success(channel)?;
        let script = self.scripts.lock().unwrap().get(&command).cloned();
        if let Some(steps) = script {
            let writer = self.writers.lock().unwrap().remove(&channel);
            let writer = writer.expect("the first command of an open channel");
            let (handler, handle) = (self.clone(), session.handle());
            tokio::spawn(async move {
                handler.run_script(&command, steps, writer, handle).await;
            });
            return Ok(());
        }
        if stalled {
            return Ok(());
        }
        if held {
            let (holding, handle) = (Arc::clone(&self.holding), session.handle());
            tokio::spawn(async move {
                while holding.lock().unwrap().contains(&command) {
                    tokio::time::sleep(HOLD_POLL).await;
                }
                let Reply {
                    exit,
                    stdout,
                    stderr,
                } = reply;
                if !stdout.is_empty() {
                    let _ = handle.data(channel, stdout.into_bytes()).await;
                }
                if !stderr.is_empty() {
                    let _ = handle.extended_data(channel, 1, stderr.into_bytes()).await;
                }
                let _ = handle.exit_status_request(channel, exit).await;
                let _ = handle.eof(channel).await;
                let _ = handle.close(channel).await;
            });
            return Ok(());
        }
        if batch {
            self.batches.lock().unwrap().insert(channel);
            return Ok(());
        }
        if self.after_eof.load(Ordering::SeqCst) {
            self.waiting.lock().unwrap().insert(channel, reply);
            return Ok(());
        }
        send_reply(channel, reply, session)
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.eofs.fetch_add(1, Ordering::SeqCst);
        if self.batches.lock().unwrap().remove(&channel) {
            if self.holding.lock().unwrap().contains(BATCH_COMMAND) {
                // The entries come from the replies at the release, not at the end of input.
                let (handler, handle) = (self.clone(), session.handle());
                tokio::spawn(async move {
                    while handler.holding.lock().unwrap().contains(BATCH_COMMAND) {
                        tokio::time::sleep(HOLD_POLL).await;
                    }
                    let stdout = handler.batch_entries(channel).concat();
                    if !stdout.is_empty() {
                        let _ = handle.data(channel, stdout).await;
                    }
                    let _ = handle.exit_status_request(channel, 0).await;
                    let _ = handle.eof(channel).await;
                    let _ = handle.close(channel).await;
                });
                return Ok(());
            }
            return self.answer_batch(channel, session);
        }
        let waiting = self.waiting.lock().unwrap().remove(&channel);
        match waiting {
            Some(reply) => send_reply(channel, reply, session),
            None => Ok(()),
        }
    }

    /// It runs only for a channel that the client closed first.
    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.writers.lock().unwrap().remove(&channel);
        self.closed.lock().unwrap().insert(channel);
        self.client_closes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let index = self.input_of.lock().unwrap().get(&channel).copied();
        if let Some(index) = index {
            self.inputs.lock().unwrap()[index].extend_from_slice(data);
        }
        Ok(())
    }
}

impl TestHandler {
    /// Runs the steps of a script in order. An error means that the channel or the session has
    /// ended, and the later steps then change nothing.
    async fn run_script(
        &self,
        command: &str,
        steps: Vec<Step>,
        writer: ChannelWriteHalf<Msg>,
        session: server::Handle,
    ) {
        let index = self.input_of.lock().unwrap()[&writer.id()];
        let input = |ready: &dyn Fn(&[u8]) -> bool| ready(&self.inputs.lock().unwrap()[index]);
        for step in steps {
            match step {
                Step::Out(bytes) => {
                    let _ = writer.data(&bytes[..]).await;
                }
                Step::Err(bytes) => {
                    let _ = writer.extended_data(1, &bytes[..]).await;
                }
                Step::Flood(bytes) => {
                    // A write to a closed channel is no error while the session goes on.
                    while !self.closed.lock().unwrap().contains(&writer.id())
                        && writer.data(&bytes[..]).await.is_ok()
                    {}
                }
                Step::WaitLine => {
                    while !input(&|bytes| bytes.contains(&b'\n')) {
                        tokio::time::sleep(HOLD_POLL).await;
                    }
                }
                Step::WaitInput(length) => {
                    while !input(&|bytes| bytes.len() >= length) {
                        tokio::time::sleep(HOLD_POLL).await;
                    }
                }
                Step::Pause(time) => tokio::time::sleep(time).await,
                Step::WaitRelease => {
                    while self.holding.lock().unwrap().contains(command) {
                        tokio::time::sleep(HOLD_POLL).await;
                    }
                }
                Step::Exit(status) => {
                    let _ = writer.exit_status(status).await;
                }
                Step::Close => {
                    let _ = writer.close().await;
                }
                Step::Disconnect => {
                    let reason = Disconnect::ByApplication;
                    let _ = session
                        .disconnect(reason, String::new(), String::new())
                        .await;
                }
            }
        }
    }

    /// The entries of a batch from its input: one entry per line, from the single reply to
    /// `inspect <line>`, or the default.
    fn batch_entries(&self, channel: ChannelId) -> Vec<Vec<u8>> {
        let index = self.input_of.lock().unwrap()[&channel];
        let input = self.inputs.lock().unwrap()[index].clone();
        let text = String::from_utf8_lossy(&input).into_owned();
        let replies = self.replies.lock().unwrap();
        text.lines()
            .enumerate()
            .map(|(i, line)| {
                let reply = replies
                    .by_command
                    .get(&format!("inspect {line}"))
                    .unwrap_or(&replies.default);
                batch_entry(i + 1, reply)
            })
            .collect()
    }

    /// Answers a batch from its input: one entry per line, from the single reply to
    /// `inspect <line>`, or the default.
    fn answer_batch(&self, channel: ChannelId, session: &mut Session) -> Result<(), russh::Error> {
        let entries = self.batch_entries(channel);
        let stall = *self.stall_after.lock().unwrap();
        let close = *self.close_after.lock().unwrap();
        if let Some(n) = stall.or(close) {
            let mut sent: Vec<u8> = entries.into_iter().take(n).flatten().collect();
            sent.extend_from_slice(b"#seawall");
            session.data(channel, sent)?;
            if stall.is_none() {
                session.eof(channel)?;
                session.close(channel)?;
                return Ok(());
            }
            // The client answers a ping only after it handled the data that came before.
            let (reply, replied) = oneshot::channel();
            session.send_ping(reply)?;
            let arrived = Arc::clone(&self.arrived);
            tokio::spawn(async move {
                if replied.await.is_ok() {
                    arrived.fetch_add(1, Ordering::SeqCst);
                }
            });
            return Ok(());
        }
        let stdout: Vec<u8> = entries.into_iter().flatten().collect();
        if !stdout.is_empty() {
            session.data(channel, stdout)?;
        }
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

/// A test SSH server on `127.0.0.1` in a thread of the test, with its own `tokio` runtime and a
/// random Ed25519 host key. It counts connections and keeps the commands it ran. Its replies
/// sit behind a shared lock, so a test can change one while the server runs.
pub struct SshServer {
    pub port: u16,
    pub host_key: PublicKey,
    connections: Arc<AtomicUsize>,
    commands: Arc<Mutex<Vec<String>>>,
    replies: Arc<Mutex<Replies>>,
    eofs: Arc<AtomicUsize>,
    after_eof: Arc<AtomicBool>,
    inputs: Arc<Mutex<Vec<Vec<u8>>>>,
    stall_after: Arc<Mutex<Option<usize>>>,
    arrived: Arc<AtomicUsize>,
    close_after: Arc<Mutex<Option<usize>>>,
    stalled: Arc<Mutex<HashSet<String>>>,
    hold_sign_ins: Arc<AtomicBool>,
    sign_ins_held: Arc<AtomicUsize>,
    hold_opens: Arc<AtomicBool>,
    held: Arc<Mutex<Vec<ChannelOpenHandle>>>,
    holding: Arc<Mutex<HashSet<String>>>,
    user: Arc<Mutex<String>>,
    scripts: Arc<Mutex<HashMap<String, Vec<Step>>>>,
    frozen: Arc<Mutex<HashSet<String>>>,
    refused: Arc<Mutex<HashSet<String>>>,
    refuse_opens: Arc<AtomicBool>,
    client_closes: Arc<AtomicUsize>,
    /// The sessions that ended after their handshake.
    session_ends: Arc<AtomicUsize>,
    /// How many of the next connections the server resets, or `usize::MAX` for all of them.
    resets: Arc<AtomicUsize>,
}

impl SshServer {
    /// A server that gives `reply` to every command.
    pub fn start(read_key: &PrivateKey, reply: Reply) -> SshServer {
        SshServer::start_with(
            read_key,
            Replies {
                by_command: HashMap::new(),
                default: reply,
            },
        )
    }

    pub fn start_with(read_key: &PrivateKey, replies: Replies) -> SshServer {
        SshServer::start_with_kex(read_key, replies, Preferred::DEFAULT.kex.to_vec())
    }

    /// A server that offers only these key exchanges.
    pub fn start_with_kex(
        read_key: &PrivateKey,
        replies: Replies,
        kex: Vec<kex::Name>,
    ) -> SshServer {
        let host = random_key();
        let host_key = host.public_key().clone();
        let config = Arc::new(server::Config {
            keys: vec![host],
            preferred: Preferred {
                kex: kex.into(),
                ..Preferred::DEFAULT
            },
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::ZERO),
            inactivity_timeout: Some(Duration::from_secs(30)),
            ..Default::default()
        });
        let connections = Arc::new(AtomicUsize::new(0));
        let commands = Arc::new(Mutex::new(Vec::new()));
        let replies = Arc::new(Mutex::new(replies));
        let eofs = Arc::new(AtomicUsize::new(0));
        let after_eof = Arc::new(AtomicBool::new(false));
        let inputs = Arc::new(Mutex::new(Vec::new()));
        let stall_after = Arc::new(Mutex::new(None));
        let arrived = Arc::new(AtomicUsize::new(0));
        let close_after = Arc::new(Mutex::new(None));
        let stalled = Arc::new(Mutex::new(HashSet::new()));
        let hold_sign_ins = Arc::new(AtomicBool::new(false));
        let sign_ins_held = Arc::new(AtomicUsize::new(0));
        let hold_opens = Arc::new(AtomicBool::new(false));
        let held = Arc::new(Mutex::new(Vec::new()));
        let holding = Arc::new(Mutex::new(HashSet::new()));
        let user = Arc::new(Mutex::new("seawall-read".to_string()));
        let scripts = Arc::new(Mutex::new(HashMap::new()));
        let frozen = Arc::new(Mutex::new(HashSet::new()));
        let refused = Arc::new(Mutex::new(HashSet::new()));
        let refuse_opens = Arc::new(AtomicBool::new(false));
        let client_closes = Arc::new(AtomicUsize::new(0));
        let session_ends = Arc::new(AtomicUsize::new(0));
        let handler = TestHandler {
            read_key: read_key.public_key().clone(),
            user: Arc::clone(&user),
            replies: Arc::clone(&replies),
            commands: Arc::clone(&commands),
            eofs: Arc::clone(&eofs),
            after_eof: Arc::clone(&after_eof),
            waiting: Arc::new(Mutex::new(HashMap::new())),
            inputs: Arc::clone(&inputs),
            input_of: Arc::new(Mutex::new(HashMap::new())),
            batches: Arc::new(Mutex::new(HashSet::new())),
            stall_after: Arc::clone(&stall_after),
            arrived: Arc::clone(&arrived),
            close_after: Arc::clone(&close_after),
            stalled: Arc::clone(&stalled),
            hold_sign_ins: Arc::clone(&hold_sign_ins),
            sign_ins_held: Arc::clone(&sign_ins_held),
            hold_opens: Arc::clone(&hold_opens),
            held: Arc::clone(&held),
            holding: Arc::clone(&holding),
            scripts: Arc::clone(&scripts),
            frozen: Arc::clone(&frozen),
            refused: Arc::clone(&refused),
            refuse_opens: Arc::clone(&refuse_opens),
            client_closes: Arc::clone(&client_closes),
            closed: Arc::default(),
            writers: Arc::default(),
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let count = Arc::clone(&connections);
        let ends = Arc::clone(&session_ends);
        let resets = Arc::new(AtomicUsize::new(0));
        let to_reset = Arc::clone(&resets);
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                loop {
                    let Ok((socket, _)) = listener.accept().await else {
                        continue;
                    };
                    count.fetch_add(1, Ordering::SeqCst);
                    let left = to_reset.load(Ordering::SeqCst);
                    if left > 0 {
                        if left != usize::MAX {
                            to_reset.store(left - 1, Ordering::SeqCst);
                        }
                        // With a linger time of zero, the close sends a reset.
                        let _ = socket.set_zero_linger();
                        continue;
                    }
                    // `run_stream` does not set it, and a client that is gone is no error.
                    let _ = socket.set_nodelay(true);
                    let config = Arc::clone(&config);
                    // Two connections can use the same channel id, so each has its own channels.
                    let handler = TestHandler {
                        waiting: Arc::default(),
                        input_of: Arc::default(),
                        batches: Arc::default(),
                        closed: Arc::default(),
                        writers: Arc::default(),
                        ..handler.clone()
                    };
                    let ends = Arc::clone(&ends);
                    tokio::spawn(async move {
                        if let Ok(session) = server::run_stream(config, socket, handler).await {
                            let _ = session.await;
                            ends.fetch_add(1, Ordering::SeqCst);
                        }
                    });
                }
            });
        });
        SshServer {
            port,
            host_key,
            connections,
            commands,
            replies,
            eofs,
            after_eof,
            inputs,
            stall_after,
            arrived,
            close_after,
            stalled,
            hold_sign_ins,
            sign_ins_held,
            hold_opens,
            held,
            holding,
            user,
            scripts,
            frozen,
            refused,
            refuse_opens,
            client_closes,
            session_ends,
            resets,
        }
    }

    /// From now on, accepts only `user`, with the same key.
    pub fn accept_user(&self, user: &str) {
        *self.user.lock().unwrap() = user.to_string();
    }

    /// From now on, `command` runs these steps in place of a reply.
    pub fn script_command(&self, command: &str, steps: Vec<Step>) {
        let mut scripts = self.scripts.lock().unwrap();
        scripts.insert(command.to_string(), steps);
    }

    /// From now on, `command` stops the server's side of its connection for ever: the server
    /// answers nothing more there, keepalives included, and keeps the connection open.
    pub fn freeze_command(&self, command: &str) {
        self.frozen.lock().unwrap().insert(command.to_string());
    }

    /// From now on, the server refuses to start `command` and leaves its channel open.
    pub fn refuse_command(&self, command: &str) {
        self.refused.lock().unwrap().insert(command.to_string());
    }

    /// From now on, the server refuses each channel open.
    pub fn refuse_channel_opens(&self) {
        self.refuse_opens.store(true, Ordering::SeqCst);
    }

    /// The number of channels that the client closed before the server did.
    pub fn client_closes(&self) -> usize {
        self.client_closes.load(Ordering::SeqCst)
    }

    /// The number of sessions that ended after their handshake.
    pub fn session_ends(&self) -> usize {
        self.session_ends.load(Ordering::SeqCst)
    }

    /// Resets the next `n` connections before any byte, as a target whose sshd reloads can do.
    pub fn reset_next(&self, n: usize) {
        self.resets.store(n, Ordering::SeqCst);
    }

    /// From now on, resets every connection before any byte.
    pub fn reset_always(&self) {
        self.resets.store(usize::MAX, Ordering::SeqCst);
    }

    /// The standard input of each command that the server ran, in order, as text.
    pub fn inputs(&self) -> Vec<String> {
        self.inputs
            .lock()
            .unwrap()
            .iter()
            .map(|input| String::from_utf8_lossy(input).into_owned())
            .collect()
    }

    /// From now on, a batch that the server answers itself sends its first `n` entries and the
    /// start of the next header, then keeps the channel open with no exit status.
    pub fn stall_batch_after(&self, n: usize) {
        *self.stall_after.lock().unwrap() = Some(n);
    }

    /// The number of stalled batches whose entries the client has.
    pub fn batches_arrived(&self) -> usize {
        self.arrived.load(Ordering::SeqCst)
    }

    /// From now on, a batch that the server answers itself sends its first `n` entries and the
    /// start of the next header, then closes the channel with no exit status.
    pub fn close_batch_after(&self, n: usize) {
        *self.close_after.lock().unwrap() = Some(n);
    }

    /// From now on, `command` gets no reply. Its channel stays open with no exit status.
    pub fn stall_command(&self, command: &str) {
        self.stalled.lock().unwrap().insert(command.to_string());
    }

    /// From now on, `command` gets no reply until [`SshServer::release_command`]. Its channel
    /// stays open with no exit status. An `inspect batch` that the server answers itself takes its
    /// entries from the replies at the release.
    pub fn hold_command(&self, command: &str) {
        self.holding.lock().unwrap().insert(command.to_string());
    }

    /// Answers each held run of `command` with its reply, and every later run of it at once.
    pub fn release_command(&self, command: &str) {
        self.holding.lock().unwrap().remove(command);
    }

    /// From now on, the server neither accepts nor refuses a sign-in.
    pub fn hold_sign_ins(&self) {
        self.hold_sign_ins.store(true, Ordering::SeqCst);
    }

    /// The number of sign-ins that came and got no answer.
    pub fn sign_ins_held(&self) -> usize {
        self.sign_ins_held.load(Ordering::SeqCst)
    }

    /// From now on, the server neither accepts nor refuses a channel open, so no command runs.
    pub fn hold_channel_opens(&self) {
        self.hold_opens.store(true, Ordering::SeqCst);
    }

    /// The number of channel opens that came and got no answer.
    pub fn opens_held(&self) -> usize {
        self.held.lock().unwrap().len()
    }

    /// From now on, each command gets its reply only after the end of its input.
    pub fn answer_after_eof(&self) {
        self.after_eof.store(true, Ordering::SeqCst);
    }

    /// The number of channels whose end of input came.
    pub fn eofs(&self) -> usize {
        self.eofs.load(Ordering::SeqCst)
    }

    /// Sets the reply to `command` for every later run of it.
    pub fn set_reply(&self, command: &str, reply: Reply) {
        self.replies
            .lock()
            .unwrap()
            .by_command
            .insert(command.to_string(), reply);
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    pub fn commands(&self) -> Vec<String> {
        self.commands.lock().unwrap().clone()
    }

    /// A `[[target]]` table for this server that pins `pin`.
    pub fn target(&self, name: &str, pin: &PublicKey) -> String {
        target_table(name, self.port, pin)
    }
}

pub fn target_table(name: &str, port: u16, pin: &PublicKey) -> String {
    format!(
        "[[target]]\nname = \"{name}\"\nhost = \"127.0.0.1\"\nport = {port}\nhost_key = \"{}\"\n",
        pin.to_openssh().unwrap()
    )
}
