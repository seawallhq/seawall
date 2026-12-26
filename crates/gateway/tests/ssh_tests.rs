//! The SSH client of `src/ssh.rs` against the test SSH server, which plays a server that streams
//! its output to another user than `seawall-read`.
//!
//! A test that measures time has a wide upper bound, because the machine can be busy.

#[path = "support/closed_port.rs"]
mod closed_port;
#[path = "support/ssh_server.rs"]
mod ssh_server;

use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::{Duration, Instant};

use closed_port::ClosedPort;
use gateway::scope;
use gateway::ssh::{self, LineLimits, RunFail, SshConfig, SshConnection, SshError};
use russh::keys::PrivateKey;
use ssh_server::{Reply, SshServer, Step, random_key};

const USER: &str = "seawall-probe";
const COMMAND: &str = "serve";
/// A time that no test reaches unless something hangs.
const LONG: Duration = Duration::from_secs(30);
const LIMITS: LineLimits = LineLimits {
    max_line: 1024,
    max_total: 1024 * 1024,
    idle: LONG,
    total: LONG,
};
/// More input than the server's first window and the sockets hold.
const LONG_INPUT: usize = 16 * 1024 * 1024;
/// More lines than the channel of the client buffers. They have few bytes, so they fit in the
/// buffers of the sockets: with long output, both ends can wait in a write to the socket, and
/// neither then reads.
const MANY_LINES: usize = 300;

/// Runs a test to its end, or fails it when it hangs.
fn run<F: Future>(test: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap()
        .block_on(async { tokio::time::timeout(LONG * 3, test).await })
        .expect("the test hangs")
}

/// Runs a test to its end, or fails it when it hangs. The session has a thread of its own, so it
/// goes on while `on_line` blocks.
fn run_beside_the_session(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    let handle = runtime.handle().clone();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    std::thread::scope(|threads| {
        threads.spawn(move || runtime.block_on(stopped));
        handle
            .block_on(async { tokio::time::timeout(LONG * 3, test).await })
            .expect("the test hangs");
        drop(stop);
    });
}

/// A server that accepts `USER` and runs these steps for `COMMAND`, and the key of the user.
fn server(steps: Vec<Step>) -> (SshServer, Arc<PrivateKey>) {
    let key = random_key();
    let server = SshServer::start(&key, Reply::value("done"));
    server.accept_user(USER);
    server.script_command(COMMAND, steps);
    (server, Arc::new(key))
}

fn config(server: &SshServer, key: &Arc<PrivateKey>) -> SshConfig {
    SshConfig {
        host: "127.0.0.1".into(),
        port: server.port,
        user: USER.into(),
        key: Arc::clone(key),
        pinned: server.host_key.clone(),
        connect_timeout: LONG,
        inactivity: LONG,
        keepalive: None,
    }
}

async fn connect(server: &SshServer, key: &Arc<PrivateKey>) -> SshConnection {
    ssh::connect(&config(server, key)).await.unwrap()
}

/// Runs `COMMAND` with no input and gives its result and its lines.
async fn lines_of(
    connection: &mut SshConnection,
    limits: LineLimits,
) -> (Result<Option<u32>, SshError>, Vec<String>) {
    let mut lines = Vec::new();
    let result = connection
        .exec_lines(COMMAND, b"", limits, |line| {
            lines.push(String::from_utf8(line.to_vec()).unwrap());
            ControlFlow::Continue(())
        })
        .await;
    (result, lines)
}

/// Runs these steps on a new server, as `lines_of` does. With `client_closes`, the server must
/// also see the client close the channel while the session goes on.
fn run_steps(
    steps: Vec<Step>,
    limits: LineLimits,
    client_closes: bool,
) -> (Result<Option<u32>, SshError>, Vec<String>) {
    let (server, key) = server(steps);
    run(async {
        let mut connection = connect(&server, &key).await;
        let ended = lines_of(&mut connection, limits).await;
        if client_closes {
            // The server can have a long queue to read before the close.
            wait_until("the close", || server.client_closes() == 1).await;
        }
        connection.close().await;
        ended
    })
}

async fn wait_until(what: &str, done: impl Fn() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < LONG, "{what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn out(text: &str) -> Step {
    Step::Out(text.into())
}

/// Whether the reader's second command runs on the same connection.
async fn runs_another_command(connection: &mut SshConnection) {
    let mut lines = Vec::new();
    let result = connection
        .exec_lines("another", b"", LIMITS, |line| {
            lines.push(line.to_vec());
            ControlFlow::Continue(())
        })
        .await;
    assert_eq!(result, Ok(Some(0)));
    assert_eq!(lines, [b"done"]);
}

#[test]
fn each_line_is_handed_over_as_it_arrives() {
    let (server, key) = server(vec![
        Step::WaitLine,
        out("one\n"),
        Step::WaitRelease,
        out("two\n"),
        Step::Exit(0),
        Step::Close,
    ]);
    server.hold_command(COMMAND);
    let mut lines = Vec::new();
    let result = run(async {
        let mut connection = connect(&server, &key).await;
        let on_line = |line: &[u8]| {
            // The server sends the second line only after the first one was handed over.
            server.release_command(COMMAND);
            lines.push(line.to_vec());
            ControlFlow::Continue(())
        };
        connection
            .exec_lines(COMMAND, b"{\"op\":\"hello\"}\n", LIMITS, on_line)
            .await
    });
    assert_eq!(result, Ok(Some(0)));
    assert_eq!(lines, [b"one", b"two"]);
    assert_eq!(server.inputs(), ["{\"op\":\"hello\"}\n"]);
    assert_eq!(server.eofs(), 0);
    assert_eq!(server.commands(), [COMMAND]);
}

#[test]
fn lines_do_not_depend_on_packets() {
    let steps = vec![
        out("o"),
        out("n"),
        out("e\n"),
        out("two\n\nthree\nfo"),
        out("ur\n"),
        Step::Exit(0),
        Step::Close,
    ];
    let (result, lines) = run_steps(steps, LIMITS, false);
    assert_eq!(result, Ok(Some(0)));
    assert_eq!(lines, ["one", "two", "", "three", "four"]);
}

#[test]
fn a_line_over_its_limit() {
    let limits = LineLimits {
        max_line: 8,
        ..LIMITS
    };
    let steps = vec![out("12345678\n"), Step::Exit(0), Step::Close];
    let (result, lines) = run_steps(steps, limits, false);
    assert_eq!(result, Ok(Some(0)));
    assert_eq!(lines, ["12345678"]);
    for long in [
        vec![out("ok\n123456789\n")],
        vec![out("ok\n123456789")],
        vec![out("ok\n12345678"), out("9")],
    ] {
        let (result, lines) = run_steps(long, limits, true);
        assert_eq!(result, Err(SshError::LineTooLong));
        assert_eq!(lines, ["ok"]);
    }
}

#[test]
fn output_over_the_total() {
    let limits = |max_total| LineLimits {
        max_total,
        ..LIMITS
    };
    // Seven bytes on stdout and four on stderr.
    let steps = || {
        vec![
            out("abc\n"),
            Step::Err("xyz\n".into()),
            out("de\n"),
            Step::Exit(0),
            Step::Close,
        ]
    };
    let (result, lines) = run_steps(steps(), limits(11), false);
    assert_eq!(result, Ok(Some(0)));
    assert_eq!(lines, ["abc", "de"]);
    // One byte more than the total, on stdout and on stderr.
    for total in [10, 7] {
        let (result, lines) = run_steps(steps(), limits(total), false);
        assert_eq!(result, Err(SshError::OutputTooLarge), "{total}");
        assert_eq!(lines, ["abc"], "{total}");
    }
    // The lines before the limit are handed over, also from the packet that goes over it.
    let (result, lines) = run_steps(vec![out("abc\nde\nf")], limits(7), true);
    assert_eq!(result, Err(SshError::OutputTooLarge));
    assert_eq!(lines, ["abc", "de"]);
}

#[test]
fn a_silent_command_ends_at_the_idle_time() {
    let limits = LineLimits {
        idle: Duration::from_millis(300),
        ..LIMITS
    };
    let start = Instant::now();
    let (result, lines) = run_steps(vec![out("one\n")], limits, true);
    let took = start.elapsed();
    assert_eq!(result, Err(SshError::Timeout));
    assert_eq!(lines, ["one"]);
    assert!(took >= limits.idle && took < LONG / 2, "{took:?}");
}

#[test]
fn the_total_time_ends_a_command_that_keeps_sending() {
    let limits = LineLimits {
        max_total: usize::MAX,
        total: Duration::from_millis(500),
        ..LIMITS
    };
    let slow = [out("x\n"), Step::Pause(Duration::from_millis(50))];
    let slow: Vec<Step> = slow.iter().cycle().take(2000).cloned().collect();
    for steps in [slow, vec![Step::Flood(b"x\n".to_vec())]] {
        let start = Instant::now();
        let (result, lines) = run_steps(steps, limits, true);
        let took = start.elapsed();
        assert_eq!(result, Err(SshError::Timeout));
        assert!(!lines.is_empty());
        assert!(took >= limits.total && took < LONG / 2, "{took:?}");
    }
}

#[test]
fn another_host_key() {
    let (server, key) = server(vec![]);
    let config = SshConfig {
        pinned: random_key().public_key().clone(),
        ..config(&server, &key)
    };
    let error = run(ssh::connect(&config)).err().unwrap();
    let offered = scope::fingerprint(&server.host_key);
    assert_eq!(error, SshError::HostKeyMismatch { offered });
    assert!(server.commands().is_empty());
}

#[test]
fn a_refused_sign_in() {
    let (server, key) = server(vec![]);
    let other_key = SshConfig {
        key: Arc::new(random_key()),
        ..config(&server, &key)
    };
    let other_user = SshConfig {
        user: "seawall-read".into(),
        ..config(&server, &key)
    };
    for config in [other_key, other_user] {
        let error = run(ssh::connect(&config)).err().unwrap();
        assert_eq!(error, SshError::AuthRefused, "{}", config.user);
    }
    assert!(server.commands().is_empty());
}

#[test]
fn a_lost_connection_is_found_by_the_keepalive() {
    let (server, key) = server(vec![]);
    server.freeze_command(COMMAND);
    let config = SshConfig {
        keepalive: Some((Duration::from_millis(200), 2)),
        ..config(&server, &key)
    };
    run(async {
        let mut connection = ssh::connect(&config).await.unwrap();
        let start = Instant::now();
        let (result, _) = lines_of(&mut connection, LIMITS).await;
        let took = start.elapsed();
        assert_eq!(result, Err(SshError::Closed));
        // Two unanswered keepalives are allowed, so the third interval ends the session.
        assert!(
            took >= Duration::from_millis(600) && took < LONG / 2,
            "{took:?}"
        );
        // The session is gone before this run starts.
        let (result, _) = lines_of(&mut connection, LIMITS).await;
        assert_eq!(result, Err(SshError::Closed));
    });
    assert_eq!(server.commands(), [COMMAND]);
}

#[test]
fn a_silent_live_server_keeps_its_session() {
    let (server, key) = server(vec![
        Step::Pause(Duration::from_secs(2)),
        out("late\n"),
        Step::Exit(0),
        Step::Close,
    ]);
    let config = SshConfig {
        inactivity: Duration::from_secs(1),
        keepalive: Some((Duration::from_millis(200), 2)),
        ..config(&server, &key)
    };
    let (result, lines) = run(async {
        let mut connection = ssh::connect(&config).await.unwrap();
        lines_of(&mut connection, LIMITS).await
    });
    assert_eq!(result, Ok(Some(0)));
    assert_eq!(lines, ["late"]);
}

#[test]
fn the_reader_ends_the_run() {
    let (server, key) = server(vec![out("1\n2\n3\n"), out("4\n")]);
    run(async {
        let mut connection = connect(&server, &key).await;
        let mut lines = Vec::new();
        let result = connection
            .exec_lines(COMMAND, b"", LIMITS, |line| {
                lines.push(line.to_vec());
                if line == b"2" {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            })
            .await;
        assert_eq!(result, Ok(None));
        assert_eq!(lines, [b"1", b"2"]);
        wait_until("the close", || server.client_closes() == 1).await;
        runs_another_command(&mut connection).await;
    });
}

/// The unread output fills the buffer of the channel, and the session of the client then waits for
/// a reader before it takes a message, the close included. The session has a thread of its own
/// here, so it fills the buffer while `on_line` is slow. Whether the queue of the input is full
/// too when the run ends depends on the order of the tasks, so the test ends several runs.
#[test]
fn the_reader_ends_the_run_during_a_flood() {
    const RUNS: usize = 20;
    let (server, key) = server(vec![out("x\n"); MANY_LINES]);
    let input = vec![b'i'; LONG_INPUT];
    run_beside_the_session(async {
        let mut connection = connect(&server, &key).await;
        for ended in 1..=RUNS {
            let mut lines = 0;
            let result = connection
                .exec_lines(COMMAND, &input, LIMITS, |_| {
                    std::thread::sleep(Duration::from_millis(5));
                    lines += 1;
                    if lines == 8 {
                        ControlFlow::Break(())
                    } else {
                        ControlFlow::Continue(())
                    }
                })
                .await;
            assert_eq!(result, Ok(None));
            assert_eq!(lines, 8);
            wait_until("the close", || server.client_closes() == ended).await;
            assert!(server.inputs()[ended - 1].len() < LONG_INPUT);
        }
        runs_another_command(&mut connection).await;
    });
}

/// A result that came in while `on_line` used up the total time is still the result, also when the
/// session shares the thread of `on_line` and could not read it before.
#[test]
fn a_result_that_waits_when_the_time_ends() {
    let limits = LineLimits {
        total: Duration::from_secs(2),
        ..LIMITS
    };
    let cases = [
        (
            vec![out("one\n"), Step::WaitRelease, Step::Exit(0), Step::Close],
            Ok(Some(0)),
            vec!["one"],
        ),
        (
            vec![out("one\n"), Step::WaitRelease, out("two\n"), Step::Exit(3)],
            Ok(Some(3)),
            vec!["one", "two"],
        ),
        (
            vec![out("one\n"), Step::WaitRelease, out("two\n"), Step::Close],
            Err(SshError::Closed),
            vec!["one", "two"],
        ),
        // Without a result, no more lines hold the caller.
        (
            vec![out("one\n"), Step::WaitRelease, out("two\n")],
            Err(SshError::Timeout),
            vec!["one"],
        ),
        (
            vec![
                out("one\n"),
                Step::WaitRelease,
                Step::Flood(b"x\n".to_vec()),
            ],
            Err(SshError::Timeout),
            vec!["one"],
        ),
    ];
    std::thread::scope(|threads| {
        for ((steps, expected, expected_lines), one_thread) in cases
            .into_iter()
            .flat_map(|case| [(case.clone(), false), (case, true)])
        {
            threads.spawn(move || {
                let (server, key) = server(steps);
                server.hold_command(COMMAND);
                let test = async {
                    let mut connection = connect(&server, &key).await;
                    let mut lines = Vec::new();
                    let result = connection
                        .exec_lines(COMMAND, b"", limits, |line| {
                            if lines.is_empty() {
                                // The server sends the rest only now.
                                server.release_command(COMMAND);
                                std::thread::sleep(limits.total);
                            }
                            lines.push(String::from_utf8(line.to_vec()).unwrap());
                            ControlFlow::Continue(())
                        })
                        .await;
                    assert_eq!(result, expected, "one thread: {one_thread}");
                    assert_eq!(lines, expected_lines, "one thread: {one_thread}");
                };
                if one_thread {
                    run(test);
                } else {
                    run_beside_the_session(test);
                }
            });
        }
    });
}

#[test]
fn times_without_an_end() {
    let limits = LineLimits {
        idle: Duration::MAX,
        total: Duration::MAX,
        ..LIMITS
    };
    let steps = vec![out("one\n"), Step::Exit(0), Step::Close];
    let (result, lines) = run_steps(steps, limits, false);
    assert_eq!(result, Ok(Some(0)));
    assert_eq!(lines, ["one"]);
}

#[test]
fn an_end_without_a_result() {
    let protocol = |text: &str| Err(SshError::Protocol(text.into()));
    // No exit status, after a whole line and inside one.
    for text in ["whole\n", "whole\npart"] {
        let (result, lines) = run_steps(vec![out(text), Step::Close], LIMITS, false);
        assert_eq!(result, Err(SshError::Closed), "{text:?}");
        assert_eq!(lines, ["whole"], "{text:?}");
    }
    // An exit status after a line that was cut.
    let cut = vec![out("whole\npart"), Step::Exit(0), Step::Close];
    let (result, lines) = run_steps(cut, LIMITS, false);
    assert_eq!(result, protocol("the output ended inside a line"));
    assert_eq!(lines, ["whole"]);
    // The server ends the session during the run, and the next run finds it ended.
    let (ending, key) = server(vec![Step::Disconnect]);
    run(async {
        let mut connection = connect(&ending, &key).await;
        for _ in 0..2 {
            let (result, _) = lines_of(&mut connection, LIMITS).await;
            assert_eq!(result, Err(SshError::Closed));
        }
    });
    assert_eq!(ending.commands(), [COMMAND]);
}

#[test]
fn a_refused_command_and_a_refused_channel() {
    let (server, key) = server(vec![]);
    server.refuse_command(COMMAND);
    run(async {
        let mut connection = connect(&server, &key).await;
        let (result, _) = lines_of(&mut connection, LIMITS).await;
        let refused = SshError::Protocol("the server refused the command".into());
        assert_eq!(result, Err(refused));
        wait_until("the close", || server.client_closes() == 1).await;
        let start = Instant::now();
        let end = tokio::time::Instant::now() + LONG;
        let ran = connection.exec(COMMAND, Some(b"in"), 100, 100, end).await;
        let Err(RunFail::NotStarted(detail)) = ran else {
            panic!("a refused command did not start");
        };
        assert_eq!(detail, "starting the command: the server refused it");
        assert!(start.elapsed() < LONG / 2);
        wait_until("the close", || server.client_closes() == 2).await;
        runs_another_command(&mut connection).await;
        server.refuse_channel_opens();
        let (result, _) = lines_of(&mut connection, LIMITS).await;
        let error = result.unwrap_err();
        assert_eq!(error.reason(), "protocol", "{error:?}");
    });
    assert_eq!(server.commands(), [COMMAND, COMMAND, "another"]);
}

#[test]
fn a_channel_open_with_no_answer_ends_at_the_total_time() {
    let (server, key) = server(vec![]);
    server.hold_channel_opens();
    let limits = LineLimits {
        total: Duration::from_millis(300),
        ..LIMITS
    };
    let result = run(async {
        let mut connection = connect(&server, &key).await;
        lines_of(&mut connection, limits).await.0
    });
    assert_eq!(result, Err(SshError::Timeout));
    assert!(server.commands().is_empty());
}

#[test]
fn an_exit_status_before_the_limit_is_the_result() {
    let limits = LineLimits {
        idle: Duration::from_millis(300),
        ..LIMITS
    };
    let (result, _) = run_steps(vec![out("one\n"), Step::Exit(3)], limits, true);
    assert_eq!(result, Ok(Some(3)));
    let (result, _) = run_steps(vec![out("one"), Step::Exit(3)], limits, true);
    assert_eq!(result.unwrap_err().reason(), "protocol");
}

/// The output has more messages than the channel of the client buffers, so a client that writes all
/// of its input first never ends.
#[test]
fn a_long_input_beside_a_long_output() {
    let line = "output\n";
    let mut steps = vec![out(line); MANY_LINES];
    steps.extend([Step::WaitInput(LONG_INPUT), Step::Exit(0), Step::Close]);
    let (server, key) = server(steps);
    let limits = LineLimits {
        max_total: MANY_LINES * line.len(),
        ..LIMITS
    };
    let input = vec![b'i'; LONG_INPUT];
    let mut lines = 0;
    let (result, ran) = run(async {
        let mut connection = connect(&server, &key).await;
        let on_line = |_: &[u8]| {
            lines += 1;
            ControlFlow::Continue(())
        };
        let result = connection
            .exec_lines(COMMAND, &input, limits, on_line)
            .await;
        let end = tokio::time::Instant::now() + LONG;
        let ran = connection
            .exec(COMMAND, Some(&input), limits.max_total, 0, end)
            .await;
        (result, ran.ok().unwrap())
    });
    assert_eq!(result, Ok(Some(0)));
    assert_eq!(lines, MANY_LINES);
    assert!(ran.opened && !ran.timed_out);
    assert_eq!(ran.output.exit, Some(0));
    assert_eq!(ran.output.stdout, line.repeat(MANY_LINES).as_bytes());
    let inputs = server.inputs();
    assert_eq!(inputs.len(), 2);
    assert!(inputs.iter().all(|got| got.as_bytes() == input));
}

/// `closed_early` and `no_answer` of a connect that fails as unreachable.
fn unreachable(config: &SshConfig) -> (bool, bool) {
    match run(ssh::connect(config)).err().unwrap() {
        SshError::Unreachable {
            closed_early,
            no_answer,
            ..
        } => (closed_early, no_answer),
        error => panic!("{error:?}"),
    }
}

/// Each server here did answer: with a reset, with an open port or with a refusal.
#[test]
fn a_server_that_cannot_be_reached() {
    let (server, key) = server(vec![]);
    server.reset_always();
    assert_eq!(unreachable(&config(&server, &key)), (true, false));
    let closed = ClosedPort::new();
    let refused = SshConfig {
        port: closed.port(),
        ..config(&server, &key)
    };
    assert_eq!(unreachable(&refused), (true, false));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let silent = SshConfig {
        port: listener.local_addr().unwrap().port(),
        connect_timeout: Duration::from_secs(1),
        ..config(&server, &key)
    };
    let start = Instant::now();
    assert_eq!(unreachable(&silent), (false, false));
    let took = start.elapsed();
    assert!(
        took >= silent.connect_timeout && took < LONG / 2,
        "{took:?}"
    );
}

/// Linux drops a connect to a port whose queue is full, so nothing comes back, as from a server that
/// is off. macOS takes the connect.
#[cfg(target_os = "linux")]
#[test]
fn a_server_that_sends_nothing_back() {
    let (server, key) = server(vec![]);
    let second = Duration::from_secs(1);
    let address = "127.0.0.1:0".parse().unwrap();
    let listener = run(async {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(address).unwrap();
        socket.listen(0).unwrap().into_std().unwrap()
    });
    let address = listener.local_addr().unwrap();
    // The connections stay in the queue until the test ends.
    let mut waiting = Vec::new();
    while let Ok(stream) = std::net::TcpStream::connect_timeout(&address, second) {
        waiting.push(stream);
        assert!(waiting.len() < 100, "the queue never fills");
    }
    let silent = SshConfig {
        port: address.port(),
        // A shorter time would prove nothing.
        connect_timeout: 4 * second,
        ..config(&server, &key)
    };
    assert_eq!(unreachable(&silent), (false, true));
}

#[test]
fn a_dropped_run_ends_with_its_connection() {
    let (server, key) = server(vec![]);
    run(async {
        let mut connection = connect(&server, &key).await;
        {
            let running = lines_of(&mut connection, LIMITS);
            tokio::pin!(running);
            let started = wait_until("the command", || server.commands().len() == 1);
            tokio::select! {
                (result, _) = &mut running => panic!("the run ended: {result:?}"),
                () = started => {}
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!((server.client_closes(), server.session_ends()), (0, 0));
        connection.close().await;
        wait_until("the end of the session", || server.session_ends() == 1).await;
    });
}

#[test]
fn exec_as_another_user() {
    let (server, key) = server(vec![]);
    server.answer_after_eof();
    let reply = Reply {
        exit: 4,
        stdout: "out\n".into(),
        stderr: "err\n".into(),
    };
    server.set_reply("inspect", reply);
    let ran = run(async {
        let mut connection = connect(&server, &key).await;
        let end = tokio::time::Instant::now() + LONG;
        let ran = connection.exec("inspect", Some(b"in"), 100, 100, end).await;
        ran.ok().unwrap()
    });
    assert!(ran.opened && !ran.timed_out);
    let expected = ssh::Output {
        exit: Some(4),
        stdout: b"out\n".to_vec(),
        stderr: b"err\n".to_vec(),
    };
    assert_eq!(ran.output, expected);
    assert_eq!(server.inputs(), ["in"]);
    assert_eq!(server.eofs(), 1);
}
