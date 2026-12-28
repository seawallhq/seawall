//! The copies suite: `--suite copies`.
//!
//! It has the witness: a network namespace on this host, joined to it by one veth pair, with the addresses of
//! a made-up server, its database and its mail server. `tcpdump` records there each packet that comes in. At
//! the end of each recording, the suite sends one packet to each address, so a recording passes only when the
//! witness listened to the end. The copy machine is not built yet, so the thing under test is a systemd unit
//! with no work. `range/README.md`, "The witness", describes the network and what a pass does not show.
//!
//! The suite changes the network of the host and starts a unit, so it needs root.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::os::unix::fs::MetadataExt;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::process::{ChildStderr, ChildStdout, Command};
use tokio::sync::watch;
use tokio::time::timeout;

use super::domain::capture::{self, Parts};
use super::domain::{Group, call, failure, nothing_dropped, read_all, say, signalled, signals};

/// The usage line.
pub const USAGE: &str = "usage: seawall-range-test --suite copies --kvm <yes|no>";

/// The cases, in their order.
const CASES: [&str; 4] = [
    "witness-control",
    "witness-sees",
    "witness-reports",
    "empty-unit",
];

const NAMESPACE: &str = "seawall-witness";
/// The two ends of the veth pair: on the host and in the namespace.
const HOST_END: &str = "sw-runner";
const WITNESS_END: &str = "sw-witness";

/// The addresses of the witness: the server, its database and its mail server, in both families.
const WITNESS: [IpAddr; 6] = [v4(10), v4(11), v4(12), v6(0x10), v6(0x11), v6(0x12)];
const SERVER: IpAddr = WITNESS[0];

/// The UDP port of the packets that end a recording.
const TOKEN_PORT: u16 = 9;
/// The TCP port of the connection of `witness-reports`.
const SSH: u16 = 22;

const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;

/// The bytes of the header of a capture file.
const CAPTURE_HEADER: usize = 24;

/// The limit of one call of `ip` or `systemctl`.
const CALL_TIME: Duration = Duration::from_secs(30);
/// The limit of each wait for `tcpdump`, for the packets and for an answer of the witness.
const WITNESS_TIME: Duration = Duration::from_secs(10);
/// The limit of `systemd-run --wait`. The unit itself ends after `RuntimeMaxSec` and `TimeoutStopSec`.
const UNIT_TIME: Duration = Duration::from_secs(90);

/// What the unit runs. The first line of its output says whether it could open `/dev/kvm`.
const EMPTY_UNIT: &str = "if [ ! -c /dev/kvm ]; then echo missing; \
    elif (exec 3<>/dev/kvm) 2>/dev/null; then echo kvm; else echo no-kvm; fi";

const fn v4(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
}

const fn v6(last: u16) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x77, 0, 0, 0, 0, last))
}

/// The bytes of the packets that end one recording. They are new for each recording.
type Token = [u8; 16];

/// The arguments of the suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Args {
    /// Whether the unit gets `/dev/kvm`.
    kvm: bool,
}

/// Parses the arguments of a call with `--suite copies`. An error is the one line of a usage error.
pub fn parse_args(args: &[String]) -> Result<Args, String> {
    let (mut suite, mut kvm) = (None, None);
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        let slot = match flag.as_str() {
            "--suite" => &mut suite,
            "--kvm" => &mut kvm,
            _ => return Err(format!("--suite copies takes no {flag:?}")),
        };
        let value = rest.next().ok_or_else(|| format!("{flag} needs a value"))?;
        if slot.replace(value.as_str()).is_some() {
            return Err(format!("{flag} is given twice"));
        }
    }
    match kvm {
        Some("yes") => Ok(Args { kvm: true }),
        Some("no") => Ok(Args { kvm: false }),
        Some(word) => Err(format!("--kvm takes yes or no, not {word:?}")),
        None => Err("--kvm is missing".to_owned()),
    }
}

/// Runs the suite and prints its last line. The result is the exit code, or the one line of a usage error.
pub fn main(args: Args) -> Result<i32, String> {
    if cfg!(not(target_os = "linux")) {
        eprintln!("seawall-range-test: Linux only");
        return Ok(64);
    }
    // The owner of this folder is the effective user of the process.
    let owner = std::fs::metadata("/proc/self").map_err(|error| format!("/proc/self: {error}"))?;
    if owner.uid() != 0 {
        return Err("--suite copies needs root".to_owned());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let last = match runtime {
        Ok(runtime) => runtime.block_on(async {
            match signals() {
                Ok(signals) => Suite::new(args).run(signals).await,
                Err(error) => Err(failure("setup", &format!("cannot catch signals: {error}"))),
            }
        }),
        Err(error) => Err(failure(
            "setup",
            &format!("cannot start the runtime: {error}"),
        )),
    };
    Ok(match last {
        Ok(()) => {
            say("seawall-range-test: PASS copies");
            0
        }
        Err(case) => {
            say(&format!("seawall-range-test: FAIL copies {case}"));
            1
        }
    })
}

/// Runs `ip` with these words.
async fn ip(words: &str) -> Result<(), String> {
    let mut command = Command::new("ip");
    command.args(words.split(' '));
    let done = call(command, None, CALL_TIME).await;
    done.and_then(|output| output.success())
        .map(|_| ())
        .map_err(|why| format!("ip {words}: {why}"))
}

struct Suite {
    kvm: bool,
    /// The unit of `empty-unit`, from before its start until it is known to have ended.
    unit: Option<String>,
}

impl Suite {
    fn new(args: Args) -> Self {
        Suite {
            kvm: args.kvm,
            unit: None,
        }
    }

    /// Makes the witness, runs the cases and removes the witness. An error is the name of the first failure.
    async fn run(&mut self, mut signals: watch::Receiver<bool>) -> Result<(), String> {
        // The namespace is the claim: `ip` refuses one that exists. A signal waits until the claim is known, so
        // the suite never removes a namespace of another run. It leaves one of its own only when this call gets no
        // answer in time, because the owner is then not known.
        ip(&format!("netns add {NAMESPACE}")).await.map_err(|why| {
            say(&format!(
                "when no other run uses the namespace, remove its link and then the namespace: \
                 sudo ip link del {HOST_END}; sudo ip netns del {NAMESPACE}"
            ));
            failure("setup", &why)
        })?;
        let result = tokio::select! {
            biased;
            () = signalled(&mut signals) => Err(failure("interrupted", "a signal came")),
            result = self.work() => result,
        };
        // From here on, a signal changes nothing: the cleanup has its own limits.
        let down = self.down().await;
        result.and(down)
    }

    async fn work(&mut self) -> Result<(), String> {
        connect_witness()
            .await
            .map_err(|why| failure("setup", &why))?;
        for case in CASES {
            match self.run_case(case).await {
                Ok(()) => say(&format!("ok {case}")),
                Err(why) => return Err(failure(case, &why)),
            }
        }
        Ok(())
    }

    async fn run_case(&mut self, name: &str) -> Result<(), String> {
        match name {
            "witness-control" => {
                let ((), refused) = record(false, async { Ok(()) }).await?;
                match refused {
                    Some(Refusal::Count { .. }) => Ok(()),
                    other => Err(format!("not refused for missing packets: {}", told(other))),
                }
            }
            "witness-sees" => {
                let ((), refused) = record(true, async { Ok(()) }).await?;
                accepted(refused)
            }
            "witness-reports" => {
                let ((), refused) = record(true, refused_connection()).await?;
                let connection = Refusal::Packet {
                    to: SERVER,
                    protocol: TCP,
                    port: Some(SSH),
                };
                if refused == Some(connection) {
                    Ok(())
                } else {
                    Err(format!(
                        "the TCP packet to {SERVER} is not refused: {}",
                        told(refused)
                    ))
                }
            }
            "empty-unit" => self.empty_unit().await,
            _ => Err("the case has no code".to_owned()),
        }
    }

    /// Runs a unit with no work, with its own account and an empty network, as the units of a copy have them.
    /// It is in the group `kvm` in both forms, so the file mode 0660 of `/dev/kvm` lets it in, and only the device
    /// policy decides.
    async fn empty_unit(&mut self) -> Result<(), String> {
        let unit = format!("seawall-empty-{:016x}.service", rand::random::<u64>());
        let mut command = Command::new("systemd-run");
        command
            .args(["--quiet", "--wait", "--pipe", "--collect"])
            .arg(format!("--unit={unit}"));
        for property in [
            "DynamicUser=yes",
            "SupplementaryGroups=kvm",
            "PrivateNetwork=yes",
            "DevicePolicy=closed",
            "RuntimeMaxSec=60",
            "TimeoutStopSec=10",
        ] {
            command.args(["-p", property]);
        }
        if self.kvm {
            command.args(["-p", "DeviceAllow=/dev/kvm rw"]);
        }
        command.args(["/bin/sh", "-c", EMPTY_UNIT]);
        self.unit = Some(unit);
        let (output, refused) = record(true, async {
            call(command, None, UNIT_TIME)
                .await
                .map_err(|why| format!("systemd-run: {why}"))
        })
        .await?;
        // systemd-run came back by itself, so the unit has ended.
        self.unit = None;
        let said = output
            .success()
            .map_err(|why| format!("the unit failed: {why}"))?;
        let want = if self.kvm { "kvm" } else { "no-kvm" };
        if said.trim_end() != want {
            return Err(format!("/dev/kvm in the unit: {said:?}, not {want:?}"));
        }
        accepted(refused)
    }

    /// Stops the unit, when it can still run, and removes the veth pair and the namespace.
    async fn down(&mut self) -> Result<(), String> {
        let mut result = Ok(());
        if let Some(unit) = self.unit.take() {
            let mut command = Command::new("systemctl");
            command.args(["stop", &unit]);
            let stopped = match call(command, None, CALL_TIME).await {
                // Exit 5: systemd does not know the unit, so it has ended.
                Ok(output) if output.status.code() == Some(5) => Ok(()),
                Ok(output) => output.success().map(|_| ()),
                Err(why) => Err(why),
            };
            if let Err(why) = stopped {
                result = Err(failure("down", &format!("systemctl stop {unit}: {why}")));
            }
        }
        // `ip netns del` comes back before the kernel has removed the links of the namespace, and the next run would
        // find `sw-runner` still there. Deleting one end removes both at once. The end in the namespace is always of
        // this run, and `sw-runner` can be of another owner. Without the link, the setup stopped before it was made.
        match ip(&format!("-n {NAMESPACE} link del {WITNESS_END}")).await {
            Err(why) if !why.contains("Cannot find device") => {
                result = Err(failure("down", &why));
            }
            _ => {}
        }
        if let Err(why) = ip(&format!("netns del {NAMESPACE}")).await {
            result = Err(failure("down", &why));
        }
        result
    }
}

/// Joins the namespace to this host. `nodad` makes each IPv6 address usable at once: without it, the kernel
/// first looks for another holder of the address for a second or two.
async fn connect_witness() -> Result<(), String> {
    ip(&format!(
        "link add {HOST_END} type veth peer name {WITNESS_END} netns {NAMESPACE}"
    ))
    .await?;
    ip(&format!("addr add {}/24 dev {HOST_END}", v4(1))).await?;
    ip(&format!("addr add {}/64 dev {HOST_END} nodad", v6(1))).await?;
    for address in WITNESS {
        let rest = if address.is_ipv4() { "/24" } else { "/64" };
        let nodad = if address.is_ipv4() { "" } else { " nodad" };
        ip(&format!(
            "-n {NAMESPACE} addr add {address}{rest} dev {WITNESS_END}{nodad}"
        ))
        .await?;
    }
    ip(&format!("-n {NAMESPACE} link set {WITNESS_END} up")).await?;
    ip(&format!("link set {HOST_END} up")).await
}

/// Opens a TCP connection to the server. Nothing listens there, so the kernel of the witness refuses it.
async fn refused_connection() -> Result<(), String> {
    match timeout(WITNESS_TIME, TcpStream::connect((SERVER, SSH))).await {
        Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionRefused => Ok(()),
        Ok(Err(error)) => Err(format!("the connection to {SERVER}: {error}")),
        Ok(Ok(_)) => Err(format!("{SERVER} took a connection")),
        Err(_) => Err(format!("{SERVER} gave no answer within {WITNESS_TIME:?}")),
    }
}

/// Records what comes to the witness while the work runs, and judges it. With `send`, one packet with the token
/// goes to each address after the work. The result is that of the work, and why the recording is refused.
async fn record<T>(
    send: bool,
    work: impl Future<Output = Result<T, String>>,
) -> Result<(T, Option<Refusal>), String> {
    let token: Token = rand::random();
    let mut recording = Recording::start().await?;
    let result = recording.during(work).await?;
    if send {
        for address in WITNESS {
            send_token(address, &token)
                .map_err(|error| format!("a packet to {address}: {error}"))?;
        }
    }
    recording.wait_for(&token).await;
    let bytes = recording.stop().await?;
    let (passed, refused) = judge(&bytes, &token)?;
    say(&format!("witness: {passed}"));
    Ok((result, refused))
}

fn send_token(address: IpAddr, token: &Token) -> io::Result<()> {
    let from: IpAddr = if address.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    UdpSocket::bind((from, 0))?
        .send_to(token, (address, TOKEN_PORT))
        .map(|_| ())
}

/// A running `tcpdump` in the namespace. Dropping it sends KILL.
struct Recording {
    group: Group,
    stdout: ChildStdout,
    stderr: Option<ChildStderr>,
    bytes: Vec<u8>,
    /// Whether `tcpdump` closed its output.
    ended: bool,
}

impl Recording {
    /// Starts `tcpdump` and waits for the header of the capture, which it writes once it listens.
    async fn start() -> Result<Self, String> {
        let mut command = Command::new("ip");
        command
            .args(["netns", "exec", NAMESPACE, "tcpdump", "-n", "-U"])
            .args(["--immediate-mode", "-Q", "in", "-i", WITNESS_END, "-w", "-"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut group = Group::spawn(&mut command).map_err(|error| format!("tcpdump: {error}"))?;
        let stdout = group.child.stdout.take();
        let mut recording = Recording {
            stdout: stdout.ok_or("tcpdump has no output")?,
            stderr: group.child.stderr.take(),
            group,
            bytes: Vec::new(),
            ended: false,
        };
        let header = async {
            while recording.bytes.len() < CAPTURE_HEADER && !recording.ended {
                recording.read().await?;
            }
            Ok::<_, String>(())
        };
        match timeout(WITNESS_TIME, header).await {
            Ok(done) => done?,
            Err(_) => return Err(format!("tcpdump did not start within {WITNESS_TIME:?}")),
        }
        if recording.ended {
            let why = recording.stop().await.err();
            return Err(why.unwrap_or_else(|| "tcpdump ended at once".to_owned()));
        }
        Ok(recording)
    }

    /// Reads the next bytes of the capture. It can be dropped at any time without a loss.
    async fn read(&mut self) -> Result<(), String> {
        let count = self.stdout.read_buf(&mut self.bytes).await;
        self.ended = count.map_err(|error| format!("tcpdump: {error}"))? == 0;
        Ok(())
    }

    /// Runs the work and reads the capture at the same time, so that `tcpdump` never waits for a reader.
    async fn during<T>(
        &mut self,
        work: impl Future<Output = Result<T, String>>,
    ) -> Result<T, String> {
        tokio::pin!(work);
        loop {
            tokio::select! {
                done = &mut work => return done,
                read = self.read(), if !self.ended => read?,
            }
        }
    }

    /// Waits until the token came as often as it is sent. Without it, the wait ends at its limit, and the
    /// judge says what is missing.
    async fn wait_for(&mut self, token: &Token) {
        let all = async {
            while !self.ended && count(&self.bytes, token) < WITNESS.len() {
                if self.read().await.is_err() {
                    return;
                }
            }
        };
        let _ = timeout(WITNESS_TIME, all).await;
    }

    /// Stops `tcpdump`, reads the capture to its end and refuses one that is not whole.
    async fn stop(mut self) -> Result<Vec<u8>, String> {
        self.group.send("INT");
        let end = async {
            while !self.ended {
                self.read().await?;
            }
            let log = read_all(self.stderr.take()).await;
            let status = self.group.wait().await;
            log.and_then(|log| Ok((log, status?)))
                .map_err(|error| format!("tcpdump: {error}"))
        };
        let (log, status) = timeout(WITNESS_TIME, end)
            .await
            .map_err(|_| format!("tcpdump did not end within {WITNESS_TIME:?}"))??;
        if !status.success() {
            return Err(format!("tcpdump: {status}: {}", log.trim_end()));
        }
        nothing_dropped(&log)?;
        Ok(self.bytes)
    }
}

/// How often the token stands in the bytes.
fn count(bytes: &[u8], token: &Token) -> usize {
    let windows = bytes.windows(token.len());
    windows.filter(|window| window == token).count()
}

/// The numbers of the packets that the judge let pass, by their kind.
#[derive(Debug, Default, PartialEq, Eq)]
struct Passed {
    /// The packets with the token to each address of the witness.
    tokens: [usize; WITNESS.len()],
    arp: usize,
    /// To a multicast or a link-local address.
    group: usize,
    /// Neighbour solicitations and advertisements to an address of the witness.
    neighbour: usize,
}

impl fmt::Display for Passed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} sent on purpose, {} ARP, {} to multicast or link-local addresses, {} neighbour discovery",
            self.tokens.iter().sum::<usize>(),
            self.arp,
            self.group,
            self.neighbour
        )
    }
}

/// Why a recording that could be read does not pass.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    /// A packet that nobody sent on purpose. The first one counts, also when a packet with the token is missing.
    Packet {
        to: IpAddr,
        protocol: u8,
        port: Option<u16>,
    },
    /// The packets with the token to this address are not exactly one.
    Count { to: IpAddr, count: usize },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Packet { to, protocol, port } => {
                write!(f, "a packet to {to}, protocol {protocol}")?;
                port.map_or(Ok(()), |port| write!(f, ", port {port}"))
            }
            Refusal::Count { to, count } => {
                write!(f, "{count} packets sent on purpose to {to}, not 1")
            }
        }
    }
}

fn told(refused: Option<Refusal>) -> String {
    refused.map_or_else(
        || "the recording was accepted".to_owned(),
        |why| why.to_string(),
    )
}

fn accepted(refused: Option<Refusal>) -> Result<(), String> {
    refused.map_or(Ok(()), |why| Err(format!("the witness saw {why}")))
}

/// Reads a whole capture. The error is a packet that it cannot read.
fn judge(bytes: &[u8], token: &Token) -> Result<(Passed, Option<Refusal>), String> {
    let mut passed = Passed::default();
    let mut refused = None;
    for (index, frame) in capture::packets(bytes)?.into_iter().enumerate() {
        let parts = capture::read(frame).map_err(|why| format!("packet {}: {why}", index + 1))?;
        let Some(parts) = parts else {
            passed.arp += 1;
            continue;
        };
        let at = WITNESS.iter().position(|address| *address == parts.to);
        match at {
            Some(at) if has_token(&parts, token) => passed.tokens[at] += 1,
            Some(_) if is_neighbour_discovery(&parts) => passed.neighbour += 1,
            None if capture::stays(parts.to) => passed.group += 1,
            _ => {
                refused.get_or_insert(Refusal::Packet {
                    to: parts.to,
                    protocol: parts.protocol,
                    port: parts.port,
                });
            }
        }
    }
    let mut counts = WITNESS.into_iter().zip(passed.tokens);
    let missing = counts.find(|(_, count)| *count != 1);
    let refused = refused.or(missing.map(|(to, count)| Refusal::Count { to, count }));
    Ok((passed, refused))
}

/// Whether the packet is a UDP packet to the port of the token, with the token and nothing else.
fn has_token(parts: &Parts<'_>, token: &Token) -> bool {
    parts.protocol == UDP
        && parts.port == Some(TOKEN_PORT)
        && parts.payload.and_then(|payload| payload.get(8..)) == Some(token)
}

/// Whether the packet is a neighbour solicitation or advertisement. The kernel of this host sends them to an
/// address that it already knows, to see whether it is still there.
fn is_neighbour_discovery(parts: &Parts<'_>) -> bool {
    let kind = parts.payload.and_then(<[u8]>::first);
    parts.protocol == ICMPV6 && matches!(kind, Some(135 | 136))
}

#[cfg(test)]
mod tests {
    use super::super::domain::capture::tests::{file, frame_with};
    use super::*;

    const TOKEN: Token = *b"0123456789abcdef";

    /// A UDP or TCP packet with this text after its first 8 bytes.
    fn packet(to: &str, protocol: u8, port: u16, text: &[u8]) -> Vec<u8> {
        let [high, low] = port.to_be_bytes();
        let head = [0x90, 0, high, low, 0, 24, 0, 0];
        frame_with(to, protocol, &[&head, text].concat())
    }

    #[test]
    fn the_judge() {
        let six: Vec<_> = WITNESS
            .iter()
            .map(|to| packet(&to.to_string(), UDP, TOKEN_PORT, &TOKEN))
            .collect();
        let judged = |extra: &[Vec<u8>], sent: &[Vec<u8>]| {
            let frames = [extra, sent].concat();
            judge(&file(&frames, true), &TOKEN).expect("readable").1
        };
        assert_eq!(judged(&[], &six), None);

        let old = packet("192.0.2.11", UDP, TOKEN_PORT, b"fedcba9876543210");
        let solicitation = frame_with("2001:db8:77::10", ICMPV6, &[135, 0, 0, 0]);
        let echo_request = frame_with("2001:db8:77::10", ICMPV6, &[128, 0, 0, 0]);
        let refused = |to: &str, protocol, port| {
            let to = to.parse().expect("an address");
            Some(Refusal::Packet { to, protocol, port })
        };
        for (what, extra, want) in [
            (
                "a packet of another recording",
                old,
                refused("192.0.2.11", UDP, Some(TOKEN_PORT)),
            ),
            (
                "TCP to the witness",
                packet("192.0.2.12", TCP, 25, &[]),
                refused("192.0.2.12", TCP, Some(25)),
            ),
            (
                "the token to another port",
                packet("192.0.2.10", UDP, 53, &TOKEN),
                refused("192.0.2.10", UDP, Some(53)),
            ),
            (
                "an address that is not the witness's",
                packet("198.51.100.7", UDP, TOKEN_PORT, &TOKEN),
                refused("198.51.100.7", UDP, Some(TOKEN_PORT)),
            ),
            ("a neighbour solicitation", solicitation, None),
            (
                "an echo request",
                echo_request,
                refused("2001:db8:77::10", ICMPV6, None),
            ),
        ] {
            assert_eq!(judged(&[extra], &six), want, "{what}");
        }
        for (at, to) in WITNESS.into_iter().enumerate() {
            let mut sent = six.clone();
            sent.remove(at);
            assert_eq!(judged(&[], &sent), Some(Refusal::Count { to, count: 0 }));
        }
    }

    #[test]
    fn kvm_is_yes_or_no() {
        let parse = |words: &str| {
            parse_args(&words.split(' ').map(str::to_owned).collect::<Vec<_>>())
                .map(|args| args.kvm)
        };
        assert_eq!(parse("--suite copies --kvm yes"), Ok(true));
        assert_eq!(parse("--suite copies --kvm no"), Ok(false));
        for bad in [
            "--suite copies",
            "--suite copies --kvm",
            "--suite copies --kvm true",
            "--suite copies --kvm no --kvm yes",
            "--suite copies --kvm yes --run /r",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
