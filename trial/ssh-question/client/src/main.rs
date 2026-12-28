//! The throwaway client of the trial. Usage:
//!
//!     trial-client selftest <patched|own>
//!     trial-client ask <release> <patched|own>
//!     trial-client login <release>
//!
//! `ask` sends one login request with a method name that no server knows, for a user that does not
//! exist, and prints the list of methods of the answer. `login` signs in with the read key of the range
//! and reads the fact `ssh_password_login`. `selftest` does the same against a server inside this process.
//!
//! The user, the method and the command are constants, and the machine is one of four on 127.0.0.1. The client
//! sends no password and no `none`. It prints fixed words, method names and milliseconds only.

mod own;

use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use russh::client::{self, AuthResult, Handle};
use russh::keys::{
    PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate, load_secret_key,
};
use russh::server::{self, Auth, VerifiedPublicKey};
use russh::{ChannelMsg, Disconnect};

/// The user of the question, which no machine has.
const QUESTION_USER: &str = "seawall-question";
const READ_USER: &str = "seawall-read";
const FACT: &str = "inspect ssh_password_login";
const LIMIT: Duration = Duration::from_secs(20);

/// The method names that the output can have. Any other name counts as `other`.
const KNOWN: [&str; 6] = [
    "publickey",
    "password",
    "keyboard-interactive",
    "hostbased",
    "gssapi-with-mic",
    "gssapi-keyex",
];

type Step<T> = Result<T, &'static str>;

struct Pin(PublicKey);

impl client::Handler for Pin {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, russh::Error> {
        Ok(match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.key_data() == self.0.key_data(),
            PublicKeyOrCertificate::Certificate(_) => false,
        })
    }
}

/// The planted machine of the release and its port in range/machines.toml.
fn machine(release: &str) -> Option<(&'static str, u16)> {
    Some(match release {
        "debian-13" => ("debian-planted", 2201),
        "ubuntu-24.04" => ("ubuntu-planted", 2203),
        "debian-12" => ("debian12-planted", 2207),
        "ubuntu-22.04" => ("ubuntu2204-planted", 2210),
        _ => return None,
    })
}

async fn connect(address: SocketAddr, pin: &PublicKey) -> Step<Handle<Pin>> {
    let config = Arc::new(client::Config {
        inactivity_timeout: Some(LIMIT),
        nodelay: true,
        ..Default::default()
    });
    client::connect(config, address, Pin(pin.clone()))
        .await
        .map_err(|_| "connect")
}

/// The question through the changed copy of russh, whose request `none` has the unknown name.
async fn ask_patched(address: SocketAddr, pin: &PublicKey) -> Step<Vec<String>> {
    let mut handle = connect(address, pin).await?;
    let answer = handle
        .authenticate_none(QUESTION_USER)
        .await
        .map_err(|_| "answer")?;
    let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
    match answer {
        AuthResult::Failure {
            remaining_methods, ..
        } => Ok(remaining_methods.iter().map(String::from).collect()),
        AuthResult::Success => Err("accepted"),
    }
}

/// The question through the small client of `own.rs`.
fn ask_own(address: SocketAddr, pin: &PublicKey) -> Step<Vec<String>> {
    let stream = TcpStream::connect_timeout(&address, LIMIT).map_err(|_| "connect")?;
    for set in [TcpStream::set_read_timeout, TcpStream::set_write_timeout] {
        set(&stream, Some(LIMIT)).map_err(|_| "connect")?;
    }
    let host_key = pin.to_bytes().map_err(|_| "host-key")?;
    own::ask(stream, &host_key, QUESTION_USER)
}

async fn ask(way: &str, address: SocketAddr, pin: &PublicKey) -> Step<Vec<String>> {
    let call = async {
        match way {
            "patched" => ask_patched(address, pin).await,
            "own" => {
                let pin = pin.clone();
                tokio::task::spawn_blocking(move || ask_own(address, &pin))
                    .await
                    .map_err(|_| "panic")?
            }
            _ => Err("usage"),
        }
    };
    tokio::time::timeout(LIMIT, call)
        .await
        .unwrap_or(Err("timeout"))
}

async fn sign_in(address: SocketAddr, pin: &PublicKey, key: PrivateKey) -> Step<Handle<Pin>> {
    let mut handle = connect(address, pin).await?;
    let auth = handle
        .authenticate_publickey(READ_USER, PrivateKeyWithHashAlg::new(Arc::new(key), None))
        .await
        .map_err(|_| "sign-in")?;
    if auth.success() {
        Ok(handle)
    } else {
        Err("refused")
    }
}

/// Signs in with the read key and reads the fact: `enabled`, `disabled` or `other`.
async fn login(address: SocketAddr, pin: &PublicKey, key: PrivateKey) -> Step<&'static str> {
    let handle = sign_in(address, pin, key).await?;
    let mut channel = handle.channel_open_session().await.map_err(|_| "channel")?;
    channel.exec(true, FACT).await.map_err(|_| "exec")?;
    let _ = channel.eof().await;
    let mut out = Vec::new();
    while let Some(message) = channel.wait().await {
        if let ChannelMsg::Data { ref data } = message {
            out.extend_from_slice(data);
        }
    }
    let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
    Ok(match out.trim_ascii() {
        b"enabled" => "enabled",
        b"disabled" => "disabled",
        _ => "other",
    })
}

/// The server of the self-test. It counts the calls of its login functions.
#[derive(Clone, Default)]
struct Counter {
    keys: Arc<AtomicUsize>,
    others: Arc<AtomicUsize>,
}

impl server::Handler for Counter {
    type Error = russh::Error;

    async fn auth_none(&mut self, _: &str) -> Result<Auth, russh::Error> {
        self.others.fetch_add(1, Ordering::SeqCst);
        Ok(Auth::reject())
    }

    async fn auth_password(&mut self, _: &str, _: &str) -> Result<Auth, russh::Error> {
        self.others.fetch_add(1, Ordering::SeqCst);
        Ok(Auth::reject())
    }

    async fn auth_publickey(
        &mut self,
        _: &str,
        _: VerifiedPublicKey<'_>,
    ) -> Result<Auth, russh::Error> {
        self.keys.fetch_add(1, Ordering::SeqCst);
        Ok(Auth::Accept)
    }
}

/// Two fixed test keys, made from the numbers 1 and 2. They open nothing outside the self-test.
fn test_key(number: u8) -> PrivateKey {
    use russh::keys::ssh_key::private::Ed25519Keypair;
    PrivateKey::from(Ed25519Keypair::from_seed(&[number; 32]))
}

/// The way gets a list with `password`, calls no login function of the server and refuses another host
/// key. The key login calls one, so the counter works.
async fn selftest(way: &str) -> Step<()> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|_| "listen")?;
    let address = listener.local_addr().map_err(|_| "listen")?;
    let counter = Counter::default();
    let config = Arc::new(server::Config {
        keys: vec![test_key(1)],
        ..Default::default()
    });
    let handler = counter.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (config, handler) = (config.clone(), handler.clone());
            tokio::spawn(async move {
                if let Ok(session) = server::run_stream(config, stream, handler).await {
                    let _ = session.await;
                }
            });
        }
    });
    let pin = test_key(1).public_key().clone();
    let methods = ask(way, address, &pin).await?;
    if !methods.iter().any(|name| name == "password") {
        return Err("no-list");
    }
    if ask(way, address, test_key(2).public_key()).await.is_ok() {
        return Err("host-key-not-checked");
    }
    if counter.others.load(Ordering::SeqCst) + counter.keys.load(Ordering::SeqCst) != 0 {
        return Err("login-function-called");
    }
    sign_in(address, &pin, test_key(2)).await?;
    if counter.keys.load(Ordering::SeqCst) == 0 {
        return Err("counter-does-not-count");
    }
    Ok(())
}

/// The names as one word: the known ones in the order of the server, and the number of the others.
fn printed(methods: &[String]) -> String {
    let known: Vec<&str> = methods
        .iter()
        .map(String::as_str)
        .filter(|name| KNOWN.contains(name))
        .collect();
    let other = methods.len() - known.len();
    let list = if known.is_empty() {
        "-".to_string()
    } else {
        known.join(",")
    };
    format!("methods={list} other={other}")
}

/// The address, the pinned host key and the run folder of the release.
fn target(release: &str) -> Step<(SocketAddr, PublicKey, PathBuf)> {
    if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") {
        return Err("not-on-the-runner");
    }
    let (name, port) = machine(release).ok_or("usage")?;
    let run = PathBuf::from(std::env::var_os("SEAWALL_RANGE_DIR").ok_or("no-range")?).join("run");
    let line = std::fs::read_to_string(run.join(format!("{name}.host_key.pub")))
        .map_err(|_| "no-host-key")?;
    let pin = PublicKey::from_openssh(line.trim()).map_err(|_| "no-host-key")?;
    Ok((SocketAddr::from(([127, 0, 0, 1], port)), pin, run))
}

async fn run(args: &[&str]) -> Step<String> {
    match args {
        ["selftest", way] => selftest(way).await.map(|()| "selftest=ok".to_string()),
        ["ask", release, way] => {
            let (address, pin, _) = target(release)?;
            let start = Instant::now();
            let methods = ask(way, address, &pin).await?;
            let ms = start.elapsed().as_millis();
            Ok(format!("{} ms={ms}", printed(&methods)))
        }
        ["login", release] => {
            let (address, pin, run) = target(release)?;
            let key = load_secret_key(run.join("read_key"), None).map_err(|_| "no-key")?;
            let start = Instant::now();
            let fact = tokio::time::timeout(LIMIT, login(address, &pin, key))
                .await
                .unwrap_or(Err("timeout"))?;
            Ok(format!("fact={fact} ms={}", start.elapsed().as_millis()))
        }
        _ => Err("usage"),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the runtime starts");
    match runtime.block_on(run(&args)) {
        Ok(line) => println!("{line}"),
        Err(step) => {
            println!("error={step}");
            std::process::exit(1);
        }
    }
}
