//! `seawall-model-stub`: a stand-in for the model runtime, for the tests.
//!
//! It answers `POST /<mode>/v1/chat/completions` on 127.0.0.1 and stores each request before it
//! answers. crates/modeld/README.md lists the modes.

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{self, ExitCode};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use clap::Parser;
use serde_json::{Value, json};

/// The time for a whole request.
const REQUEST_TIME: Duration = Duration::from_secs(10);
/// The most bytes of a request, head and body. The model service sends less.
const MAX_REQUEST: usize = 1024 * 1024;

/// Answers like the runtime of a model, with a given text and with faults.
#[derive(Parser)]
#[command(name = "seawall-model-stub")]
struct Args {
    /// The text of the answer in mode `ok`.
    #[arg(long, value_name = "FILE")]
    answer: PathBuf,
    /// An empty folder that gets every request.
    #[arg(long, value_name = "DIR")]
    bodies: PathBuf,
    /// The port on 127.0.0.1. With 0, the system picks a free one.
    #[arg(long, value_name = "PORT", default_value_t = 0)]
    port: u16,
}

struct Stub {
    answer: String,
    bodies: PathBuf,
    requests: AtomicU32,
}

/// A request as it came.
struct Request {
    /// The request line and the headers, with the empty line at the end.
    head: Vec<u8>,
    body: Vec<u8>,
}

/// Reads a request with a `Content-Length`, the only kind that the model service sends. `None`
/// when no whole request arrives.
fn read_request(stream: &mut TcpStream) -> io::Result<Option<Request>> {
    let deadline = Instant::now() + REQUEST_TIME;
    let mut bytes = Vec::new();
    let mut buffer = [0; 16 * 1024];
    loop {
        if let Some(end) = bytes.windows(4).position(|four| four == b"\r\n\r\n") {
            let whole = (end + 4).saturating_add(content_length(&bytes[..end]));
            if bytes.len() >= whole {
                let body = bytes[end + 4..whole].to_vec();
                bytes.truncate(end + 4);
                return Ok(Some(Request { head: bytes, body }));
            }
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || bytes.len() > MAX_REQUEST {
            return Ok(None);
        }
        stream.set_read_timeout(Some(left))?;
        match stream.read(&mut buffer) {
            Ok(0) => return Ok(None),
            Ok(n) => bytes.extend_from_slice(&buffer[..n]),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

fn content_length(head: &[u8]) -> usize {
    String::from_utf8_lossy(head)
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse().ok())
        .unwrap_or(0)
}

/// The mode of a request, the first segment of its path.
fn mode(head: &[u8]) -> Option<String> {
    let head = String::from_utf8_lossy(head);
    let path = head.strip_prefix("POST /")?.split(' ').next()?;
    path.strip_suffix("/v1/chat/completions")
        .map(str::to_string)
}

/// The body of a chat completions reply with this text. It repeats the model of the request.
fn completion(request: &[u8], text: &str) -> Vec<u8> {
    let request: Value = serde_json::from_slice(request).unwrap_or_default();
    json!({
        "id": "stub",
        "object": "chat.completion",
        "model": request["model"],
        "choices": [{
            "index": 0,
            "message": { "role": "assistant", "content": text },
            "finish_reason": "stop",
        }],
        "usage": { "prompt_tokens": 1, "completion_tokens": 1 },
    })
    .to_string()
    .into_bytes()
}

fn reply(stream: &mut TcpStream, status: &str, body: &[u8]) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)
}

impl Stub {
    /// Stores a request under the next number. The head comes last, so a reader that sees it finds
    /// both files whole.
    fn store(&self, request: &Request) -> io::Result<()> {
        let number = self.requests.fetch_add(1, Ordering::Relaxed) + 1;
        let file = |suffix: &str| self.bodies.join(format!("{number:06}.{suffix}"));
        File::create_new(file("body"))?.write_all(&request.body)?;
        let unfinished = file("part");
        File::create_new(&unfinished)?.write_all(&request.head)?;
        fs::rename(unfinished, file("head"))
    }

    fn serve(&self, mut stream: TcpStream) -> io::Result<()> {
        let Some(request) = read_request(&mut stream)? else {
            return Ok(());
        };
        if let Err(error) = self.store(&request) {
            // No answer, so that a test does not pass without its proof.
            eprintln!("seawall-model-stub: storing a request: {error}");
            process::exit(1);
        }
        let ok = "200 OK";
        match mode(&request.head).as_deref() {
            Some("ok") => reply(&mut stream, ok, &completion(&request.body, &self.answer)),
            Some("schema_break") => {
                let text = r#"{"another":"form"}"#;
                reply(&mut stream, ok, &completion(&request.body, text))
            }
            Some("bad_json") => {
                let text = "This text is not JSON.";
                reply(&mut stream, ok, &completion(&request.body, text))
            }
            Some("server_error") => {
                reply(&mut stream, "500 Internal Server Error", &[b'e'; 8 * 1024])
            }
            Some("slow") => {
                // Hold the connection until the caller closes it.
                stream.set_read_timeout(None)?;
                io::copy(&mut stream, &mut io::sink()).map(drop)
            }
            Some("huge") => reply(&mut stream, ok, &vec![b'h'; 300 * 1024]),
            Some("close") => Ok(()),
            _ => reply(&mut stream, "404 Not Found", b"{}"),
        }
    }
}

fn is_empty(folder: &Path) -> io::Result<bool> {
    Ok(fs::read_dir(folder)?.next().is_none())
}

fn run(args: Args) -> Result<(), String> {
    let answer = fs::read_to_string(&args.answer)
        .map_err(|error| format!("reading {}: {error}", args.answer.display()))?;
    let shown = args.bodies.display();
    if !is_empty(&args.bodies).map_err(|error| format!("reading {shown}: {error}"))? {
        return Err(format!("{shown} is not empty"));
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, args.port))
        .map_err(|error| format!("binding port {}: {error}", args.port))?;
    let address = listener
        .local_addr()
        .map_err(|error| format!("reading the port: {error}"))?;
    println!("listening on {address}");
    let stub = Arc::new(Stub {
        answer,
        bodies: args.bodies,
        requests: AtomicU32::new(0),
    });
    for stream in listener.incoming() {
        let stream = stream.map_err(|error| format!("accepting a connection: {error}"))?;
        let stub = Arc::clone(&stub);
        // A caller that is gone needs no answer.
        thread::spawn(move || drop(stub.serve(stream)));
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("seawall-model-stub: {error}");
            ExitCode::FAILURE
        }
    }
}
