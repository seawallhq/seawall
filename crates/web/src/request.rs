//! The reading of one request, in a strict form and in a bounded time.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::{Duration, Instant};

const MAX_HEAD: usize = 16 * 1024;
const MAX_FIELDS: usize = 64;
const MAX_BODY: usize = 4 * 1024;
/// The bytes of one write. A bigger one can wait for the client more than once, each time for the
/// whole time limit.
const WRITE_PART: usize = 16 * 1024;

/// A connection with one deadline for a whole step. A time limit for each read or write alone lets
/// a client go on for good with one byte at a time.
pub(crate) struct Timed<'a> {
    stream: &'a TcpStream,
    end: Instant,
}

impl<'a> Timed<'a> {
    pub(crate) fn new(stream: &'a TcpStream, limit: Duration) -> Timed<'a> {
        Timed {
            stream,
            end: Instant::now() + limit,
        }
    }

    fn left(&self) -> io::Result<Duration> {
        let left = self.end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        Ok(left)
    }

    fn read(&mut self, part: &mut [u8]) -> io::Result<usize> {
        loop {
            self.stream.set_read_timeout(Some(self.left()?))?;
            match self.stream.read(part) {
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                other => return other,
            }
        }
    }

    pub(crate) fn write_all(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            self.stream.set_write_timeout(Some(self.left()?))?;
            match self.stream.write(&bytes[..bytes.len().min(WRITE_PART)]) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(written) => bytes = &bytes[written..],
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Ends the program's side, then reads and drops what the client still sends, at most `most`
    /// bytes. A socket that closes with unread bytes can destroy an answer that is on its way.
    pub(crate) fn close(mut self, most: usize) {
        if self.stream.shutdown(Shutdown::Write).is_err() {
            return;
        }
        let mut dropped = 0;
        let mut part = [0; 4096];
        while dropped < most {
            match self.read(&mut part) {
                Ok(0) | Err(_) => return,
                Ok(read) => dropped += read,
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Method {
    Get,
    Post,
    Other,
}

/// A field that a check of the server reads.
#[derive(Debug, PartialEq)]
pub(crate) enum Field {
    Missing,
    One(String),
    /// More than one of it. Which one counts is anybody's guess, so no check accepts it.
    Many,
}

impl Field {
    fn add(&mut self, value: &[u8]) {
        *self = match self {
            // A value that is not UTF-8 stays wrong: no check expects the replacement character.
            Field::Missing => Field::One(String::from_utf8_lossy(value).into_owned()),
            _ => Field::Many,
        };
    }
}

/// The head of a request in the form that the server takes.
#[derive(Debug)]
pub(crate) struct Head {
    pub(crate) method: Method,
    pub(crate) target: String,
    pub(crate) host: Field,
    pub(crate) origin: Field,
    pub(crate) fetch_site: Field,
    pub(crate) authorization: Field,
    length: usize,
    /// The bytes of the body that came with the head.
    body: Vec<u8>,
}

/// Why there is no request.
#[derive(Debug)]
pub(crate) enum Fault {
    /// The request gets this status.
    Status(u16),
    /// The client is gone or too slow, and gets no answer.
    Gone,
}

impl From<io::Error> for Fault {
    fn from(_: io::Error) -> Fault {
        Fault::Gone
    }
}

const BAD: Fault = Fault::Status(400);
const TOO_LARGE_HEAD: Fault = Fault::Status(431);

/// Reads the head of the request.
pub(crate) fn read_head(input: &mut Timed) -> Result<Head, Fault> {
    let mut bytes = Vec::new();
    let mut part = [0; 4096];
    loop {
        let read = input.read(&mut part)?;
        if read == 0 {
            return Err(Fault::Gone);
        }
        bytes.extend_from_slice(&part[..read]);
        if let Some(head) = parse(&bytes)? {
            return Ok(head);
        }
        if bytes.len() > MAX_HEAD {
            return Err(TOO_LARGE_HEAD);
        }
    }
}

/// Parses what came so far. `None` when the head is not whole yet.
fn parse(bytes: &[u8]) -> Result<Option<Head>, Fault> {
    let mut fields = [httparse::EMPTY_HEADER; MAX_FIELDS];
    let mut request = httparse::Request::new(&mut fields);
    let end = match request.parse(bytes) {
        Ok(httparse::Status::Complete(end)) => end,
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(httparse::Error::TooManyHeaders) => return Err(TOO_LARGE_HEAD),
        Err(_) => return Err(BAD),
    };
    if end > MAX_HEAD {
        return Err(TOO_LARGE_HEAD);
    }
    let target = request.path.unwrap_or_default();
    // HTTP/1.1 only, which is version 1 here.
    if request.version != Some(1) || !target.starts_with('/') {
        return Err(BAD);
    }
    let mut head = Head {
        method: match request.method {
            Some("GET") => Method::Get,
            Some("POST") => Method::Post,
            _ => Method::Other,
        },
        target: target.to_string(),
        host: Field::Missing,
        origin: Field::Missing,
        fetch_site: Field::Missing,
        authorization: Field::Missing,
        length: 0,
        body: bytes[end..].to_vec(),
    };
    let mut length = Field::Missing;
    for field in request.headers.iter() {
        let is = |name: &str| field.name.eq_ignore_ascii_case(name);
        if is("transfer-encoding") {
            return Err(BAD);
        } else if is("host") {
            head.host.add(field.value);
        } else if is("origin") {
            head.origin.add(field.value);
        } else if is("sec-fetch-site") {
            head.fetch_site.add(field.value);
        } else if is("authorization") {
            head.authorization.add(field.value);
        } else if is("content-length") {
            length.add(field.value);
        }
    }
    head.length = match length {
        Field::Missing if head.method != Method::Post => 0,
        Field::One(digits) if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) => {
            // Digits that are no number here are too many of them.
            digits.parse().unwrap_or(usize::MAX)
        }
        _ => return Err(BAD),
    };
    if head.length > 0 && head.method != Method::Post {
        return Err(BAD);
    }
    if head.length > MAX_BODY {
        return Err(Fault::Status(413));
    }
    // More than one request, or a body without its length.
    if head.body.len() > head.length {
        return Err(BAD);
    }
    Ok(Some(head))
}

impl Head {
    /// Reads the rest of the body. The server calls it only after its checks of the head.
    pub(crate) fn read_body(&mut self, input: &mut Timed) -> Result<&[u8], Fault> {
        let mut part = [0; 4096];
        while self.body.len() < self.length {
            let read = input.read(&mut part)?;
            if read == 0 {
                return Err(Fault::Gone);
            }
            self.body.extend_from_slice(&part[..read]);
        }
        if self.body.len() > self.length {
            return Err(BAD);
        }
        Ok(&self.body)
    }
}
