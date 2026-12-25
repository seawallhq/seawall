//! A fake lookup service on a Unix socket. The test accepts each connection itself and decides what
//! comes back, so it needs no DNS server and no hook of the feature `test-ranges`.

use std::path::Path;

use domain::line::{Line, read_line};
use domain::lookup::{MAX_REQUEST, Request, Response, parse_request};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

/// The listening service. Its socket file stays when it is dropped, as after a kill.
pub struct FakeLookup(UnixListener);

impl FakeLookup {
    /// Listens at the path, in place of a socket that an earlier service left there.
    pub fn bind(path: &Path) -> Self {
        let _ = std::fs::remove_file(path);
        FakeLookup(UnixListener::bind(path).expect("bind"))
    }

    /// Accepts the next connection with a request and reads its line, as the service does.
    ///
    /// A connection that closes with no byte is no request: a gateway that is killed between its
    /// connect and its write leaves one. A line that is cut fails the test.
    pub async fn accept(&self) -> Call {
        loop {
            let (stream, _) = self.0.accept().await.expect("accept");
            let mut stream = BufReader::new(stream);
            match read_line(&mut stream, MAX_REQUEST).await.expect("read") {
                Line::Whole(line) => {
                    return Call {
                        request: parse_request(&line).expect("a request"),
                        stream,
                    };
                }
                Line::End => {}
                line => panic!("no request line: {line:?}"),
            }
        }
    }
}

/// One connection whose request has arrived. It closes when it is dropped.
pub struct Call {
    pub request: Request,
    stream: BufReader<UnixStream>,
}

impl Call {
    /// Sends bytes. The client can close first, so an error is no failure of the test.
    pub async fn send(&mut self, bytes: &[u8]) {
        let _ = self.stream.write_all(bytes).await;
    }

    /// Sends a response line.
    pub async fn answer(&mut self, response: &Response) {
        let line = response.to_line().expect("line");
        self.send(format!("{line}\n").as_bytes()).await;
    }

    /// Waits until the client closes its side. More bytes of the client fail the test.
    pub async fn closed(&mut self) {
        // A reset is a close too.
        let more = self.stream.fill_buf().await.unwrap_or_default();
        assert!(more.is_empty(), "the client sent more than its line");
    }
}
