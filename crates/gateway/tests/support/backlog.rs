//! A socket whose process accepts nothing and whose backlog is full. Only Linux tells it from a stale
//! socket: macOS refuses the connect.

use std::io::ErrorKind;
use std::path::Path;

use tokio::net::{UnixListener, UnixSocket, UnixStream};

/// Listens at the path and fills the backlog. It needs a tokio runtime. The backlog stays full while
/// the returned value lives.
pub async fn full_backlog(path: &Path) -> (UnixListener, Vec<UnixStream>) {
    let socket = UnixSocket::new_stream().expect("a socket");
    socket.bind(path).expect("bind");
    let listener = socket.listen(1).expect("listen");
    let mut waiting = Vec::new();
    loop {
        match UnixStream::connect(path).await {
            Ok(stream) => waiting.push(stream),
            Err(error) if error.kind() == ErrorKind::WouldBlock => return (listener, waiting),
            Err(error) => panic!("filling the backlog: {error}"),
        }
        assert!(waiting.len() < 100, "the backlog does not fill");
    }
}
