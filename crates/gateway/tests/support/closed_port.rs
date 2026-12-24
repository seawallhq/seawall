//! A port that refuses each connection.

use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};

/// A port on 127.0.0.1 that nothing listens on, while the value lives. It is the port of the
/// server's side of an open connection whose listener is closed, so no other program can get it. A
/// port that was only freed can belong to another test a moment later. The client's side does not
/// do: Linux can give its port to a client that connects to it, and that client reaches itself.
pub struct ClosedPort {
    address: SocketAddr,
    _client: TcpStream,
    _server: TcpStream,
}

impl ClosedPort {
    pub fn new() -> ClosedPort {
        ClosedPort::close(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port"))
    }

    /// Closes the listener and keeps its port.
    pub fn close(listener: TcpListener) -> ClosedPort {
        let address = listener.local_addr().expect("an address");
        let client = TcpStream::connect(address).expect("a connection");
        let own = client.local_addr().expect("an address");
        // Connections that came before can still wait in the backlog.
        let server = loop {
            let (server, peer) = listener.accept().expect("the connection");
            if peer == own {
                break server;
            }
        };
        ClosedPort {
            address,
            _client: client,
            _server: server,
        }
    }

    pub fn port(&self) -> u16 {
        self.address.port()
    }
}
