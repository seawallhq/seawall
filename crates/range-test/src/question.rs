//! The SSH question of the case `validation`: which login methods does the server of a range machine
//! offer?
//!
//! The client makes one connection, checks the pinned host key and its signature, and sends one login
//! request with a method name that no server knows, for a user that does not exist. The server refuses
//! it and answers with the list of its methods. The client has no code for a password, for a login
//! with a key or for the method `none`: with `PermitEmptyPasswords yes`, OpenSSH takes `none` as a
//! login with an empty password.
//!
//! It is a client of its own, because russh sends only the method names that it knows. It has one
//! algorithm of each kind, and every range machine has all of them: `ecdh-sha2-nistp256`,
//! `ssh-ed25519` and `aes256-gcm@openssh.com`. It never talks to a real server.
//!
//! Each error is one of the fixed words of this file, so a log holds no text of a server.

use std::time::Duration;

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{self, ED25519};
use russh::keys::PublicKey;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufStream};
use tokio::net::TcpStream;

/// The user of the login request. No range machine has it.
pub const USER: &str = "seawall-question";
/// The method name of the login request. No server knows it.
const METHOD: &str = "seawall-question@invalid";

/// The time for the whole question.
const LIMIT: Duration = Duration::from_secs(20);
/// The most bytes of one packet.
const MAX_PACKET: usize = 40_000;
/// The most lines before the version line of the server, and the most bytes of each.
const MAX_LINES: usize = 20;
const MAX_LINE: u64 = 1024;
/// The most messages that the client skips in one connection.
const MAX_SKIPPED: usize = 20;

const VERSION: &str = "SSH-2.0-seawall_range_question";
const KEX: &str = "ecdh-sha2-nistp256";
const HOST_KEY: &str = "ssh-ed25519";
const CIPHER: &str = "aes256-gcm@openssh.com";
/// The cipher checks each packet itself, so no side uses this name.
const MAC: &str = "hmac-sha2-256";

// The numbers of the messages (RFC 4250, 4.1.2).
const DISCONNECT: u8 = 1;
const IGNORE: u8 = 2;
const DEBUG: u8 = 4;
const SERVICE_REQUEST: u8 = 5;
const SERVICE_ACCEPT: u8 = 6;
const KEXINIT: u8 = 20;
const NEWKEYS: u8 = 21;
const KEX_ECDH_INIT: u8 = 30;
const KEX_ECDH_REPLY: u8 = 31;
const USERAUTH_REQUEST: u8 = 50;
const USERAUTH_FAILURE: u8 = 51;
const USERAUTH_BANNER: u8 = 53;

// The errors.
const NO_CONNECTION: &str = "no-connection";
const CONNECTION_ENDED: &str = "connection-ended";
const TIME_OVER: &str = "time-over";
const BAD_VERSION: &str = "bad-version";
const BAD_PACKET: &str = "bad-packet";
const UNEXPECTED: &str = "unexpected-message";
const NO_ALGORITHM: &str = "no-common-algorithm";
pub const OTHER_HOST_KEY: &str = "other-host-key";
const BAD_SIGNATURE: &str = "bad-signature";
const CRYPTO: &str = "crypto-failed";

type Result<T> = std::result::Result<T, &'static str>;

/// The login methods that the server on the port offers. Nothing is tried a second time.
pub async fn ask(host: &str, port: u16, pin: &PublicKey) -> Result<Vec<String>> {
    let pin = pin.to_bytes().map_err(|_| OTHER_HOST_KEY)?;
    let question = async {
        let stream = TcpStream::connect((host, port))
            .await
            .map_err(|_| NO_CONNECTION)?;
        stream.set_nodelay(true).map_err(|_| NO_CONNECTION)?;
        methods(stream, &pin).await
    };
    tokio::time::timeout(LIMIT, question)
        .await
        .unwrap_or(Err(TIME_OVER))
}

/// The question on an open connection. `pin` is the host key as the server sends it.
async fn methods<S>(stream: S, pin: &[u8]) -> Result<Vec<String>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut wire = Wire {
        stream: BufStream::new(stream),
        keys: None,
        skipped: 0,
    };
    wire.stream
        .write_all(format!("{VERSION}\r\n").as_bytes())
        .await
        .map_err(|_| CONNECTION_ENDED)?;
    let own_init = kexinit()?;
    wire.send(&own_init).await?;
    let version = wire.version().await?;
    let init = wire.expect(KEXINIT).await?;
    supports(&init)?;

    let private =
        EphemeralPrivateKey::generate(&ECDH_P256, &SystemRandom::new()).map_err(|_| CRYPTO)?;
    let public = private.compute_public_key().map_err(|_| CRYPTO)?;
    let mut message = vec![KEX_ECDH_INIT];
    put(&mut message, public.as_ref());
    wire.send(&message).await?;

    let reply = wire.expect(KEX_ECDH_REPLY).await?;
    let mut fields = Fields(&reply[1..]);
    let (host_key, point, signed) = (fields.string()?, fields.string()?, fields.string()?);
    fields.end()?;
    if host_key != pin {
        return Err(OTHER_HOST_KEY);
    }
    let shared = agree_ephemeral(private, &UnparsedPublicKey::new(&ECDH_P256, point), |s| {
        s.to_vec()
    })
    .map_err(|_| CRYPTO)?;
    let mut secret = Vec::new();
    put_number(&mut secret, &shared);
    let mut exchange = Vec::new();
    for part in [
        VERSION.as_bytes(),
        &version,
        &own_init,
        &init,
        host_key,
        public.as_ref(),
        point,
    ] {
        put(&mut exchange, part);
    }
    exchange.extend_from_slice(&secret);
    let hash = digest(&SHA256, &exchange);
    // The key is public, so any machine can show it. Only its owner can sign this exchange.
    verify(host_key, signed, hash.as_ref())?;

    wire.send(&[NEWKEYS]).await?;
    wire.expect(NEWKEYS).await?;
    let key = |letter: u8| {
        // The session id is the hash of the first exchange, and there is no other one.
        let parts = [&secret, hash.as_ref(), &[letter], hash.as_ref()].concat();
        digest(&SHA256, &parts)
    };
    wire.keys = Some(Keys {
        out: Direction::new(key(b'C').as_ref(), key(b'A').as_ref())?,
        back: Direction::new(key(b'D').as_ref(), key(b'B').as_ref())?,
    });

    let mut message = vec![SERVICE_REQUEST];
    put(&mut message, b"ssh-userauth");
    wire.send(&message).await?;
    wire.expect(SERVICE_ACCEPT).await?;

    let mut message = vec![USERAUTH_REQUEST];
    for part in [USER, "ssh-connection", METHOD] {
        put(&mut message, part.as_bytes());
    }
    wire.send(&message).await?;
    let failure = wire.expect(USERAUTH_FAILURE).await?;
    let mut fields = Fields(&failure[1..]);
    let list = fields.string()?;
    if fields.0.len() != 1 {
        return Err(BAD_PACKET);
    }
    let list = std::str::from_utf8(list).map_err(|_| BAD_PACKET)?;

    // The answer is here, so a server that is gone by now changes nothing.
    let mut message = vec![DISCONNECT];
    message.extend_from_slice(&11u32.to_be_bytes());
    put(&mut message, b"");
    put(&mut message, b"");
    let _ = wire.send(&message).await;
    Ok(list
        .split(',')
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect())
}

/// The first message of the client: one algorithm of each kind.
fn kexinit() -> Result<Vec<u8>> {
    let mut message = vec![KEXINIT];
    let mut cookie = [0; 16];
    SystemRandom::new().fill(&mut cookie).map_err(|_| CRYPTO)?;
    message.extend_from_slice(&cookie);
    for names in [
        KEX, HOST_KEY, CIPHER, CIPHER, MAC, MAC, "none", "none", "", "",
    ] {
        put(&mut message, names.as_bytes());
    }
    // No guessed packet follows, and a reserved number.
    message.extend_from_slice(&[0; 5]);
    Ok(message)
}

/// Whether the first message of the server has the algorithms of the client.
fn supports(init: &[u8]) -> Result<()> {
    let mut fields = Fields(init.get(17..).ok_or(BAD_PACKET)?);
    for name in [KEX, HOST_KEY, CIPHER, CIPHER] {
        let names = fields.string()?;
        if !names.split(|&c| c == b',').any(|n| n == name.as_bytes()) {
            return Err(NO_ALGORITHM);
        }
    }
    Ok(())
}

/// Checks the signature of the host key over the hash of the exchange.
fn verify(host_key: &[u8], signed: &[u8], hash: &[u8]) -> Result<()> {
    let mut key = Fields(host_key);
    let mut signed = Fields(signed);
    if key.string()? != HOST_KEY.as_bytes() || signed.string()? != HOST_KEY.as_bytes() {
        return Err(BAD_SIGNATURE);
    }
    let (key, signature) = (key.string()?, signed.string()?);
    signed.end()?;
    signature::UnparsedPublicKey::new(&ED25519, key)
        .verify(hash, signature)
        .map_err(|_| BAD_SIGNATURE)
}

/// Appends a string of the protocol: its length and its bytes.
fn put(message: &mut Vec<u8>, bytes: &[u8]) {
    message.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    message.extend_from_slice(bytes);
}

/// Appends a number that is not negative: no zero byte in front, but one before a set top bit.
fn put_number(message: &mut Vec<u8>, bytes: &[u8]) {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let mut number = bytes[start..].to_vec();
    if number.first().is_some_and(|b| b & 0x80 != 0) {
        number.insert(0, 0);
    }
    put(message, &number);
}

/// The fields of a message that are not read yet.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn string(&mut self) -> Result<&'a [u8]> {
        let (length, rest) = self.0.split_first_chunk::<4>().ok_or(BAD_PACKET)?;
        let length = u32::from_be_bytes(*length) as usize;
        let (string, rest) = rest.split_at_checked(length).ok_or(BAD_PACKET)?;
        self.0 = rest;
        Ok(string)
    }

    fn end(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(BAD_PACKET)
        }
    }
}

/// The key of one direction, with the counter of its packets.
struct Direction {
    key: LessSafeKey,
    fixed: [u8; 4],
    count: u64,
}

impl Direction {
    /// The key and the first nonce, each from the start of a derived hash.
    fn new(key: &[u8], nonce: &[u8]) -> Result<Direction> {
        let key = UnboundKey::new(&AES_256_GCM, key).map_err(|_| CRYPTO)?;
        let (fixed, rest) = nonce.split_first_chunk::<4>().ok_or(CRYPTO)?;
        let count = rest.first_chunk::<8>().ok_or(CRYPTO)?;
        Ok(Direction {
            key: LessSafeKey::new(key),
            fixed: *fixed,
            count: u64::from_be_bytes(*count),
        })
    }

    /// The nonce of the next packet (RFC 5647, 7.1).
    fn nonce(&mut self) -> Nonce {
        let mut nonce = [0; 12];
        nonce[..4].copy_from_slice(&self.fixed);
        nonce[4..].copy_from_slice(&self.count.to_be_bytes());
        self.count = self.count.wrapping_add(1);
        Nonce::assume_unique_for_key(nonce)
    }
}

struct Keys {
    out: Direction,
    back: Direction,
}

/// The connection: packets in clear text first, and with the keys once they are there.
struct Wire<S: tokio::io::AsyncRead + tokio::io::AsyncWrite> {
    stream: BufStream<S>,
    keys: Option<Keys>,
    skipped: usize,
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> Wire<S> {
    /// The version line of the server without its line end. Other lines can come before it.
    async fn version(&mut self) -> Result<Vec<u8>> {
        for _ in 0..=MAX_LINES {
            let mut line = Vec::new();
            (&mut self.stream)
                .take(MAX_LINE)
                .read_until(b'\n', &mut line)
                .await
                .map_err(|_| CONNECTION_ENDED)?;
            if line.is_empty() {
                return Err(CONNECTION_ENDED);
            }
            let Some(text) = line.strip_suffix(b"\n") else {
                return Err(BAD_VERSION);
            };
            let text = text.strip_suffix(b"\r").unwrap_or(text);
            if text.starts_with(b"SSH-2.0-") {
                return Ok(text.to_vec());
            }
            if text.starts_with(b"SSH-") {
                return Err(BAD_VERSION);
            }
        }
        Err(BAD_VERSION)
    }

    async fn send(&mut self, message: &[u8]) -> Result<()> {
        // The cipher leaves the length in clear text, so only the rest fills whole blocks then.
        let (block, before) = if self.keys.is_some() { (16, 1) } else { (8, 5) };
        let mut padding = block - (before + message.len()) % block;
        if padding < 4 {
            padding += block;
        }
        let length = ((1 + message.len() + padding) as u32).to_be_bytes();
        let mut body = vec![padding as u8];
        body.extend_from_slice(message);
        body.resize(body.len() + padding, 0);
        if let Some(keys) = &mut self.keys {
            let nonce = keys.out.nonce();
            keys.out
                .key
                .seal_in_place_append_tag(nonce, Aad::from(length), &mut body)
                .map_err(|_| CRYPTO)?;
        }
        let write = async {
            self.stream.write_all(&length).await?;
            self.stream.write_all(&body).await?;
            self.stream.flush().await
        };
        write.await.map_err(|_| CONNECTION_ENDED)
    }

    /// The next packet without its padding. It is never empty.
    async fn packet(&mut self) -> Result<Vec<u8>> {
        let mut length = [0; 4];
        self.stream
            .read_exact(&mut length)
            .await
            .map_err(|_| CONNECTION_ENDED)?;
        let size = u32::from_be_bytes(length) as usize;
        if size > MAX_PACKET {
            return Err(BAD_PACKET);
        }
        let tag = self.keys.as_ref().map_or(0, |_| AES_256_GCM.tag_len());
        let mut body = vec![0; size + tag];
        self.stream
            .read_exact(&mut body)
            .await
            .map_err(|_| CONNECTION_ENDED)?;
        if let Some(keys) = &mut self.keys {
            let nonce = keys.back.nonce();
            keys.back
                .key
                .open_in_place(nonce, Aad::from(length), &mut body)
                .map_err(|_| BAD_PACKET)?;
            body.truncate(size);
        }
        let padding = usize::from(*body.first().ok_or(BAD_PACKET)?);
        match size.checked_sub(padding) {
            Some(end) if end > 1 => Ok(body[1..end].to_vec()),
            _ => Err(BAD_PACKET),
        }
    }

    /// The next message, which must have this number. A server can send a few others at any time,
    /// such as the banner before the list.
    async fn expect(&mut self, number: u8) -> Result<Vec<u8>> {
        loop {
            let message = self.packet().await?;
            match message[0] {
                got if got == number => return Ok(message),
                IGNORE | DEBUG | USERAUTH_BANNER if self.skipped < MAX_SKIPPED => {
                    self.skipped += 1;
                }
                DISCONNECT => return Err(CONNECTION_ENDED),
                _ => return Err(UNEXPECTED),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use russh::keys::{Algorithm, PrivateKey};
    use russh::server::{self, Auth, PublicKeyOffer};
    use russh::{MethodKind, MethodSet, Preferred};
    use tokio::io::DuplexStream;

    use super::*;

    /// A server that notes each login that it knows, and when the first login request comes.
    #[derive(Clone, Default)]
    struct Noted(Arc<Mutex<Vec<&'static str>>>);

    impl Noted {
        fn note(&self, what: &'static str) -> std::result::Result<Auth, russh::Error> {
            self.0.lock().unwrap().push(what);
            Ok(Auth::reject())
        }
    }

    impl server::Handler for Noted {
        type Error = russh::Error;

        async fn authentication_banner(
            &mut self,
        ) -> std::result::Result<Option<String>, russh::Error> {
            self.note("a login request")?;
            Ok(Some("publickey,password\n".to_string()))
        }

        async fn auth_none(&mut self, _: &str) -> std::result::Result<Auth, russh::Error> {
            self.note("none")
        }

        async fn auth_password(
            &mut self,
            _: &str,
            _: &str,
        ) -> std::result::Result<Auth, russh::Error> {
            self.note("a password")
        }

        async fn auth_publickey_offered(
            &mut self,
            _: &str,
            _: PublicKeyOffer<'_>,
        ) -> std::result::Result<Auth, russh::Error> {
            self.note("a key")
        }

        async fn auth_keyboard_interactive<'a>(
            &'a mut self,
            _: &str,
            _: &str,
            _: Option<server::Response<'a>>,
        ) -> std::result::Result<Auth, russh::Error> {
            self.note("keyboard-interactive")
        }
    }

    fn key() -> PrivateKey {
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
    }

    /// Asks a server with this host key, and gives the answer and what the server noted. `between`
    /// gets the server's side and gives the client's.
    fn asked(
        host_key: &PrivateKey,
        pin: &PublicKey,
        between: fn(DuplexStream) -> DuplexStream,
    ) -> (Result<Vec<String>>, Vec<&'static str>) {
        let config = server::Config {
            keys: vec![host_key.clone()],
            methods: MethodSet::from(&[MethodKind::PublicKey, MethodKind::KeyboardInteractive][..]),
            auth_rejection_time: Duration::ZERO,
            preferred: Preferred {
                kex: crate::KEX_ORDER.into(),
                ..Preferred::DEFAULT
            },
            ..Default::default()
        };
        let noted = Noted::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let answer = runtime.block_on(async {
            let (client, server) = tokio::io::duplex(64 * 1024);
            let session = server::run_stream(Arc::new(config), server, noted.clone());
            let pin = pin.to_bytes().unwrap();
            let question = methods(between(client), &pin);
            let both = async { tokio::join!(session, question) };
            let (session, answer) = tokio::time::timeout(LIMIT, both)
                .await
                .expect("the question ends");
            drop(session);
            answer
        });
        let noted = noted.0.lock().unwrap().clone();
        (answer, noted)
    }

    #[test]
    fn the_question_gives_the_list_and_tries_no_login() {
        let key = key();
        let (answer, noted) = asked(&key, key.public_key(), |stream| stream);
        let list = ["publickey", "keyboard-interactive"].map(str::to_string);
        assert_eq!(answer, Ok(list.to_vec()));
        assert_eq!(noted, ["a login request"]);
    }

    #[test]
    fn another_host_key_gets_no_login_request() {
        let (answer, noted) = asked(&key(), key().public_key(), |stream| stream);
        assert_eq!(answer, Err(OTHER_HOST_KEY));
        assert!(noted.is_empty(), "{noted:?}");
    }

    /// Changes the last byte of the signature. The server sends its version line, its first packet
    /// and then the packet with the signature, all in clear text.
    fn wrong_signature(server: DuplexStream) -> DuplexStream {
        async fn packet(from: &mut (impl AsyncReadExt + Unpin)) -> Vec<u8> {
            let length = from.read_u32().await.unwrap();
            let mut packet = length.to_be_bytes().to_vec();
            packet.resize(4 + length as usize, 0);
            from.read_exact(&mut packet[4..]).await.unwrap();
            packet
        }
        let (near, far) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let (from, mut to_server) = tokio::io::split(server);
            let (mut from_client, mut to) = tokio::io::split(far);
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut from_client, &mut to_server).await;
            });
            let mut from = tokio::io::BufReader::new(from);
            let mut start = Vec::new();
            from.read_until(b'\n', &mut start).await.unwrap();
            start.extend(packet(&mut from).await);
            // The client sends its half of the exchange only after these.
            to.write_all(&start).await.unwrap();
            let mut reply = packet(&mut from).await;
            assert_eq!(reply[5], KEX_ECDH_REPLY);
            let end = reply.len() - usize::from(reply[4]);
            reply[end - 1] ^= 1;
            to.write_all(&reply).await.unwrap();
            let _ = tokio::io::copy(&mut from, &mut to).await;
        });
        near
    }

    #[test]
    fn a_wrong_signature_of_the_right_key_gets_no_login_request() {
        let key = key();
        let (answer, noted) = asked(&key, key.public_key(), wrong_signature);
        assert_eq!(answer, Err(BAD_SIGNATURE));
        assert!(noted.is_empty(), "{noted:?}");
    }
}
