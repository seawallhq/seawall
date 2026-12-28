//! A small SSH client that can only ask the question: `curve25519-sha256`, `ssh-ed25519` and
//! `aes256-gcm@openssh.com` with `ring`, as RFC 4253, RFC 4252, RFC 8731 and RFC 5647 say. It has no code
//! for a password, a key or `none`.

use std::io::{Read, Write};
use std::net::TcpStream;

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey as Peer, X25519, agree_ephemeral};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ED25519, UnparsedPublicKey};

use super::Step;

/// The method name of the question. It has an @, so no standard can give it a meaning.
const METHOD: &[u8] = b"seawall-question@invalid";
const VERSION: &[u8] = b"SSH-2.0-seawall_trial";
const MAX_PACKET: usize = 40_000;
const TAG: usize = 16;

fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The string at the start of `rest`, which then starts after it.
fn take<'a>(rest: &mut &'a [u8]) -> Step<&'a [u8]> {
    let (len, tail) = rest.split_first_chunk::<4>().ok_or("form")?;
    let len = u32::from_be_bytes(*len) as usize;
    let (value, tail) = tail.split_at_checked(len).ok_or("form")?;
    *rest = tail;
    Ok(value)
}

/// The number as an SSH mpint.
fn put_mpint(out: &mut Vec<u8>, number: &[u8]) {
    let start = number.iter().position(|b| *b != 0).unwrap_or(number.len());
    let mut value = Vec::new();
    if number.get(start).is_some_and(|b| b & 0x80 != 0) {
        value.push(0);
    }
    value.extend_from_slice(&number[start..]);
    put(out, &value);
}

/// The padding that makes `before` bytes and itself a multiple of `block`, at least 4 bytes.
fn padding(before: usize, block: usize) -> usize {
    let pad = block - before % block;
    if pad < 4 { pad + block } else { pad }
}

/// One direction of the encrypted connection.
struct Cipher {
    key: LessSafeKey,
    nonce: [u8; 12],
}

impl Cipher {
    fn new(key: &[u8], iv: &[u8]) -> Step<Cipher> {
        let key = UnboundKey::new(&AES_256_GCM, key).map_err(|_| "cipher")?;
        let nonce = iv[..12].try_into().map_err(|_| "cipher")?;
        Ok(Cipher {
            key: LessSafeKey::new(key),
            nonce,
        })
    }

    /// The nonce of the next packet: 4 fixed bytes and a counter of 8 bytes.
    fn next(&mut self) -> Nonce {
        let nonce = Nonce::assume_unique_for_key(self.nonce);
        let (_, counter) = self.nonce.split_last_chunk_mut::<8>().expect("12 bytes");
        *counter = u64::from_be_bytes(*counter).wrapping_add(1).to_be_bytes();
        nonce
    }
}

struct Connection {
    stream: TcpStream,
    /// To the server, and from it, once the keys are in use.
    ciphers: Option<(Cipher, Cipher)>,
}

impl Connection {
    fn read(&mut self, len: usize) -> Step<Vec<u8>> {
        let mut buf = vec![0; len];
        self.stream.read_exact(&mut buf).map_err(|_| "read")?;
        Ok(buf)
    }

    fn send(&mut self, payload: &[u8]) -> Step<()> {
        // The length is outside the blocks of AES-GCM, and inside those of a packet without a cipher.
        let pad = match self.ciphers {
            Some(_) => padding(1 + payload.len(), 16),
            None => padding(5 + payload.len(), 8),
        };
        let mut body = vec![pad as u8];
        body.extend_from_slice(payload);
        body.resize(body.len() + pad, 0);
        let len = (body.len() as u32).to_be_bytes();
        if let Some((cipher, _)) = &mut self.ciphers {
            let nonce = cipher.next();
            cipher
                .key
                .seal_in_place_append_tag(nonce, Aad::from(len), &mut body)
                .map_err(|_| "cipher")?;
        }
        let packet = [&len[..], &body].concat();
        self.stream.write_all(&packet).map_err(|_| "write")
    }

    fn receive(&mut self) -> Step<Vec<u8>> {
        let len: [u8; 4] = self.read(4)?.try_into().map_err(|_| "form")?;
        let size = u32::from_be_bytes(len) as usize;
        if !(5..=MAX_PACKET).contains(&size) {
            return Err("form");
        }
        let tag = if self.ciphers.is_some() { TAG } else { 0 };
        let mut body = self.read(size + tag)?;
        if let Some((_, cipher)) = &mut self.ciphers {
            let nonce = cipher.next();
            cipher
                .key
                .open_in_place(nonce, Aad::from(len), &mut body)
                .map_err(|_| "cipher")?;
        }
        let end = size.checked_sub(body[0] as usize).filter(|end| *end > 1);
        Ok(body[1..end.ok_or("form")?].to_vec())
    }

    /// The next packet of the kind. IGNORE, DEBUG, EXT_INFO and the banner can come before it.
    fn expect(&mut self, kind: u8) -> Step<Vec<u8>> {
        loop {
            let packet = self.receive()?;
            match packet[0] {
                got if got == kind => return Ok(packet),
                2 | 4 | 7 | 53 => {}
                // USERAUTH_SUCCESS: the server took the unknown method.
                52 => return Err("accepted"),
                _ => return Err("other-packet"),
            }
        }
    }

    /// The version line of the server without its line end. Other lines can come before it.
    fn version(&mut self) -> Step<Vec<u8>> {
        for _ in 0..20 {
            let mut line = Vec::new();
            while line.last() != Some(&b'\n') {
                if line.len() > 1000 {
                    return Err("form");
                }
                line.extend(self.read(1)?);
            }
            let line = line.trim_ascii_end();
            if line.starts_with(b"SSH-2.0-") {
                return Ok(line.to_vec());
            }
        }
        Err("form")
    }
}

/// Connects, checks the pinned host key, asks once and returns the method names of the answer.
pub fn ask(mut stream: TcpStream, host_key: &[u8], user: &str) -> Step<Vec<String>> {
    let random = SystemRandom::new();
    stream
        .write_all(&[VERSION, b"\r\n"].concat())
        .map_err(|_| "write")?;
    let mut connection = Connection {
        stream,
        ciphers: None,
    };
    let server_version = connection.version()?;

    let mut client_init = vec![20; 17];
    random.fill(&mut client_init[1..]).map_err(|_| "random")?;
    for list in [
        "curve25519-sha256",
        "ssh-ed25519",
        "aes256-gcm@openssh.com",
        "aes256-gcm@openssh.com",
        // AES-GCM uses no MAC, and the list still needs a common name for some servers.
        "hmac-sha2-256",
        "hmac-sha2-256",
        "none",
        "none",
        "",
        "",
    ] {
        put(&mut client_init, list.as_bytes());
    }
    client_init.extend_from_slice(&[0; 5]);
    connection.send(&client_init)?;
    let server_init = connection.expect(20)?;

    let secret = EphemeralPrivateKey::generate(&X25519, &random).map_err(|_| "random")?;
    let public = secret.compute_public_key().map_err(|_| "random")?;
    let mut init = vec![30];
    put(&mut init, public.as_ref());
    connection.send(&init)?;
    let reply = connection.expect(31)?;
    let mut rest = &reply[1..];
    let (offered, server_public, mut signature) =
        (take(&mut rest)?, take(&mut rest)?, take(&mut rest)?);
    if offered != host_key {
        return Err("host-key");
    }
    let shared = agree_ephemeral(secret, &Peer::new(&X25519, server_public), |k| {
        let mut number = Vec::new();
        put_mpint(&mut number, k);
        number
    })
    .map_err(|_| "key-exchange")?;

    let mut text = Vec::new();
    for part in [
        VERSION,
        &server_version,
        &client_init,
        &server_init,
        offered,
        public.as_ref(),
        server_public,
    ] {
        put(&mut text, part);
    }
    text.extend_from_slice(&shared);
    let hash = digest(&SHA256, &text);
    let mut key = offered;
    if take(&mut key)? != b"ssh-ed25519" || take(&mut signature)? != b"ssh-ed25519" {
        return Err("host-key");
    }
    UnparsedPublicKey::new(&ED25519, take(&mut key)?)
        .verify(hash.as_ref(), take(&mut signature)?)
        .map_err(|_| "host-key")?;

    connection.send(&[21])?;
    connection.expect(21)?;
    // The hash is also the session id, because this is the first key exchange.
    let derive = |letter: u8| {
        digest(
            &SHA256,
            &[&shared, hash.as_ref(), &[letter], hash.as_ref()].concat(),
        )
    };
    connection.ciphers = Some((
        Cipher::new(derive(b'C').as_ref(), derive(b'A').as_ref())?,
        Cipher::new(derive(b'D').as_ref(), derive(b'B').as_ref())?,
    ));

    let mut service = vec![5];
    put(&mut service, b"ssh-userauth");
    connection.send(&service)?;
    connection.expect(6)?;
    let mut question = vec![50];
    for part in [user.as_bytes(), b"ssh-connection", METHOD] {
        put(&mut question, part);
    }
    connection.send(&question)?;
    let answer = connection.expect(51)?;
    let list = take(&mut &answer[1..])?;
    // DISCONNECT by the application, with an empty text.
    let _ = connection.send(&[1, 0, 0, 0, 11, 0, 0, 0, 0, 0, 0, 0, 0]);
    let list = std::str::from_utf8(list).map_err(|_| "form")?;
    Ok(list
        .split(',')
        .filter(|name| !name.is_empty())
        .map(String::from)
        .collect())
}
