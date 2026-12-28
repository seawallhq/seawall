//! A signer, and a stand-in for the archives that records every request. Nothing here uses the network.

#![allow(dead_code)]

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use base64ct::{Base64, Encoding};
use copy_fetch::answer;
use copy_fetch::keys::Key;
use copy_fetch::request::{Archive, Moment};
use copy_fetch::web::{Web, WebError};
use https::Limits;
use lzma_rust2::{XzOptions, XzWriter};
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA512, RsaKeyPair, RsaPublicKeyComponents};

/// A key that signs lists, made for this run of the tests.
pub struct Signer {
    pair: RsaKeyPair,
    pub packet: Vec<u8>,
}

fn number(bytes: &[u8]) -> Vec<u8> {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    let bytes = &bytes[start..];
    let zeros = bytes.first().map_or(0, |b| b.leading_zeros() as usize);
    let mut number = ((bytes.len() * 8 - zeros) as u16).to_be_bytes().to_vec();
    number.extend_from_slice(bytes);
    number
}

impl Signer {
    fn new() -> Self {
        let openssl = |args: &[&str], input: &[u8]| {
            let mut child = Command::new("openssl")
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(input).unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(output.status.success(), "openssl {args:?}");
            output.stdout
        };
        let pem = openssl(&["genrsa", "2048"], b"");
        let der = openssl(&["pkcs8", "-topk8", "-nocrypt", "-outform", "DER"], &pem);
        let pair = RsaKeyPair::from_pkcs8(&der).unwrap();
        let public = RsaPublicKeyComponents::<Vec<u8>>::from(pair.public());
        let mut packet = vec![4, 0, 0, 0, 0, 1];
        packet.extend(number(&public.n));
        packet.extend(number(&public.e));
        Signer { pair, packet }
    }

    pub fn key(&self, archive: Archive) -> Key {
        Key::from_packet(archive, &self.packet).unwrap()
    }

    /// A signature packet over the text, and the raw signature.
    pub fn sign(&self, text: &str) -> (Vec<u8>, Vec<u8>) {
        let mut parts = vec![22, 33, 4];
        parts.extend(self.key(Archive::Debian).fingerprint);
        self.sign_with(text, &parts, &[])
    }

    /// A signature packet as the first list of Ubuntu 22.04 has it: only the parts that are not signed
    /// name the key, by the end of its fingerprint.
    pub fn sign_by_id(&self, text: &str) -> Vec<u8> {
        let mut parts = vec![9, 16];
        parts.extend(&self.key(Archive::Debian).fingerprint[12..]);
        self.sign_with(text, &[5, 2, 0, 0, 0, 0], &parts).0
    }

    fn sign_with(&self, text: &str, parts: &[u8], unsigned: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut start = vec![4, 1, 1, 10, 0, parts.len() as u8];
        start.extend(parts);
        let mut message = text.replace('\n', "\r\n").into_bytes();
        message.extend_from_slice(&start);
        message.extend_from_slice(&[4, 0xff]);
        message.extend_from_slice(&(start.len() as u32).to_be_bytes());
        let mut signature = vec![0; self.pair.public().modulus_len()];
        self.pair
            .sign(
                &RSA_PKCS1_SHA512,
                &SystemRandom::new(),
                &message,
                &mut signature,
            )
            .unwrap();
        let mut body = start;
        body.extend_from_slice(&[0, unsigned.len() as u8]);
        body.extend(unsigned);
        // The start of the digest, which nobody reads.
        body.extend_from_slice(&[0, 0]);
        body.extend(number(&signature));
        let mut packet = vec![0xc2, 0xff];
        packet.extend_from_slice(&(body.len() as u32).to_be_bytes());
        packet.extend(body);
        (packet, signature)
    }
}

/// The key that the tests give the program.
pub fn known() -> &'static Signer {
    static SIGNER: OnceLock<Signer> = OnceLock::new();
    SIGNER.get_or_init(Signer::new)
}

/// A key that the program does not know.
pub fn unknown() -> &'static Signer {
    static SIGNER: OnceLock<Signer> = OnceLock::new();
    SIGNER.get_or_init(Signer::new)
}

/// A list in the signed form, with these signature packets.
pub fn signed(text: &str, packets: &[Vec<u8>]) -> String {
    let escaped: Vec<String> = text
        .split('\n')
        .map(|line| match line.starts_with('-') {
            true => format!("- {line}"),
            false => line.to_owned(),
        })
        .collect();
    let armor = Base64::encode_string(&packets.concat());
    let armor: Vec<&str> = armor
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    format!(
        "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n{}\n-----BEGIN PGP SIGNATURE-----\n\n{}\n=AAAA\n-----END PGP SIGNATURE-----\n",
        escaped.join("\n"),
        armor.join("\n")
    )
}

pub fn sha256(bytes: &[u8]) -> String {
    let digest = digest(&SHA256, bytes);
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn xz(bytes: &[u8]) -> Vec<u8> {
    let mut xz = XzWriter::new(Vec::new(), XzOptions::with_preset(0)).unwrap();
    xz.write_all(bytes).unwrap();
    xz.finish().unwrap()
}

/// The content of a package in the archives.
pub fn deb(name: &str, version: &str) -> Vec<u8> {
    format!("the package {name} {version}").into_bytes()
}

pub fn pool(name: &str, version: &str) -> String {
    format!("pool/main/{name}_{version}.deb")
}

/// A new empty folder of one test, removed at its end.
pub struct Folder(pub PathBuf);

impl Folder {
    pub fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("seawall-copy-fetch-{}-{n}", std::process::id());
        let path = std::env::temp_dir().join(name);
        // A killed run can have had the same process id.
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        Folder(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
pub enum Reply {
    Body(Vec<u8>),
    /// Sends the first half, then the connection breaks.
    Cut(Vec<u8>),
    /// Breaks so many times, then sends everything.
    Later(u32, Vec<u8>),
}

/// Packages, each with its name and version.
pub type Packages<'a> = &'a [(&'a str, &'a str)];

/// The archives. A path that nobody set is a 404.
#[derive(Clone)]
pub struct Archives {
    pub replies: Rc<RefCell<HashMap<String, Reply>>>,
    requests: Rc<RefCell<Vec<String>>>,
    /// The clock of the next run. It starts at the time of the requests.
    pub now: Cell<Moment>,
}

impl Default for Archives {
    fn default() -> Self {
        Archives {
            replies: Rc::default(),
            requests: Rc::default(),
            now: Cell::new(Moment::parse(TIME).unwrap()),
        }
    }
}

impl Web for Archives {
    fn get(&self, path: &str, limits: Limits, out: &mut dyn Write) -> Result<(), WebError> {
        self.requests.borrow_mut().push(path.to_owned());
        let failed = |why: &str| Err(WebError::Failed(why.to_owned()));
        match self.replies.borrow_mut().get_mut(path) {
            None => Err(WebError::NotFound),
            Some(Reply::Body(body)) if body.len() as u64 > limits.bytes => failed("too large"),
            Some(Reply::Body(body)) => {
                out.write_all(body).unwrap();
                Ok(())
            }
            Some(Reply::Later(0, body)) => {
                out.write_all(body).unwrap();
                Ok(())
            }
            Some(Reply::Later(left, _)) => {
                *left -= 1;
                failed("cut")
            }
            Some(Reply::Cut(body)) => {
                out.write_all(&body[..body.len() / 2]).unwrap();
                failed("cut")
            }
        }
    }
}

/// The path of an archive on its host.
fn base(archive: &str) -> String {
    match archive {
        "ubuntu" => "/ubuntu".to_owned(),
        _ => format!("/archive/{archive}"),
    }
}

impl Archives {
    pub fn set(&self, path: &str, body: impl Into<Vec<u8>>) {
        let reply = Reply::Body(body.into());
        self.replies.borrow_mut().insert(path.to_owned(), reply);
    }

    pub fn remove(&self, path: &str) {
        self.replies.borrow_mut().remove(path);
    }

    /// Puts a suite with these packages (name and version, for amd64) into a state, with its files.
    pub fn suite(
        &self,
        signer: &Signer,
        archive: &str,
        moment: &str,
        suite: &str,
        packages: &[(&str, &str)],
    ) {
        let parts = [("main", "amd64", packages)];
        self.suite_of_parts(signer, archive, moment, suite, &parts);
    }

    /// Puts a suite into a state. Each part has a component, an architecture and its packages.
    pub fn suite_of_parts(
        &self,
        signer: &Signer,
        archive: &str,
        moment: &str,
        suite: &str,
        parts: &[(&str, &str, Packages)],
    ) {
        let base = format!("{}/{moment}", base(archive));
        let folder = format!("{base}/dists/{suite}");
        let name = if archive == "ubuntu" {
            "Suite"
        } else {
            "Codename"
        };
        let mut text = format!("Origin: Test\n{name}: {suite}\nSHA256:");
        for (component, arch, packages) in parts {
            let mut list = String::new();
            for (name, version) in *packages {
                let (path, deb) = (pool(name, version), deb(name, version));
                list.push_str(&format!(
                    "Package: {name}\nVersion: {version}\nArchitecture: {arch}\nDescription: one\n two\nFilename: {path}\nSize: {}\nSHA256: {}\n\n",
                    deb.len(),
                    sha256(&deb)
                ));
                self.set(&format!("{base}/{path}"), deb);
            }
            let packed = xz(list.as_bytes());
            let part = format!("{component}/binary-{arch}/Packages");
            text.push_str(&format!(
                "\n {} {} {part}\n {} {} {part}.xz",
                sha256(list.as_bytes()),
                list.len(),
                sha256(&packed),
                packed.len()
            ));
            self.set(&format!("{folder}/{part}.xz"), packed);
        }
        let release = signed(&text, &[signer.sign(&text).0]);
        self.set(&format!("{folder}/InRelease"), release);
    }

    /// Puts the suites of trixie into a state. The first one has the packages.
    pub fn trixie(&self, moment: &str, packages: &[(&str, &str)]) {
        self.suite(known(), "debian", moment, "trixie", packages);
        self.suite(known(), "debian", moment, "trixie-updates", &[]);
        self.suite(known(), "debian-security", moment, "trixie-security", &[]);
    }

    /// Puts the suites of noble into a state. The second one has the packages.
    pub fn noble(&self, moment: &str, packages: &[(&str, &str)]) {
        self.suite(known(), "ubuntu", moment, "noble", &[]);
        self.suite(known(), "ubuntu", moment, "noble-updates", packages);
        self.suite(known(), "ubuntu", moment, "noble-security", &[]);
    }

    /// Lets the Debian archive know the versions of a package, each with its first time.
    pub fn knows(&self, name: &str, versions: &[(&str, &str)]) {
        let list: Vec<String> = versions
            .iter()
            .map(|(version, _)| format!(r#"{{"binary_version":"{version}"}}"#))
            .collect();
        let answer = format!(r#"{{"result":[{}]}}"#, list.join(","));
        self.set(&format!("/mr/binary/{name}/"), answer);
        for (version, seen) in versions {
            let answer = format!(
                r#"{{"result":[{{"architecture":"amd64","hash":"aa"}}],"fileinfo":{{"aa":[{{"archive_name":"debian","first_seen":"{seen}"}}]}}}}"#
            );
            self.set(
                &format!("/mr/binary/{name}/{version}/binfiles?fileinfo=1"),
                answer,
            );
        }
    }

    /// The requests since the last call. A request that was sent again at once counts once.
    pub fn requests(&self) -> Vec<String> {
        let mut requests = self.requests.take();
        requests.dedup();
        requests
    }

    /// Runs the program with the known key for each archive.
    pub fn run(&self, root: &Path, request: &str) -> Result<String, String> {
        let archives = [Archive::Debian, Archive::DebianSecurity, Archive::Ubuntu];
        let keys = archives.map(|archive| known().key(archive));
        let web = self.clone();
        let (request, now) = (request.as_bytes(), self.now.get());
        let result = answer(root, request, &keys, Duration::ZERO, now, |_| {
            Ok(Box::new(web))
        });
        result.map(|report| String::from_utf8(report).unwrap())
    }
}

/// The time of the requests of the tests.
pub const TIME: &str = "20261216T120000Z";

/// A request for the copy `c-1`, whose packages are lines without the first word.
pub fn request(release: &str, packages: &[&str]) -> String {
    let lines: String = packages.iter().map(|p| format!("package {p}\n")).collect();
    format!(
        "seawall-copy-fetch 1\ncopy c-1\nrelease {release}\narch amd64\ntime {TIME}\n{lines}end\n"
    )
}
