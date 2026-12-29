//! A made-up server in a temporary folder.
#![allow(dead_code)]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU32, Ordering};

use copy_rules::rules::{Rules, ServerRules};
use copy_rules::tree::{Entry, Listing, Problem, TreeError};
use md5::{Digest, Md5};
use protocol::release::Family;

/// The first line of a private key, joined here so that the repository holds none.
pub fn private_key() -> String {
    ["-----BEGIN OPENSSH ", "PRIVATE KEY-----\nmade up\n"].concat()
}

pub fn sum(content: &[u8]) -> String {
    let sum: [u8; 16] = Md5::digest(content).into();
    sum.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub struct Server {
    root: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Server {
    /// A server with one package, `base`, that has the file `/usr/share/base/readme`.
    pub fn new() -> Server {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("copy-rules-{}-{number}", process::id());
        let server = Server {
            root: std::env::temp_dir().join(name),
        };
        server.folder("/var/lib/dpkg/updates");
        server.file("/var/lib/dpkg/diversions", "");
        server.file("/var/lib/dpkg/status", "");
        server.package("base", &[("/usr/share/base/readme", "base\n")], "");
        server
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn at(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    pub fn folder(&self, path: &str) {
        fs::create_dir_all(self.at(path)).expect("a folder");
    }

    pub fn file(&self, path: &str, content: impl AsRef<[u8]>) {
        let place = self.at(path);
        fs::create_dir_all(place.parent().expect("a parent")).expect("a folder");
        fs::write(place, content).expect("a file");
    }

    pub fn add(&self, path: &str, more: &str) {
        let text = fs::read_to_string(self.at(path)).expect("a text");
        self.file(path, text + more);
    }

    pub fn link(&self, path: &str, target: &str) {
        let place = self.at(path);
        fs::create_dir_all(place.parent().expect("a parent")).expect("a folder");
        symlink(target, place).expect("a link");
    }

    /// Installs a package with files. `conffiles` are lines of the status file.
    pub fn package(&self, name: &str, files: &[(&str, &str)], conffiles: &str) {
        let mut list = "/.\n".to_string();
        let mut sums = String::new();
        for (path, content) in files {
            self.file(path, content);
            list += &format!("{path}\n");
            sums += &format!("{}  {}\n", sum(content.as_bytes()), &path[1..]);
        }
        self.file(&format!("/var/lib/dpkg/info/{name}.list"), list);
        self.file(&format!("/var/lib/dpkg/info/{name}.md5sums"), sums);
        self.status(name, "install ok installed", conffiles);
    }

    /// Adds a paragraph to the status file.
    pub fn status(&self, name: &str, state: &str, conffiles: &str) {
        let conffiles = match conffiles {
            "" => String::new(),
            lines => format!("Conffiles:\n{lines}\n"),
        };
        let paragraph = format!(
            "Package: {name}\nStatus: {state}\nArchitecture: amd64\n{conffiles}Description: made up\n more\n\n"
        );
        self.add("/var/lib/dpkg/status", &paragraph);
    }

    pub fn read(&self, rules: &str) -> Result<Listing, TreeError> {
        server_rules(rules).read(&self.root)
    }

    pub fn listing(&self, rules: &str) -> Listing {
        self.read(rules).unwrap_or_else(|e| panic!("{rules}: {e}"))
    }
}

/// The rules of the server `web1`, on which root has opened no home folder.
pub fn server_rules(lines: &str) -> ServerRules {
    rules(lines).for_server::<&str>(&[]).expect("server rules")
}

pub fn rules(lines: &str) -> Rules {
    let text = format!("[[server]]\nname = \"web1\"\n{lines}");
    Rules::parse(&text, Family::Debian).unwrap_or_else(|e| panic!("{lines}: {e}"))
}

pub fn entry<'a>(listing: &'a Listing, path: &str) -> &'a Entry {
    let mut entries = listing.entries().iter();
    let found = entries.find(|entry| entry.path() == Path::new(path));
    found.unwrap_or_else(|| panic!("{path} has no class"))
}

pub fn problems(listing: &Listing) -> Vec<Problem> {
    listing.reports().iter().map(|r| r.problem).collect()
}
