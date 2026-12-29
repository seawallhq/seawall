//! The helper's direct dependencies are the ones that docs/designs/check_library.md, "The Rust
//! helper", "Code rules", allows: `protocol`, `rustix`, `seccompiler`, `sha2` and `ed25519-dalek`. The helper's
//! code reaches `ed25519-dalek` through `protocol`, so `helper` names it only as a dev-dependency,
//! which signs the blocks of its unit tests. The test reads
//! `cargo metadata --no-deps`, so nothing is downloaded, with a small JSON reader of its own,
//! because a JSON crate would be a dependency of its own.

#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::process::Command;

const ALLOWED: [&str; 5] = ["protocol", "rustix", "seccompiler", "sha2", "ed25519-dalek"];

/// A JSON value.
#[derive(Debug)]
enum Json {
    Null,
    Bool,
    Number,
    Str(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Self::Object(map) => map.get(key),
            _ => None,
        }
    }

    fn str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    fn array(&self) -> &[Json] {
        match self {
            Self::Array(items) => items,
            _ => panic!("not an array: {self:?}"),
        }
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn blank(&mut self) {
        while self.bytes.get(self.at).is_some_and(u8::is_ascii_whitespace) {
            self.at += 1;
        }
    }

    fn expect(&mut self, b: u8) {
        self.blank();
        assert_eq!(self.bytes.get(self.at), Some(&b), "at byte {}", self.at);
        self.at += 1;
    }

    fn value(&mut self) -> Json {
        self.blank();
        match self.bytes[self.at] {
            b'{' => {
                self.at += 1;
                let mut map = BTreeMap::new();
                self.blank();
                if self.bytes[self.at] == b'}' {
                    self.at += 1;
                    return Json::Object(map);
                }
                loop {
                    self.blank();
                    let key = self.string();
                    self.expect(b':');
                    let value = self.value();
                    map.insert(key, value);
                    self.blank();
                    self.at += 1;
                    if self.bytes[self.at - 1] == b'}' {
                        return Json::Object(map);
                    }
                }
            }
            b'[' => {
                self.at += 1;
                let mut items = Vec::new();
                self.blank();
                if self.bytes[self.at] == b']' {
                    self.at += 1;
                    return Json::Array(items);
                }
                loop {
                    items.push(self.value());
                    self.blank();
                    self.at += 1;
                    if self.bytes[self.at - 1] == b']' {
                        return Json::Array(items);
                    }
                }
            }
            b'"' => Json::Str(self.string()),
            b't' | b'f' => {
                while self.bytes[self.at].is_ascii_alphabetic() {
                    self.at += 1;
                }
                Json::Bool
            }
            b'n' => {
                self.at += 4;
                Json::Null
            }
            _ => {
                while matches!(
                    self.bytes[self.at],
                    b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
                ) {
                    self.at += 1;
                }
                Json::Number
            }
        }
    }

    fn string(&mut self) -> String {
        self.expect(b'"');
        let mut out = Vec::new();
        loop {
            let b = self.bytes[self.at];
            self.at += 1;
            match b {
                b'"' => return String::from_utf8(out).unwrap(),
                b'\\' => {
                    let e = self.bytes[self.at];
                    self.at += 1;
                    match e {
                        b'u' => {
                            // Only names are compared, which are ASCII: keep a placeholder.
                            self.at += 4;
                            out.push(b'?');
                        }
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'b' | b'f' => out.push(b' '),
                        other => out.push(other),
                    }
                }
                other => out.push(other),
            }
        }
    }
}

#[test]
fn only_the_allowed_direct_dependencies() {
    let output = Command::new(env!("CARGO"))
        .args(["metadata", "--format-version", "1", "--locked", "--no-deps"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("cargo metadata runs");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut reader = Reader {
        bytes: &output.stdout,
        at: 0,
    };
    let metadata = reader.value();
    let package = |name: &str| {
        metadata
            .get("packages")
            .expect("packages")
            .array()
            .iter()
            .find(|p| p.get("name").and_then(Json::str) == Some(name))
            .unwrap_or_else(|| panic!("the package {name}"))
    };
    let kinds = |name: &str, dep_name: &str| -> Vec<String> {
        package(name)
            .get("dependencies")
            .expect("dependencies")
            .array()
            .iter()
            .filter(|d| d.get("name").and_then(Json::str) == Some(dep_name))
            .map(|d| {
                d.get("kind")
                    .and_then(Json::str)
                    .unwrap_or("normal")
                    .to_string()
            })
            .collect()
    };
    // ed25519-dalek: a dev-dependency of helper only, and a normal dependency of protocol.
    assert_eq!(kinds("helper", "ed25519-dalek"), ["dev"]);
    assert_eq!(kinds("protocol", "ed25519-dalek"), ["normal"]);
    let helper = package("helper");
    let mut names = Vec::new();
    for dep in helper.get("dependencies").expect("dependencies").array() {
        let name = dep.get("name").and_then(Json::str).expect("name");
        let kind = dep.get("kind").and_then(Json::str).unwrap_or("normal");
        let target = dep
            .get("target")
            .and_then(Json::str)
            .unwrap_or("every target");
        assert!(
            ALLOWED.contains(&name),
            "helper depends on {name} ({kind}, {target}), which the design does not allow"
        );
        names.push(name.to_string());
    }
    // The test reads the real list: the dependencies of this task are in it.
    for name in ["protocol", "rustix", "seccompiler", "sha2"] {
        assert!(names.iter().any(|n| n == name), "{name} missing: {names:?}");
    }
}
