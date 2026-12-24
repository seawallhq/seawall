//! The inputs of the static helper, their digest, and the verdict on the generated sums.
//!
//! `helper-build` writes `helper/SHA256SUMS` and, last, the digest of the inputs to
//! `helper/SHA256SUMS.inputs`. A digest that differs from the tree says that the sums are of
//! other sources. crates/xtask/README.md describes both files.

use std::fs;
use std::io;
use std::path::Path;

use sha2::{Digest, Sha256};

/// The generated sums file, relative to the workspace root. Git ignores it.
pub const SUMS_PATH: &str = "helper/SHA256SUMS";

/// The digest of the inputs that the sums were built from, relative to the workspace root. Git
/// ignores it.
pub const INPUTS_PATH: &str = "helper/SHA256SUMS.inputs";

/// The sums of a release, relative to the workspace root. Git tracks it, and it is empty until the
/// first release.
pub const RELEASE_PATH: &str = "helper/SHA256SUMS.release";

/// The command that writes the sums and the digest.
pub const COMMAND: &str = "cargo run --locked -p xtask -- helper-build";

/// The single files among the inputs, relative to the workspace root.
pub const FILES: [&str; 3] = ["Cargo.lock", "Cargo.toml", "rust-toolchain.toml"];

/// The folders among the inputs. Every file below them counts, but those that `is_left_out` names.
/// The base step of `.github/workflows/ci.yml` has the same list, and a test compares the two.
pub const FOLDERS: [&str; 3] = ["crates/helper", "crates/protocol", "crates/xtask"];

/// Whether an entry of an input folder is no input: a file or folder of an editor or the system,
/// whose name starts with a dot, or a Markdown file.
fn is_left_out(name: &str, is_dir: bool) -> bool {
    name.starts_with('.') || (!is_dir && name.ends_with(".md"))
}

/// Every input file, relative to the root with `/` as separator, in byte order. A symbolic link or
/// another special file is an error, because its content can lie outside the tree.
pub fn files(root: &Path) -> Result<Vec<String>, String> {
    let mut files = Vec::new();
    for file in FILES {
        if !file_type(root, file)?.is_file() {
            return Err(not_regular(file));
        }
        files.push(file.to_string());
    }
    for folder in FOLDERS {
        if !file_type(root, folder)?.is_dir() {
            return Err(format!("{folder} is not a folder"));
        }
        add_folder(root, folder, &mut files)?;
    }
    files.sort_unstable();
    Ok(files)
}

fn add_folder(root: &Path, folder: &str, files: &mut Vec<String>) -> Result<(), String> {
    for entry in fs::read_dir(root.join(folder)).map_err(|e| cannot_read(folder, &e))? {
        let entry = entry.map_err(|e| cannot_read(folder, &e))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|name| format!("{folder} has a name that is not UTF-8: {}", name.display()))?;
        let path = format!("{folder}/{name}");
        let kind = entry.file_type().map_err(|e| cannot_read(&path, &e))?;
        if is_left_out(&name, kind.is_dir()) {
            continue;
        }
        if kind.is_dir() {
            add_folder(root, &path, files)?;
        } else if kind.is_file() {
            files.push(path);
        } else {
            return Err(not_regular(&path));
        }
    }
    Ok(())
}

fn file_type(root: &Path, path: &str) -> Result<fs::FileType, String> {
    fs::symlink_metadata(root.join(path))
        .map(|m| m.file_type())
        .map_err(|e| cannot_read(path, &e))
}

fn not_regular(path: &str) -> String {
    format!("{path} is not a regular file")
}

fn cannot_read(path: &str, err: &io::Error) -> String {
    format!("cannot read {path}: {err}")
}

/// The digest of the inputs in lower-case hex: the SHA-256 over `<path>\n<length>\n` and the bytes
/// of each file. It holds no absolute path, time or mode, so a copy of the tree gives the same value.
pub fn digest(root: &Path) -> Result<String, String> {
    let mut hash = Sha256::new();
    for file in files(root)? {
        let bytes = fs::read(root.join(&file)).map_err(|e| cannot_read(&file, &e))?;
        hash.update(format!("{file}\n{}\n", bytes.len()));
        hash.update(&bytes);
    }
    Ok(crate::hex(&hash.finalize()))
}

/// The text of `helper/SHA256SUMS.inputs` for a digest.
pub fn inputs_text(digest: &str) -> String {
    format!("{digest}\n")
}

/// Whether the generated sums belong to the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The digest file holds the digest of the tree.
    Fresh,
    /// There is no `helper/SHA256SUMS`.
    Missing,
    /// The digest file is missing, malformed or holds the digest of other sources.
    Stale,
}

impl Verdict {
    /// What is wrong and the command that repairs it, or `None` for fresh sums.
    pub fn reason(self) -> Option<String> {
        match self {
            Self::Fresh => None,
            Self::Missing => Some(format!("{SUMS_PATH} is missing: run {COMMAND}")),
            Self::Stale => Some(format!(
                "{SUMS_PATH} is stale, the sources of the helper changed after it: run {COMMAND}"
            )),
        }
    }
}

/// The verdict on the sums of the tree at `root`. It never compares the lines of
/// `helper/SHA256SUMS` with anything, because the range case `helper-checksum` edits them in a copy
/// that must still build. An input that cannot be read is an error.
pub fn verdict(root: &Path) -> Result<Verdict, String> {
    let digest = digest(root)?;
    match fs::metadata(root.join(SUMS_PATH)) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Err(not_regular(SUMS_PATH)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Verdict::Missing),
        Err(e) => return Err(cannot_read(SUMS_PATH, &e)),
    }
    match fs::read(root.join(INPUTS_PATH)) {
        Ok(found) if found == inputs_text(&digest).as_bytes() => Ok(Verdict::Fresh),
        Ok(_) => Ok(Verdict::Stale),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Verdict::Stale),
        Err(e) => Err(cannot_read(INPUTS_PATH, &e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A small tree with every input, removed at the end of the test.
    struct Tree(PathBuf);

    impl Tree {
        fn new() -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let root =
                std::env::temp_dir().join(format!("xtask-inputs-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir(&root).unwrap();
            let tree = Self(root);
            for file in FILES {
                tree.write(file, file);
            }
            for folder in FOLDERS {
                tree.write(&format!("{folder}/src/a.rs"), "ab");
                tree.write(&format!("{folder}/src/b.rs"), "cd");
                tree.write(&format!("{folder}/README.md"), "text");
            }
            tree
        }

        fn write(&self, path: &str, text: &str) {
            let path = self.0.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }

        fn digest(&self) -> String {
            digest(&self.0).unwrap()
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_change_of_each_input_changes_the_digest() {
        let tree = Tree::new();
        let first = tree.digest();
        assert_eq!(first.len(), 64);
        assert_eq!(first, tree.digest());
        let files = FILES.map(str::to_string);
        let sources = FOLDERS.map(|f| format!("{f}/src/a.rs"));
        for file in files.iter().chain(&sources) {
            let before = fs::read_to_string(tree.0.join(file)).unwrap();
            tree.write(file, &format!("{before}x"));
            assert_ne!(tree.digest(), first, "{file}");
            tree.write(file, &before);
            assert_eq!(tree.digest(), first, "{file}");
        }
        for folder in FOLDERS {
            let new = format!("{folder}/tests/fixtures/new.txt");
            tree.write(&new, "");
            assert_ne!(tree.digest(), first, "{new}");
            fs::remove_file(tree.0.join(&new)).unwrap();
            assert_eq!(tree.digest(), first, "{new}");
        }
    }

    #[test]
    fn markdown_and_dot_files_are_no_inputs() {
        let tree = Tree::new();
        let first = tree.digest();
        for folder in FOLDERS {
            tree.write(&format!("{folder}/README.md"), "changed");
            tree.write(&format!("{folder}/src/new.md"), "new");
            tree.write(&format!("{folder}/src/.a.rs.swp"), "editor");
            tree.write(&format!("{folder}/.cache/a.rs"), "editor");
            assert_eq!(tree.digest(), first, "{folder}");
            fs::remove_file(tree.0.join(folder).join("README.md")).unwrap();
            assert_eq!(tree.digest(), first, "{folder}");
        }
        // Only a file is left out for its ending.
        tree.write("crates/helper/src/notes.md/a.rs", "");
        assert_ne!(tree.digest(), first);
    }

    #[test]
    fn a_rename_and_a_moved_byte_change_the_digest() {
        let tree = Tree::new();
        let first = tree.digest();
        tree.write("crates/helper/src/a.rs", "abc");
        tree.write("crates/helper/src/b.rs", "d");
        assert_ne!(tree.digest(), first);
        tree.write("crates/helper/src/a.rs", "ab");
        tree.write("crates/helper/src/b.rs", "cd");
        assert_eq!(tree.digest(), first);
        let src = tree.0.join("crates/helper/src");
        fs::rename(src.join("b.rs"), src.join("c.rs")).unwrap();
        assert_ne!(tree.digest(), first);
    }

    #[test]
    fn the_files_are_in_byte_order_of_the_whole_path() {
        let tree = Tree::new();
        tree.write("crates/helper/src/a/z.rs", "");
        tree.write("crates/helper/src/a-b.rs", "");
        let files = files(&tree.0).unwrap();
        assert!(files.is_sorted());
        let at = |name: &str| files.iter().position(|f| f == name).unwrap();
        assert!(at("crates/helper/src/a-b.rs") < at("crates/helper/src/a/z.rs"));
    }

    #[test]
    fn a_missing_input_is_an_error() {
        for path in FILES.iter().chain(&FOLDERS) {
            let tree = Tree::new();
            let full = tree.0.join(path);
            if full.is_dir() {
                fs::remove_dir_all(&full).unwrap();
            } else {
                fs::remove_file(&full).unwrap();
            }
            let error = verdict(&tree.0).unwrap_err();
            assert!(
                error.starts_with(&format!("cannot read {path}: ")),
                "{error}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_is_an_error() {
        use std::os::unix::fs::symlink;
        let tree = Tree::new();
        let link = tree.0.join("crates/protocol/src/link.rs");
        symlink("a.rs", &link).unwrap();
        let reason = "crates/protocol/src/link.rs is not a regular file";
        assert_eq!(verdict(&tree.0), Err(reason.to_string()));
        fs::remove_file(&link).unwrap();
        let lock = tree.0.join("Cargo.lock");
        fs::remove_file(&lock).unwrap();
        symlink("Cargo.toml", &lock).unwrap();
        let reason = "Cargo.lock is not a regular file";
        assert_eq!(verdict(&tree.0), Err(reason.to_string()));
    }

    #[test]
    fn the_verdict_on_the_sums() {
        let tree = Tree::new();
        let is = |want: Verdict| assert_eq!(verdict(&tree.0), Ok(want));
        is(Verdict::Missing);
        let good = inputs_text(&tree.digest());
        // The digest alone does not stand for the sums.
        tree.write(INPUTS_PATH, &good);
        is(Verdict::Missing);
        fs::remove_file(tree.0.join(INPUTS_PATH)).unwrap();

        // The sums of an earlier version have no digest.
        tree.write(SUMS_PATH, "sums");
        is(Verdict::Stale);
        let malformed = [
            String::new(),
            good[..40].to_string(),
            good.trim_end().to_string(),
            good.to_uppercase(),
            format!("{good}{good}"),
            inputs_text(&"0".repeat(64)),
        ];
        for text in malformed {
            tree.write(INPUTS_PATH, &text);
            is(Verdict::Stale);
        }
        tree.write(INPUTS_PATH, &good);
        is(Verdict::Fresh);
        // The range case helper-checksum edits the sums alone.
        tree.write(SUMS_PATH, "edited");
        is(Verdict::Fresh);
        tree.write("crates/xtask/src/a.rs", "changed");
        is(Verdict::Stale);
        tree.write("crates/xtask/src/a.rs", "ab");
        is(Verdict::Fresh);
    }

    #[test]
    fn each_reason_names_the_command() {
        assert_eq!(Verdict::Fresh.reason(), None);
        for (verdict, word) in [(Verdict::Missing, "missing"), (Verdict::Stale, "stale")] {
            let reason = verdict.reason().unwrap();
            assert!(reason.starts_with(&format!("helper/SHA256SUMS is {word}")));
            assert!(reason.ends_with(COMMAND));
        }
    }

    /// The base step of `ci.yml` builds the base only when an input differs, by its own list.
    #[test]
    fn the_workflow_has_the_same_list() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let ci = fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
        let lists: Vec<&str> = ci.split("inputs=(\n").skip(1).collect();
        assert_eq!(lists.len(), 1, "one list of inputs");
        let (list, _) = lists[0].split_once("\n          )\n").unwrap();
        let found: Vec<&str> = list.lines().map(str::trim).collect();
        let left_out = [
            "':(exclude,glob)crates/**/*.md'",
            "':(exclude,glob)crates/**/.*'",
            "':(exclude,glob)crates/**/.*/**'",
        ];
        let want: Vec<&str> = FILES
            .iter()
            .chain(&FOLDERS)
            .chain(&left_out)
            .copied()
            .collect();
        assert_eq!(found, want);
    }
}
