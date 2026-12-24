//! The files of a release: the checksum file of a folder, the comparison of two builds, and the
//! copy of the source that `cli-check` builds in a second folder.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{ErrorKind, Write as _};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::cli::run_limited;
use crate::{Failure, fail, sha256_hex};
use xtask::inputs;

/// The checksum file that `sums` writes, and its name until it is whole.
const SUMS_NAME: &str = "SHA256SUMS";
const SUMS_NEW: &str = "SHA256SUMS.new";

/// Writes `<dir>/SHA256SUMS`: one line for each file of the folder, sorted by name, in the form
/// that `sha256sum -c` reads.
pub(crate) fn sums(dir: &Path) -> Result<(), Failure> {
    let cannot_read =
        |path: &Path, err: std::io::Error| fail(format!("cannot read {}: {err}", path.display()));
    let mut names = Vec::new();
    for entry in fs::read_dir(dir).map_err(|err| cannot_read(dir, err))? {
        let entry = entry.map_err(|err| cannot_read(dir, err))?;
        let name = entry.file_name();
        if name == SUMS_NAME || name == SUMS_NEW {
            continue;
        }
        let path = entry.path();
        let kind = entry.file_type().map_err(|err| cannot_read(&path, err))?;
        if !kind.is_file() {
            return Err(fail(format!("{} is not a regular file", path.display())));
        }
        // sha256sum writes such a name in another form, and other tools refuse it.
        match name.into_string() {
            Ok(name) if !name.contains(|c: char| c == '\\' || c.is_control()) => names.push(name),
            _ => {
                return Err(fail(format!(
                    "{path:?} has a name that a checksum file cannot hold"
                )));
            }
        }
    }
    if names.is_empty() {
        return Err(fail(format!("{} holds no file", dir.display())));
    }
    names.sort();
    let mut text = String::new();
    for name in names {
        let path = dir.join(&name);
        let bytes = fs::read(&path).map_err(|err| cannot_read(&path, err))?;
        text.push_str(&format!("{}  {name}\n", sha256_hex(&bytes)));
    }
    let path = dir.join(SUMS_NAME);
    let new = dir.join(SUMS_NEW);
    remove_if_there(&new)
        .and_then(|()| write_new(&new, text.as_bytes()))
        .and_then(|()| fs::rename(&new, &path))
        .map_err(|err| fail(format!("cannot write {}: {err}", path.display())))
}

/// Removes a file or a symbolic link, also when there is none.
pub(crate) fn remove_if_there(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Err(err) if err.kind() != ErrorKind::NotFound => Err(err),
        _ => Ok(()),
    }
}

/// Writes a file that must not exist yet, so that the write never follows a link.
pub(crate) fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    fs::File::options()
        .write(true)
        .create_new(true)
        .open(path)?
        .write_all(bytes)
}

/// Compares two files byte for byte. Equal files give one line on standard output.
pub(crate) fn compare(a: &Path, b: &Path) -> Result<(), Failure> {
    let read = |path: &Path| {
        let regular = fs::metadata(path).map(|meta| meta.is_file());
        match regular {
            Ok(false) => Err(fail(format!("{} is not a regular file", path.display()))),
            Ok(true) => {
                fs::read(path).map_err(|err| fail(format!("cannot read {}: {err}", path.display())))
            }
            Err(err) => Err(fail(format!("cannot read {}: {err}", path.display()))),
        }
    };
    let (bytes_a, bytes_b) = (read(a)?, read(b)?);
    if let Some(reason) = difference(a, &bytes_a, b, &bytes_b) {
        return Err(fail(reason));
    }
    println!("equal: {}", sha256_hex(&bytes_a));
    Ok(())
}

/// How two files differ, if they do: both sizes, both checksums and the first different byte.
pub(crate) fn difference(a: &Path, bytes_a: &[u8], b: &Path, bytes_b: &[u8]) -> Option<String> {
    if bytes_a == bytes_b {
        return None;
    }
    let first = bytes_a
        .iter()
        .zip(bytes_b)
        .position(|(x, y)| x != y)
        .unwrap_or(bytes_a.len().min(bytes_b.len()));
    let side = |path: &Path, bytes: &[u8]| {
        format!(
            "{} has {} bytes and the SHA-256 {}",
            path.display(),
            bytes.len(),
            sha256_hex(bytes)
        )
    };
    Some(format!(
        "the files differ from byte {first} (counted from 0): {}, {}",
        side(a, bytes_a),
        side(b, bytes_b)
    ))
}

/// The build outputs that git ignores and the program embeds: the sums of the helper with the digest
/// of its inputs (`crates/gateway/build.rs`), and the page (`crates/web/build.rs`).
const GENERATED: [&str; 3] = [inputs::SUMS_PATH, inputs::INPUTS_PATH, "web/dist"];

/// The files that a build of the command line reads, relative to the workspace: those that git
/// tracks, those that are new and not ignored, and the ignored ones of `GENERATED`.
pub(crate) fn list_source(
    workspace: &Path,
    vars: &[(OsString, OsString)],
    limit: Duration,
) -> Result<Vec<PathBuf>, Failure> {
    let list = |args: &[&str]| git_files(workspace, vars, limit, args);
    let mut files = list(&["--cached", "--others"])?;
    // A folder without a repository of its own, inside another repository.
    if !files.iter().any(|path| path == Path::new("Cargo.toml")) {
        return Err(cannot_list("git lists no Cargo.toml in this folder"));
    }
    let [sums, inputs, page] = GENERATED;
    files.extend(list(&["--others", "--ignored", "--", sums, inputs, page])?);
    Ok(files)
}

fn cannot_list(reason: &str) -> Failure {
    fail(format!("cannot list the source files: {reason}"))
}

/// The files that `git ls-files` lists with these arguments, without those of `target`. No `GIT_*`
/// variable of the caller reaches git, and no file system monitor of the person starts.
fn git_files(
    workspace: &Path,
    vars: &[(OsString, OsString)],
    limit: Duration,
    args: &[&str],
) -> Result<Vec<PathBuf>, Failure> {
    let mut cmd = Command::new("git");
    cmd.args(["-c", "core.fsmonitor=false", "ls-files", "-z"])
        .arg("--exclude-standard")
        .args(args)
        .current_dir(workspace);
    for (name, _) in vars {
        if name.as_bytes().starts_with(b"GIT_") {
            cmd.env_remove(name);
        }
    }
    let output = run_limited(cmd, "git", limit).map_err(|reason| cannot_list(&reason))?;
    if !output.status.success() {
        let text = String::from_utf8_lossy(&output.stderr);
        return Err(cannot_list(text.lines().next().unwrap_or("git failed")));
    }
    Ok(output
        .stdout
        .split(|b| *b == 0)
        .filter(|name| !name.is_empty())
        .map(|name| PathBuf::from(OsString::from_vec(name.to_vec())))
        .filter(|path| !path.starts_with("target"))
        .collect())
}

/// Makes `<workspace>/<rel>` a copy of the listed files and returns its path. The folder `target`
/// of the copy stays, and a file that did not change is not written again, so that cargo builds
/// only what changed.
pub(crate) fn copy_source(
    workspace: &Path,
    rel: &Path,
    files: &[PathBuf],
) -> Result<PathBuf, Failure> {
    // The files are removed and written below this path, so no part of it can lead elsewhere.
    let mut copy = workspace.to_path_buf();
    for part in rel.iter().chain([OsStr::new("target")]) {
        copy.push(part);
        if fs::symlink_metadata(&copy).is_ok_and(|meta| meta.is_symlink()) {
            return Err(fail(format!(
                "{} is a symbolic link, and cli-check writes only below its own folder",
                copy.display()
            )));
        }
    }
    copy.pop();
    crate::create_dir(&copy)?;
    let listed: BTreeSet<&Path> = files
        .iter()
        .map(PathBuf::as_path)
        .filter(|file| is_copied(&workspace.join(file)))
        .collect();
    remove_unlisted(&copy, Path::new(""), &listed)?;
    for file in listed {
        copy_file(&workspace.join(file), &copy.join(file))?;
    }
    Ok(copy)
}

/// Removes everything below `<copy>/<rel>` that is not listed, and each folder left empty, except
/// the folder `target` of the copy. It never follows a link.
fn remove_unlisted(copy: &Path, rel: &Path, listed: &BTreeSet<&Path>) -> Result<(), Failure> {
    let dir = copy.join(rel);
    let cannot =
        |path: &Path, err: std::io::Error| fail(format!("cannot clean {}: {err}", path.display()));
    for entry in fs::read_dir(&dir).map_err(|err| cannot(&dir, err))? {
        let entry = entry.map_err(|err| cannot(&dir, err))?;
        let (path, rel) = (entry.path(), rel.join(entry.file_name()));
        if rel == Path::new("target") {
            continue;
        }
        if entry
            .file_type()
            .map_err(|err| cannot(&path, err))?
            .is_dir()
        {
            remove_unlisted(copy, &rel, listed)?;
            match fs::remove_dir(&path) {
                Err(err) if err.kind() != ErrorKind::DirectoryNotEmpty => {
                    return Err(cannot(&path, err));
                }
                _ => {}
            }
        } else if !listed.contains(rel.as_path()) {
            fs::remove_file(&path).map_err(|err| cannot(&path, err))?;
        }
    }
    Ok(())
}

/// Whether a listed path goes into the copy. A path that is gone, a folder and any other kind of
/// file are left out: git lists a deleted file until the deletion is staged, and a repository
/// inside this one as a folder. A path that cannot be read stays, so that its copy gives the error.
fn is_copied(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => meta.is_file() || meta.is_symlink(),
        Err(err) => !matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory),
    }
}

/// Copies one file of the source with its mode, or a symbolic link as a link.
fn copy_file(from: &Path, to: &Path) -> Result<(), Failure> {
    let cannot_read = |err| fail(format!("cannot read {}: {err}", from.display()));
    let cannot_write = |err| fail(format!("cannot write {}: {err}", to.display()));
    let meta = fs::symlink_metadata(from).map_err(cannot_read)?;
    let there = fs::symlink_metadata(to).ok();
    let make_parent = || match to.parent() {
        Some(parent) => crate::create_dir(parent),
        None => Ok(()),
    };
    if meta.is_symlink() {
        let link = fs::read_link(from).map_err(cannot_read)?;
        if fs::read_link(to).ok().as_ref() != Some(&link) {
            make_parent()?;
            remove_if_there(to).map_err(cannot_write)?;
            std::os::unix::fs::symlink(&link, to).map_err(cannot_write)?;
        }
    } else {
        let bytes = fs::read(from).map_err(cannot_read)?;
        let mode = meta.permissions().mode();
        let same = there.is_some_and(|t| t.is_file() && t.permissions().mode() == mode)
            && fs::read(to).ok().as_ref() == Some(&bytes);
        if !same {
            make_parent()?;
            remove_if_there(to)
                .and_then(|()| write_new(to, &bytes))
                .and_then(|()| fs::set_permissions(to, meta.permissions()))
                .map_err(cannot_write)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::time::SystemTime;

    use super::*;
    use crate::TempDir;

    const LIMIT: Duration = Duration::from_secs(60);
    /// The SHA-256 of `abc` and of no bytes.
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn compares_byte_for_byte() {
        let tmp = TempDir::new();
        let file = |name: &str, bytes: &[u8]| {
            let path = tmp.0.join(name);
            fs::write(&path, bytes).unwrap();
            path
        };
        let abc = file("abc", b"abc");
        assert!(compare(&abc, &file("same", b"abc")).is_ok());

        let reason = |b: &Path| {
            let err = compare(&abc, b).unwrap_err();
            assert_eq!(err.code, 1);
            err.reason
        };
        let changed = file("changed", b"abd");
        assert_eq!(
            reason(&changed),
            format!(
                "the files differ from byte 2 (counted from 0): {} has 3 bytes and the SHA-256 \
                 {ABC}, {} has 3 bytes and the SHA-256 {}",
                abc.display(),
                changed.display(),
                sha256_hex(b"abd")
            )
        );
        let longer = reason(&file("longer", b"abcd"));
        assert!(longer.contains("from byte 3 "), "{longer}");
        assert!(longer.contains("has 4 bytes"), "{longer}");
        let empty = reason(&file("empty", b""));
        assert!(empty.contains("from byte 0 "), "{empty}");
        assert!(empty.contains(EMPTY), "{empty}");

        let missing = tmp.0.join("missing");
        let start = format!("cannot read {}: ", missing.display());
        assert!(reason(&missing).starts_with(&start));
        assert!(compare(&missing, &missing).is_err());
        let folder = format!("{} is not a regular file", tmp.0.display());
        assert_eq!(reason(&tmp.0), folder);
        assert!(compare(&tmp.0, &tmp.0).is_err());
    }

    #[test]
    fn writes_the_checksum_file() {
        let tmp = TempDir::new();
        let dir = &tmp.0;
        fs::write(dir.join("seawall-b"), "abc").unwrap();
        fs::write(dir.join("seawall-a b"), "").unwrap();
        fs::write(dir.join("SHA256SUMS"), "old").unwrap();
        fs::write(dir.join("SHA256SUMS.new"), "cut").unwrap();
        let want = format!("{EMPTY}  seawall-a b\n{ABC}  seawall-b\n");
        for _ in 0..2 {
            sums(dir).unwrap();
            assert_eq!(fs::read_to_string(dir.join("SHA256SUMS")).unwrap(), want);
            assert!(!dir.join("SHA256SUMS.new").exists());
        }
        // The common tool of the system reads it: sha256sum on Linux, shasum on macOS.
        let accepted = [("sha256sum", &["-c"][..]), ("shasum", &["-a", "256", "-c"])]
            .iter()
            .any(|(tool, args)| {
                Command::new(tool)
                    .args(*args)
                    .arg("SHA256SUMS")
                    .current_dir(dir)
                    .output()
                    .is_ok_and(|output| output.status.success())
            });
        assert!(accepted);
    }

    #[test]
    fn refuses_a_folder_that_a_checksum_file_cannot_list() {
        let refused = |fill: &dyn Fn(&Path), part: &str| {
            let tmp = TempDir::new();
            fs::write(tmp.0.join("SHA256SUMS"), "old").unwrap();
            fill(&tmp.0);
            let err = sums(&tmp.0).unwrap_err();
            assert_eq!(err.code, 1);
            assert!(err.reason.contains(part), "{}", err.reason);
            assert_eq!(fs::read(tmp.0.join("SHA256SUMS")).unwrap(), b"old");
        };
        refused(&|_| {}, "holds no file");
        refused(
            &|dir| fs::create_dir(dir.join("sub")).unwrap(),
            "sub is not a regular file",
        );
        refused(
            &|dir| symlink("SHA256SUMS", dir.join("link")).unwrap(),
            "link is not a regular file",
        );
        for name in ["a\\b", "a\nb"] {
            refused(
                &|dir| fs::write(dir.join(name), "x").unwrap(),
                "a name that a checksum file cannot hold",
            );
        }
        // macOS refuses to make a name that is not UTF-8.
        if cfg!(target_os = "linux") {
            refused(
                &|dir| fs::write(dir.join(OsStr::from_bytes(b"a\xff")), "x").unwrap(),
                "a name that a checksum file cannot hold",
            );
        }
        let tmp = TempDir::new();
        assert!(sums(&tmp.0.join("missing")).is_err());
    }

    /// A repository in a temporary folder, with no `GIT_*` variable of the caller.
    struct Repo(TempDir);

    impl Repo {
        fn new() -> Self {
            let repo = Self(TempDir::new());
            repo.git(&["init", "-q"]);
            repo.write("Cargo.toml", "[workspace]\n");
            repo.write(".gitignore", "/target/\n*.log\n");
            repo.write("src/a.rs", "a");
            repo.write("src/deep/b.rs", "b");
            repo.git(&["add", "."]);
            repo
        }

        fn git(&self, args: &[&str]) {
            let mut cmd = Command::new("git");
            cmd.args(args).current_dir(self.root());
            for (name, _) in std::env::vars_os() {
                if name.as_bytes().starts_with(b"GIT_") {
                    cmd.env_remove(name);
                }
            }
            assert!(cmd.output().unwrap().status.success(), "git {args:?}");
        }

        fn root(&self) -> &Path {
            &self.0.0
        }

        fn write(&self, name: &str, text: &str) {
            let path = self.root().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }

        fn copy(&self) -> Result<PathBuf, Failure> {
            copy_from(self.root())
        }
    }

    const REL: &str = "target/xtask/cli copy/other folder";

    fn copy_from(workspace: &Path) -> Result<PathBuf, Failure> {
        let vars: Vec<(OsString, OsString)> = std::env::vars_os().collect();
        let files = list_source(workspace, &vars, LIMIT)?;
        copy_source(workspace, Path::new(REL), &files)
    }

    /// Every file and link below a folder except `target`, as sorted relative paths.
    fn tree(dir: &Path) -> Vec<String> {
        fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let rel = path.strip_prefix(root).unwrap();
                if rel == Path::new("target") {
                    continue;
                }
                if path.is_dir() && !path.is_symlink() {
                    walk(root, &path, out);
                } else {
                    out.push(rel.to_str().unwrap().to_string());
                }
            }
        }
        let mut out = Vec::new();
        walk(dir, dir, &mut out);
        out.sort();
        out
    }

    #[test]
    fn copies_the_source_and_only_what_changed() {
        let repo = Repo::new();
        repo.write("new.rs", "not tracked yet");
        repo.write("noise.log", "ignored");
        let copy = repo.copy().unwrap();
        assert_eq!(copy, repo.root().join(REL));
        let first = [
            ".gitignore",
            "Cargo.toml",
            "new.rs",
            "src/a.rs",
            "src/deep/b.rs",
        ];
        assert_eq!(tree(&copy), first);

        let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        let age = |name: &str| {
            let file = fs::File::options()
                .write(true)
                .open(copy.join(name))
                .unwrap();
            file.set_modified(old).unwrap();
        };
        let time = |name: &str| fs::metadata(copy.join(name)).unwrap().modified().unwrap();
        for name in ["Cargo.toml", "new.rs", "src/a.rs"] {
            age(name);
        }
        fs::create_dir(copy.join("target")).unwrap();
        fs::write(copy.join("target/built"), "kept").unwrap();
        // A changed file, a new mode, a removed file and its folder, a cut file, and a left-over.
        repo.write("src/a.rs", "changed");
        fs::set_permissions(
            repo.root().join("new.rs"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::remove_dir_all(repo.root().join("src/deep")).unwrap();
        fs::write(copy.join(".gitignore"), "/tar").unwrap();
        fs::create_dir(copy.join("left")).unwrap();
        fs::write(copy.join("left/over"), "x").unwrap();
        repo.copy().unwrap();
        assert_eq!(
            tree(&copy),
            [".gitignore", "Cargo.toml", "new.rs", "src/a.rs"]
        );
        assert!(!copy.join("left").exists());
        assert_eq!(fs::read(copy.join("src/a.rs")).unwrap(), b"changed");
        assert_eq!(
            fs::read(copy.join(".gitignore")).unwrap(),
            b"/target/\n*.log\n"
        );
        let mode = fs::metadata(copy.join("new.rs"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
        assert_eq!(fs::read(copy.join("target/built")).unwrap(), b"kept");
        assert_eq!(time("Cargo.toml"), old);
        assert_ne!(time("src/a.rs"), old);
        assert_ne!(time("new.rs"), old);
    }

    /// The program embeds these build outputs, so a copy without them builds another program or none.
    #[test]
    fn copies_the_ignored_files_that_the_program_embeds() {
        let repo = Repo::new();
        repo.write(
            ".gitignore",
            "/target/\n/helper/SHA*\n/web/dist/\n/web/dist.old/\n",
        );
        let embedded = [
            "helper/SHA256SUMS",
            "helper/SHA256SUMS.inputs",
            "web/dist/SHA256SUMS",
            "web/dist/fonts/a.woff2",
        ];
        for name in embedded {
            repo.write(name, name);
        }
        repo.write("helper/SHA256SUMS.new", "ignored");
        repo.write("web/dist.old/app.js", "ignored");
        let copy = repo.copy().unwrap();
        let source = [".gitignore", "Cargo.toml", "src/a.rs", "src/deep/b.rs"];
        let mut want = [&source[..], &embedded].concat();
        want.sort_unstable();
        assert_eq!(tree(&copy), want);
        fs::remove_dir_all(repo.root().join("helper")).unwrap();
        fs::remove_dir_all(repo.root().join("web")).unwrap();
        repo.copy().unwrap();
        assert_eq!(tree(&copy), source);
    }

    #[test]
    fn copies_a_file_that_became_a_folder_and_the_other_way_round() {
        let repo = Repo::new();
        let copy = repo.copy().unwrap();
        fs::remove_file(repo.root().join("src/a.rs")).unwrap();
        repo.write("src/a.rs/inner.rs", "i");
        fs::remove_dir_all(repo.root().join("src/deep")).unwrap();
        repo.write("src/deep", "a file now");
        repo.copy().unwrap();
        assert_eq!(
            tree(&copy),
            [".gitignore", "Cargo.toml", "src/a.rs/inner.rs", "src/deep"]
        );
        // A link of the source stays a link, and a link in the copy is never followed.
        let outside = TempDir::new();
        fs::write(outside.0.join("a.rs"), "mine").unwrap();
        symlink("Cargo.toml", repo.root().join("link")).unwrap();
        fs::remove_dir_all(copy.join("src")).unwrap();
        symlink(&outside.0, copy.join("src")).unwrap();
        repo.copy().unwrap();
        assert_eq!(
            fs::read_link(copy.join("link")).unwrap(),
            Path::new("Cargo.toml")
        );
        assert_eq!(fs::read(copy.join("src/deep")).unwrap(), b"a file now");
        assert_eq!(tree(&outside.0), ["a.rs"]);
        assert_eq!(fs::read(outside.0.join("a.rs")).unwrap(), b"mine");
    }

    #[test]
    fn refuses_a_link_in_the_path_of_the_copy() {
        let outside = TempDir::new();
        fs::write(outside.0.join("mine"), "x").unwrap();
        for part in [
            "target",
            "target/xtask",
            "target/xtask/cli copy",
            REL,
            "target/xtask/cli copy/other folder/target",
        ] {
            let repo = Repo::new();
            let link = repo.root().join(part);
            fs::create_dir_all(link.parent().unwrap()).unwrap();
            symlink(&outside.0, &link).unwrap();
            let err = repo.copy().unwrap_err();
            assert_eq!(err.code, 1);
            let start = format!("{} is a symbolic link", link.display());
            assert!(err.reason.starts_with(&start), "{}", err.reason);
            assert_eq!(tree(&outside.0), ["mine"]);
        }
        // The path of the workspace itself can hold a link, such as /tmp on macOS.
        let repo = Repo::new();
        let link = outside.0.join("workspace");
        symlink(repo.root(), &link).unwrap();
        assert_eq!(copy_from(&link).unwrap(), link.join(REL));
        // A regular file where the folder of the copy must be.
        let copy = repo.root().join(REL);
        fs::remove_dir_all(&copy).unwrap();
        fs::write(&copy, "x").unwrap();
        let err = repo.copy().unwrap_err();
        assert_eq!(err.code, 1);
        let start = format!("cannot create {}: ", copy.display());
        assert!(err.reason.starts_with(&start), "{}", err.reason);
    }

    #[test]
    fn refuses_a_folder_that_is_no_clone() {
        let tmp = TempDir::new();
        fs::write(tmp.0.join("Cargo.toml"), "x").unwrap();
        let err = copy_from(&tmp.0).unwrap_err();
        assert_eq!(err.code, 1);
        let start = "cannot list the source files: ";
        assert!(err.reason.starts_with(start), "{}", err.reason);
        assert!(!tmp.0.join("target").exists());

        // A source folder that another repository ignores.
        let repo = Repo::new();
        repo.write("target/archive/Cargo.toml", "x");
        let err = copy_from(&repo.root().join("target/archive")).unwrap_err();
        assert_eq!(
            err.reason,
            "cannot list the source files: git lists no Cargo.toml in this folder"
        );
    }
}
