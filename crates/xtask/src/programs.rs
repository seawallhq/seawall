//! The programs that the range test uses: the builds of the tree and of its changed copy, and the sets of programs that
//! the jobs of `.github/workflows/integration.yml` build once for all legs.
//!
//! A job of its own makes each set with `xtask range-programs make`, with a list of the commit, the run, the helper and
//! the SHA-256 of each program. Each leg takes its sets with `xtask range-programs take`, which refuses a set whose
//! list or files are not exactly those of the leg's own commit and run. `seawall-range-test --build` makes the same
//! programs with the same calls of cargo for a run without these jobs.

use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::SystemTime;

use crate::inputs::SUMS_PATH;
use crate::sha256_hex;

/// The cases of the range test that use a gateway of the build.
pub const GATEWAY_CASES: [&str; 11] = [
    "full-check",
    "clean-target",
    "host-key",
    "helper-checksum",
    "helper-fails",
    "default-expected",
    "fix-closes",
    "reverse",
    "decline",
    "health-fails",
    "validation",
];

/// The text with the one match of `old` replaced by `new`. No match or more than one is an error,
/// so a changed copy is never built unchanged.
pub fn replace_once(text: &str, old: &str, new: &str, what: &str) -> Result<String, String> {
    match text.matches(old).count() {
        1 => Ok(text.replacen(old, new, 1)),
        n => Err(format!("{what} has {n} matches of {old:?}, not one")),
    }
}

/// An edit of the changed copy of the tree: the file, its one match and the text in its place.
pub struct Edit {
    pub file: &'static str,
    pub old: &'static str,
    pub new: &'static str,
}

/// The edits of `gateway-changed`. `helper-fails` needs a package check that names no package, and
/// `health-fails` a health check that has no time. Neither case reads what the other one needs, so
/// one gateway has both.
pub const EDITS: [Edit; 2] = [
    Edit {
        file: "checks-library/packages.toml",
        old: "argument = \"libde265-0\"",
        new: "argument = \"seawall-range-broken\"",
    },
    Edit {
        file: "crates/gateway/src/health.rs",
        old: "pub const SSH_RECONNECT_TIMEOUT: Duration = Duration::from_secs(20);",
        new: "pub const SSH_RECONNECT_TIMEOUT: Duration = Duration::from_millis(1);",
    },
];

/// The names of the two gateways of the build: the tree's and the one with [`EDITS`].
pub const GATEWAYS: [&str; 2] = ["gateway-main", "gateway-changed"];

/// Copies the folder `from` to the new folder `to`, without the entries of `skip`, which are paths
/// relative to `from`. Each copied file gets the current time as its modification time, so that
/// Cargo builds a copy again in a build folder that holds an earlier copy. Symbolic links are
/// copied as links.
pub fn copy_tree(from: &Path, to: &Path, skip: &[PathBuf]) -> Result<(), String> {
    copy_folder(from, to, Path::new(""), skip, SystemTime::now())
}

/// Copies one folder of the tree. `inside` is its path relative to the top of the copy.
fn copy_folder(
    from: &Path,
    to: &Path,
    inside: &Path,
    skip: &[PathBuf],
    now: SystemTime,
) -> Result<(), String> {
    std::fs::create_dir(to).map_err(|e| format!("cannot create {}: {e}", to.display()))?;
    let entries =
        std::fs::read_dir(from).map_err(|e| format!("cannot read {}: {e}", from.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot read {}: {e}", from.display()))?;
        let name = entry.file_name();
        let relative = inside.join(&name);
        if skip.contains(&relative) {
            continue;
        }
        let source = entry.path();
        let target = to.join(&name);
        let kind = entry
            .file_type()
            .map_err(|e| format!("cannot read {}: {e}", source.display()))?;
        if kind.is_dir() {
            copy_folder(&source, &target, &relative, skip, now)?;
        } else if kind.is_file() {
            std::fs::copy(&source, &target).map_err(|e| {
                format!(
                    "cannot copy {} to {}: {e}",
                    source.display(),
                    target.display()
                )
            })?;
            std::fs::File::options()
                .write(true)
                .open(&target)
                .and_then(|f| f.set_modified(now))
                .map_err(|e| format!("cannot set the time of {}: {e}", target.display()))?;
        } else if kind.is_symlink() {
            copy_link(&source, &target)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn copy_link(source: &Path, target: &Path) -> Result<(), String> {
    let link = std::fs::read_link(source)
        .map_err(|e| format!("cannot read the link {}: {e}", source.display()))?;
    std::os::unix::fs::symlink(&link, target)
        .map_err(|e| format!("cannot create the link {}: {e}", target.display()))
}

#[cfg(not(unix))]
fn copy_link(source: &Path, _target: &Path) -> Result<(), String> {
    Err(format!("cannot copy the link {}", source.display()))
}

/// Runs a program to its end, its output passed through, and fails unless it exits 0.
pub fn run_program(command: &mut Command, what: &str) -> Result<(), String> {
    let status = command
        .stdin(Stdio::null())
        .status()
        .map_err(|e| format!("cannot run {what}: {e}"))?;
    if !status.success() {
        return Err(format!("{what} failed: {status}"));
    }
    Ok(())
}

/// Whether two files have the same bytes.
pub fn same_file(a: &Path, b: &Path) -> Result<bool, String> {
    let read = |p: &Path| -> Result<Vec<u8>, String> {
        let mut bytes = Vec::new();
        std::fs::File::open(p)
            .and_then(|mut f| f.read_to_end(&mut bytes))
            .map_err(|e| format!("cannot read {}: {e}", p.display()))?;
        Ok(bytes)
    };
    Ok(read(a)? == read(b)?)
}

/// The binaries of the build, in the bin folder of the scratch folder or of the folder of `--build`.
pub struct Bins {
    pub dir: PathBuf,
}

impl Bins {
    /// The binaries of a build in the folder.
    pub fn of(folder: &Path) -> Bins {
        Bins {
            dir: folder.join("bin"),
        }
    }

    /// The end of a build: each of the programs is there, and the two gateways differ.
    pub fn checked(self, programs: Programs) -> Result<Bins, String> {
        let [main, changed] = GATEWAYS.map(|name| self.gateway(name));
        let mut want = Vec::new();
        if programs.copy {
            want.push(self.copy_fetch());
        }
        if programs.host {
            want.extend([
                self.seawall(),
                self.executor(),
                main.clone(),
                changed.clone(),
            ]);
        }
        if programs.setup {
            want.push(self.setup());
        }
        if programs.feed {
            want.extend([self.fetch(), self.static_gateway()]);
        }
        for program in want {
            if !program.is_file() {
                return Err(format!("the build has no program {}", program.display()));
            }
        }
        if programs.host && same_file(&main, &changed)? {
            let [main, changed] = GATEWAYS;
            return Err(format!(
                "the {main} build is the same binary as the {changed} build"
            ));
        }
        Ok(self)
    }

    pub fn seawall(&self) -> PathBuf {
        self.dir.join("seawall")
    }

    pub fn executor(&self) -> PathBuf {
        self.dir.join("seawall-executord")
    }

    pub fn copy_fetch(&self) -> PathBuf {
        self.dir.join("seawall-copy-fetch")
    }

    pub fn setup(&self) -> PathBuf {
        self.dir.join("seawall-setup")
    }

    pub fn fetch(&self) -> PathBuf {
        self.dir.join("seawall-fetch")
    }

    /// The gateway for the machines. The others run on the range host.
    pub fn static_gateway(&self) -> PathBuf {
        self.dir.join("gateway-static")
    }

    pub fn gateway(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

/// The programs that a build makes. No case of the integration check uses the program of `copy-shelf`, so for a
/// pull request only the set `runner` has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Programs {
    /// The command line, the executor and the two gateways, which run on the range host.
    pub host: bool,
    /// The setup program.
    pub setup: bool,
    /// The feed program and the static gateway of `feed-service`.
    pub feed: bool,
    /// The package shelf of `copy-shelf`.
    pub copy: bool,
}

impl Programs {
    /// The programs that the cases use. A list in which no case uses one gives every program.
    pub fn of(cases: &[&str]) -> Programs {
        let programs = Programs {
            host: cases.iter().any(|c| GATEWAY_CASES.contains(c)),
            setup: cases.contains(&"setup"),
            feed: cases.contains(&"feed-service"),
            copy: cases.contains(&"copy-shelf"),
        };
        if programs.host || programs.setup || programs.feed || programs.copy {
            return programs;
        }
        Programs {
            host: true,
            setup: true,
            feed: true,
            copy: true,
        }
    }
}

/// The target of the setup program and of the gateway for the machines: static, so they run on a machine
/// with an older C library than the one of the range host. The machines are `x86_64`.
const STATIC_TARGET: &str = "x86_64-unknown-linux-musl";

/// The places of a build: the tree, its build folder, and the cargo to run.
pub struct BuildPlaces {
    pub tree: PathBuf,
    /// `CARGO_TARGET_DIR`, or `target/` of the tree.
    pub target_dir: PathBuf,
    pub cargo: OsString,
}

impl BuildPlaces {
    /// The places of this tree.
    pub fn of_the_tree() -> Result<BuildPlaces, String> {
        let tree = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let tree = tree
            .canonicalize()
            .map_err(|e| format!("cannot find the tree {}: {e}", tree.display()))?;
        let target_dir = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| tree.join("target"));
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"));
        Ok(BuildPlaces {
            tree,
            target_dir,
            cargo,
        })
    }

    /// The build folder of the changed copies, inside the tree's build folder, so that their
    /// builds never replace a binary of the tree's own build.
    pub fn copies_dir(&self) -> PathBuf {
        self.target_dir.join("range-test-copies")
    }
}

/// `cargo build --release --locked` of the packages of the tree at `tree`, into the build folder, for
/// the range host or for another target.
fn cargo_build(
    places: &BuildPlaces,
    tree: &Path,
    target_dir: &Path,
    packages: &[&str],
    target: Option<&str>,
) -> Result<(), String> {
    let mut command = Command::new(&places.cargo);
    command
        .args(["build", "--release", "--locked", "--manifest-path"])
        .arg(tree.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", target_dir);
    for p in packages {
        command.args(["-p", p]);
    }
    if let Some(target) = target {
        command.args(["--target", target]);
        // The C code of a crate needs only the headers of the compiler, so no musl compiler is needed.
        command.env(format!("CC_{}", target.replace('-', "_")), "gcc");
    }
    run_program(&mut command, &format!("cargo build of {}", tree.display()))
}

/// Copies a built binary out of the build folder.
fn copy_out(target_dir: &Path, binary: &str, to: &Path) -> Result<(), String> {
    let from = target_dir.join("release").join(binary);
    std::fs::copy(&from, to)
        .map(|_| ())
        .map_err(|e| format!("cannot copy {} to {}: {e}", from.display(), to.display()))
}

/// The entries of the tree that its copies leave out, relative to the tree: `target`, `.git` and
/// each of the folders that lies inside the tree under another name: the build folder and the folder
/// that the copy goes to. Every path must exist, and `tree` must be canonical.
fn copy_skips(tree: &Path, folders: &[&Path]) -> Result<Vec<PathBuf>, String> {
    let mut skip = vec![PathBuf::from("target"), PathBuf::from(".git")];
    for folder in folders {
        let folder = folder
            .canonicalize()
            .map_err(|e| format!("cannot find the folder {}: {e}", folder.display()))?;
        if let Ok(inside) = folder.strip_prefix(tree)
            && !skip.iter().any(|s| s == inside)
        {
            skip.push(inside.to_path_buf());
        }
    }
    Ok(skip)
}

/// The case `build`: those of the [`Programs`] that the run uses: the package shelf, the gateway, the
/// executor and the command line of the tree, the setup program, the feed program and a static gateway, and last the
/// gateway of a copy with [`EDITS`], built in [`BuildPlaces::copies_dir`]. The programs go to `bin/` of the folder. The
/// two gateways must differ. Each call of cargo gets the same packages in every run that has them, so a program never
/// depends on the cases of the run for the features of its crates.
pub fn build(places: &BuildPlaces, folder: &Path, programs: Programs) -> Result<Bins, String> {
    let bins = Bins::of(folder);
    std::fs::create_dir_all(&bins.dir)
        .map_err(|e| format!("cannot create {}: {e}", bins.dir.display()))?;
    let (tree, target_dir) = (&places.tree, &places.target_dir);
    let static_dir = target_dir.join(STATIC_TARGET);
    let target = Some(STATIC_TARGET);
    if programs.copy {
        cargo_build(places, tree, target_dir, &["copy-fetch"], None)?;
        copy_out(target_dir, "seawall-copy-fetch", &bins.copy_fetch())?;
    }
    if programs.setup {
        // A build of its own, so that the setup program gets no feature of a crate that only the gateway asks for.
        cargo_build(places, tree, target_dir, &["setup"], target)?;
        copy_out(&static_dir, "seawall-setup", &bins.setup())?;
    }
    if programs.feed {
        cargo_build(places, tree, target_dir, &["fetch"], None)?;
        copy_out(target_dir, "seawall-fetch", &bins.fetch())?;
        cargo_build(places, tree, target_dir, &["gateway"], target)?;
        copy_out(&static_dir, "seawall-gatewayd", &bins.static_gateway())?;
    }
    if programs.host {
        cargo_build(
            places,
            tree,
            target_dir,
            &["gateway", "executor", "cli"],
            None,
        )?;
        copy_out(
            target_dir,
            "seawall-gatewayd",
            &bins.gateway("gateway-main"),
        )?;
        copy_out(target_dir, "seawall-executord", &bins.executor())?;
        copy_out(target_dir, "seawall", &bins.seawall())?;
        let copies = places.copies_dir();
        let skip = copy_skips(tree, &[target_dir, folder])?;
        let [_, changed] = GATEWAYS;
        let copy = folder.join("tree-changed");
        copy_tree(tree, &copy, &skip)?;
        for edit in &EDITS {
            let path = copy.join(edit.file);
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            std::fs::write(&path, replace_once(&text, edit.old, edit.new, edit.file)?)
                .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        }
        cargo_build(places, &copy, &copies, &["gateway"], None)?;
        copy_out(&copies, "seawall-gatewayd", &bins.gateway(changed))?;
        std::fs::remove_dir_all(&copy)
            .map_err(|e| format!("cannot remove {}: {e}", copy.display()))?;
    }
    bins.checked(programs)
}

/// A set of programs that one job builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Set {
    /// The range test itself and the program of the step `conform`, and the package shelf.
    Runner,
    /// [`Programs::host`].
    Host,
    /// [`Programs::setup`] and [`Programs::feed`], which run on the machines.
    Machines,
}

impl Set {
    pub const ALL: [Set; 3] = [Set::Runner, Set::Host, Set::Machines];

    pub fn name(self) -> &'static str {
        match self {
            Set::Runner => "runner",
            Set::Host => "host",
            Set::Machines => "machines",
        }
    }

    pub fn from_name(name: &str) -> Option<Set> {
        Set::ALL.into_iter().find(|set| set.name() == name)
    }

    /// The files of the set, in the order of its list.
    pub fn files(self) -> &'static [&'static str] {
        match self {
            Set::Runner => &[
                "seawall-range-test",
                "seawall-record-trace",
                "seawall-copy-fetch",
            ],
            Set::Host => &[
                "seawall",
                "seawall-executord",
                "gateway-main",
                "gateway-changed",
            ],
            Set::Machines => &["seawall-setup", "seawall-fetch", "gateway-static"],
        }
    }

    /// The file name of the list of the set.
    pub fn list_name(self) -> String {
        format!("{}.list", self.name())
    }

    fn programs(self) -> Programs {
        Programs {
            host: self == Set::Host,
            setup: self == Set::Machines,
            feed: self == Set::Machines,
            copy: self == Set::Runner,
        }
    }
}

/// What a set belongs to: the commit and the run of the workflow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub commit: String,
    pub run: String,
}

/// The list of a set: what it belongs to, the helper of the tree, and the SHA-256 of each program. The gateway holds the
/// checksums of the helper, so a set of a tree with another helper is another set.
fn list(tree: &Path, set: Set, origin: &Origin, programs: &[Vec<u8>]) -> Result<String, String> {
    let sums = tree.join(SUMS_PATH);
    let helper = match set {
        // Its job builds no helper, and none of its programs holds the checksums.
        Set::Runner => "none".to_string(),
        Set::Host | Set::Machines => sha256_hex(&read_file(&sums)?),
    };
    let mut out = format!(
        "set {}\ncommit {}\nrun {}\nhelper {helper}\n",
        set.name(),
        origin.commit,
        origin.run
    );
    for (name, bytes) in set.files().iter().zip(programs) {
        out.push_str(&format!("{}  {name}\n", sha256_hex(bytes)));
    }
    Ok(out)
}

/// The bytes of a file. A symbolic link or a folder is an error.
fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    let kind = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot find {}: {e}", path.display()))?;
    if !kind.is_file() {
        return Err(format!("{} is not a file", path.display()));
    }
    std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

/// Builds a set into `bin/` of the new folder, with its list.
pub fn make(places: &BuildPlaces, folder: &Path, set: Set, origin: &Origin) -> Result<(), String> {
    std::fs::create_dir(folder).map_err(|e| format!("cannot create {}: {e}", folder.display()))?;
    let bins = Bins::of(folder);
    if set == Set::Runner {
        std::fs::create_dir(&bins.dir)
            .map_err(|e| format!("cannot create {}: {e}", bins.dir.display()))?;
        let (tree, target_dir) = (&places.tree, &places.target_dir);
        cargo_build(places, tree, target_dir, &["range-test"], None)?;
        cargo_build(places, tree, target_dir, &["record-trace"], None)?;
        for name in ["seawall-range-test", "seawall-record-trace"] {
            copy_out(target_dir, name, &bins.dir.join(name))?;
        }
    }
    let bins = build(places, folder, set.programs())?;
    write_list(&places.tree, &bins.dir, set, origin)
}

/// Writes the list of the programs of a set next to them.
fn write_list(tree: &Path, bin: &Path, set: Set, origin: &Origin) -> Result<(), String> {
    let programs: Result<Vec<_>, String> = set
        .files()
        .iter()
        .map(|name| read_file(&bin.join(name)))
        .collect();
    let path = bin.join(set.list_name());
    std::fs::write(&path, list(tree, set, origin, &programs?)?)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Copies the sets that came to the folder `from` into `bin/` of the new folder. Each list must be exactly the one that
/// this commit and run give for the bytes that are copied, so a missing, changed or foreign program is an error.
pub fn take(
    tree: &Path,
    from: &Path,
    folder: &Path,
    sets: &[Set],
    origin: &Origin,
) -> Result<(), String> {
    let mut taken = Vec::new();
    for set in sets {
        let bad = |e: String| format!("the set {} is refused: {e}", set.name());
        let got = read_file(&from.join(set.list_name())).map_err(bad)?;
        let programs: Result<Vec<_>, String> = set
            .files()
            .iter()
            .map(|name| read_file(&from.join(name)))
            .collect();
        let programs = programs.map_err(bad)?;
        let want = list(tree, *set, origin, &programs).map_err(bad)?;
        if got != want.as_bytes() {
            let got = String::from_utf8_lossy(&got);
            let line = want
                .lines()
                .zip(got.lines())
                .find(|(want, got)| want != got);
            return Err(bad(match line {
                Some((want, got)) => format!("its list has {got:?}, and this leg has {want:?}"),
                None => "its list has more or fewer lines than this leg".to_string(),
            }));
        }
        taken.extend(set.files().iter().zip(programs));
    }
    // Nothing is copied before every set has passed.
    let bin = Bins::of(folder).dir;
    std::fs::create_dir(folder)
        .and_then(|()| std::fs::create_dir(&bin))
        .map_err(|e| format!("cannot create {}: {e}", bin.display()))?;
    for (name, bytes) in taken {
        let path = bin.join(name);
        std::fs::write(&path, bytes)
            .and_then(|()| set_executable(&path))
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    }
    Ok(())
}

/// An artifact of a workflow keeps no mode.
#[cfg(unix)]
fn set_executable(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn the_edits_match_once() {
        assert_eq!(replace_once("a x b", "x", "y", "f").unwrap(), "a y b");
        assert!(replace_once("a b", "x", "y", "f").is_err());
        assert!(replace_once("x x", "x", "y", "f").is_err());
    }

    /// The edits match the files of this tree exactly once.
    #[test]
    fn the_changes_match_the_tree() {
        for (edit, text) in EDITS.iter().zip([
            include_str!("../../../checks-library/packages.toml"),
            include_str!("../../gateway/src/health.rs"),
        ]) {
            let changed = replace_once(text, edit.old, edit.new, edit.file).unwrap();
            assert_ne!(changed, text, "{}", edit.file);
        }
    }

    #[test]
    fn a_tree_copy_skips_the_build_folder_and_git() {
        let dir = std::env::temp_dir().join(format!("range-test-copy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let from = dir.join("from");
        std::fs::create_dir_all(from.join("target/release")).unwrap();
        std::fs::create_dir_all(from.join(".git")).unwrap();
        std::fs::create_dir_all(from.join("crates/a/target")).unwrap();
        std::fs::create_dir_all(from.join("out/build")).unwrap();
        std::fs::write(from.join("out/build/bin"), "x").unwrap();
        std::fs::write(from.join("out/kept"), "z").unwrap();
        std::fs::write(from.join("Cargo.toml"), "x").unwrap();
        std::fs::write(from.join("target/release/bin"), "x").unwrap();
        std::fs::write(from.join("crates/a/target/kept"), "y").unwrap();
        std::fs::write(from.join(".git/HEAD"), "x").unwrap();
        let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        std::fs::File::options()
            .write(true)
            .open(from.join("Cargo.toml"))
            .unwrap()
            .set_modified(old)
            .unwrap();
        let to = dir.join("to");
        let skip = ["target", ".git", "out/build"].map(PathBuf::from);
        copy_tree(&from, &to, &skip).unwrap();
        assert_eq!(std::fs::read_to_string(to.join("Cargo.toml")).unwrap(), "x");
        assert_eq!(
            std::fs::read_to_string(to.join("crates/a/target/kept")).unwrap(),
            "y"
        );
        assert_eq!(std::fs::read_to_string(to.join("out/kept")).unwrap(), "z");
        assert!(!to.join("target").exists());
        assert!(!to.join(".git").exists());
        assert!(!to.join("out/build").exists());
        let modified = std::fs::metadata(to.join("Cargo.toml"))
            .unwrap()
            .modified()
            .unwrap();
        assert!(modified > old);
        assert!(copy_tree(&from, &to, &[]).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The build script of the gateway compares the digest of the helper's sources. A copy of the
    /// build must give the value of the tree, also after its edit, or its release build fails.
    #[test]
    fn a_tree_copy_has_the_digest_of_the_tree() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let want = crate::inputs::digest(&root).unwrap();
        let dir =
            std::env::temp_dir().join(format!("range-programs-digest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let copy = dir.join("tree");
        let skip = ["target", ".git"].map(PathBuf::from);
        copy_tree(&root, &copy, &skip).unwrap();
        assert_eq!(crate::inputs::digest(&copy).unwrap(), want);
        for edit in &EDITS {
            let file = copy.join(edit.file);
            let text = std::fs::read_to_string(&file).unwrap();
            std::fs::write(
                &file,
                replace_once(&text, edit.old, edit.new, edit.file).unwrap(),
            )
            .unwrap();
            assert_eq!(crate::inputs::digest(&copy).unwrap(), want, "{}", edit.file);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_copies_skip_a_build_folder_inside_the_tree() {
        let dir = std::env::temp_dir().join(format!("range-test-skips-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for folder in ["tree/target", "tree/build", "tree/out/build", "elsewhere"] {
            std::fs::create_dir_all(dir.join(folder)).unwrap();
        }
        let dir = dir.canonicalize().unwrap();
        let tree = dir.join("tree");
        let skips = |target_dir: &str| -> Vec<String> {
            copy_skips(&tree, &[&dir.join(target_dir)])
                .unwrap()
                .iter()
                .map(|s| s.to_string_lossy().into_owned())
                .collect()
        };
        assert_eq!(skips("tree/target"), ["target", ".git"]);
        assert_eq!(skips("tree/build"), ["target", ".git", "build"]);
        assert_eq!(skips("tree/out/build"), ["target", ".git", "out/build"]);
        // A path with `..` names the same folder.
        assert_eq!(
            skips("elsewhere/../tree/build"),
            ["target", ".git", "build"]
        );
        assert_eq!(skips("elsewhere"), ["target", ".git"]);
        assert!(copy_skips(&tree, &[&dir.join("missing")]).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_built_folder_has_every_program_and_two_gateways() {
        let dir = std::env::temp_dir().join(format!("range-programs-built-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        let [main, changed] = GATEWAYS;
        let programs = [
            "seawall",
            "seawall-executord",
            "seawall-copy-fetch",
            "seawall-setup",
            "seawall-fetch",
            "gateway-static",
            main,
            changed,
        ];
        for program in programs {
            std::fs::write(dir.join("bin").join(program), program).unwrap();
        }
        let every = Programs::of(&[]);
        // Faults: a run of every case, or a build for no named case, leaves a program out.
        assert_eq!(Programs::of(&["build"]), every);
        let check = || Bins::of(&dir).checked(every).map(|_| ());
        assert_eq!(check(), Ok(()));
        for program in programs {
            let path = dir.join("bin").join(program);
            std::fs::remove_file(&path).unwrap();
            assert!(check().unwrap_err().contains("has no program"), "{program}");
            std::fs::write(&path, program).unwrap();
        }
        // A run needs only the programs that its cases use.
        for (case, unused, used) in [
            ("setup", "seawall-fetch", "seawall-setup"),
            ("feed-service", main, "gateway-static"),
            ("full-check", "seawall-setup", "seawall-executord"),
            ("setup", "seawall-copy-fetch", "seawall-setup"),
            ("copy-shelf", "seawall-setup", "seawall-copy-fetch"),
        ] {
            let check = || {
                let programs = Programs::of(&["build", "way-in", case]);
                Bins::of(&dir).checked(programs).map(|_| ())
            };
            for (program, there) in [(unused, true), (used, false)] {
                let path = dir.join("bin").join(program);
                std::fs::remove_file(&path).unwrap();
                assert_eq!(check().is_ok(), there, "{case} {program}");
                std::fs::write(&path, program).unwrap();
            }
        }
        std::fs::write(dir.join("bin").join(changed), main).unwrap();
        assert!(check().unwrap_err().contains("the same binary"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The programs of the sets are those of the build, each in one set.
    #[test]
    fn each_program_is_in_one_set() {
        let mut files: Vec<&str> = Set::ALL
            .iter()
            .flat_map(|set| set.files())
            .copied()
            .collect();
        files.sort_unstable();
        assert_eq!(files.windows(2).find(|w| w[0] == w[1]), None);
        for set in Set::ALL {
            assert_eq!(Set::from_name(set.name()), Some(set));
        }
        assert_eq!(Set::from_name("every"), None);
        // Fault: a program of the build is in no set, so no leg gets it.
        let dir = std::env::temp_dir().join(format!("range-programs-sets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        for set in Set::ALL {
            for name in set.files() {
                std::fs::write(dir.join("bin").join(name), name).unwrap();
            }
            assert!(Bins::of(&dir).checked(set.programs()).is_ok(), "{set:?}");
        }
        assert!(Bins::of(&dir).checked(Programs::of(&[])).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Faults: a leg takes a program that is missing, changed, a link, or of another commit, run or helper.
    #[test]
    fn a_leg_takes_only_the_programs_of_its_own_run() {
        let dir = std::env::temp_dir().join(format!("range-programs-take-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (tree, from, to) = (dir.join("tree"), dir.join("from"), dir.join("to"));
        std::fs::create_dir_all(tree.join("helper")).unwrap();
        std::fs::create_dir_all(&from).unwrap();
        let sums = tree.join(SUMS_PATH);
        let origin = Origin {
            commit: "c1".to_string(),
            run: "7".to_string(),
        };
        let fresh = || {
            std::fs::write(&sums, "sums\n").unwrap();
            for set in Set::ALL {
                for name in set.files() {
                    let _ = std::fs::remove_file(from.join(name));
                    std::fs::write(from.join(name), name).unwrap();
                }
                write_list(&tree, &from, set, &origin).unwrap();
            }
            let _ = std::fs::remove_dir_all(&to);
        };
        let refused = |sets: &[Set], origin: &Origin| {
            let error = take(&tree, &from, &to, sets, origin).unwrap_err();
            assert!(!to.exists(), "a refused take leaves programs: {error}");
            error
        };
        for set in Set::ALL {
            fresh();
            take(&tree, &from, &to, &[set], &origin).unwrap();
            assert_eq!(
                std::fs::read_dir(to.join("bin")).unwrap().count(),
                set.files().len()
            );
            for name in set.files() {
                let path = to.join("bin").join(name);
                assert_eq!(std::fs::read_to_string(&path).unwrap(), *name);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
                    assert_eq!(mode & 0o777, 0o755);
                }
                fresh();
                std::fs::write(from.join(name), "changed").unwrap();
                assert!(refused(&Set::ALL, &origin).contains(name));
                std::fs::remove_file(from.join(name)).unwrap();
                assert!(refused(&Set::ALL, &origin).contains("cannot find"));
                #[cfg(unix)]
                {
                    std::fs::write(from.join("elsewhere"), name).unwrap();
                    std::os::unix::fs::symlink("elsewhere", from.join(name)).unwrap();
                    assert!(refused(&Set::ALL, &origin).contains("is not a file"));
                    std::fs::remove_file(from.join("elsewhere")).unwrap();
                }
                fresh();
                take(&tree, &from, &to, &[set], &origin).unwrap();
            }
            for other in [("c2", "7"), ("c1", "8")] {
                fresh();
                let other = Origin {
                    commit: other.0.to_string(),
                    run: other.1.to_string(),
                };
                assert!(refused(&[set], &other).contains("this leg has"));
            }
            fresh();
            let path = from.join(set.list_name());
            let text = std::fs::read_to_string(&path).unwrap();
            std::fs::write(&path, format!("{text}more\n")).unwrap();
            assert!(refused(&[set], &origin).contains("more or fewer lines"));
            std::fs::remove_file(&path).unwrap();
            assert!(refused(&[set], &origin).contains("cannot find"));
        }
        // The gateway of a job with another helper refuses the helper of the leg.
        fresh();
        std::fs::write(&sums, "other\n").unwrap();
        assert!(refused(&[Set::Host], &origin).contains("helper"));
        assert!(refused(&[Set::Machines], &origin).contains("helper"));
        take(&tree, &from, &to, &[Set::Runner], &origin).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
