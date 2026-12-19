//! The build tool of the workspace: builds and tests the static helper `seawall-helper` and
//! writes or checks `helper/SHA256SUMS`.
//!
//! docs/designs/check_library.md, "The Rust helper", "Reproducible builds", and "CL0 Rust helper",
//! task 7, give the commands. crates/xtask/README.md describes them for a reader.

#![forbid(unsafe_code)]

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode};

use sha2::{Digest, Sha256};

const USAGE: &str = "usage: xtask helper-build [--target <triple>] [--check]
       xtask helper-test --target <triple>
<triple> is x86_64-unknown-linux-musl or aarch64-unknown-linux-musl";

/// The sums file, relative to the workspace root.
const SUMS_PATH: &str = "helper/SHA256SUMS";

/// A target that the helper is built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    X86_64,
    Aarch64,
}

impl Target {
    /// Every target, in the order of the lines of `helper/SHA256SUMS`.
    const ALL: [Self; 2] = [Self::X86_64, Self::Aarch64];

    fn from_triple(triple: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.triple() == triple)
    }

    fn triple(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-unknown-linux-musl",
            Self::Aarch64 => "aarch64-unknown-linux-musl",
        }
    }

    /// The name of the copied output and of its line in `helper/SHA256SUMS`.
    fn file_name(self) -> &'static str {
        match self {
            Self::X86_64 => "seawall-helper-x86_64",
            Self::Aarch64 => "seawall-helper-aarch64",
        }
    }
}

/// A command line of xtask.
#[derive(Debug, PartialEq, Eq)]
enum Cmd {
    HelperBuild { target: Option<Target>, check: bool },
    HelperTest { target: Target },
}

/// Parses the arguments after the program name. The error is the reason of a usage error.
fn parse_args(args: &[String]) -> Result<Cmd, String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err("no subcommand".to_string());
    };
    if sub != "helper-build" && sub != "helper-test" {
        return Err(format!("unknown subcommand: {sub}"));
    }
    let mut target = None;
    let mut check = false;
    let mut words = rest.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "--target" => {
                if target.is_some() {
                    return Err("--target given twice".to_string());
                }
                let Some(triple) = words.next() else {
                    return Err("--target needs a triple".to_string());
                };
                let Some(t) = Target::from_triple(triple) else {
                    return Err(format!("unknown target: {triple}"));
                };
                target = Some(t);
            }
            "--check" if sub == "helper-build" => {
                if check {
                    return Err("--check given twice".to_string());
                }
                check = true;
            }
            other => return Err(format!("unknown option: {other}")),
        }
    }
    if sub == "helper-build" {
        return Ok(Cmd::HelperBuild { target, check });
    }
    match target {
        Some(target) => Ok(Cmd::HelperTest { target }),
        None => Err("helper-test needs --target <triple>".to_string()),
    }
}

/// Removes the `.` and `..` parts of a path by hand, with no symbolic link resolved, so that
/// the result is the path that cargo passes to rustc.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(part);
                }
            }
            other => out.push(other),
        }
    }
    out
}

/// The workspace root: two folders above this crate.
fn workspace_root() -> PathBuf {
    normalize(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
}

/// The cargo home: `CARGO_HOME` when set, else `$HOME/.cargo`.
fn cargo_home(vars: &[(OsString, OsString)]) -> Option<PathBuf> {
    let get = |name: &str| {
        vars.iter()
            .find(|(k, v)| k == name && !v.is_empty())
            .map(|(_, v)| PathBuf::from(v))
    };
    get("CARGO_HOME").or_else(|| get("HOME").map(|home| home.join(".cargo")))
}

/// The linker script that drops the `.comment` section, relative to the workspace root.
const NO_COMMENT_LD: &str = "crates/xtask/no-comment.ld";

/// The variable that makes xtask run as the rustc wrapper of the child `cargo`. Its value is the
/// caller's own wrapper, such as sccache, or empty.
const WRAPPER_VAR: &str = "XTASK_INNER_RUSTC_WRAPPER";

/// The value of `CARGO_ENCODED_RUSTFLAGS`: the flags of "Reproducible builds", one per
/// field, separated by the 0x1f byte, so that a folder name with a space stays one flag.
fn encoded_rustflags(workspace: &Path, cargo_home: &Path) -> OsString {
    let mut remap_workspace = OsString::from("--remap-path-prefix=");
    remap_workspace.push(workspace);
    remap_workspace.push("=/seawall");
    let mut remap_cargo_home = OsString::from("--remap-path-prefix=");
    remap_cargo_home.push(cargo_home);
    remap_cargo_home.push("=/cargo");
    let mut no_comment = OsString::from("link-arg=-T");
    no_comment.push(workspace.join(NO_COMMENT_LD));
    let flags = [
        OsString::from("-C"),
        OsString::from("target-feature=+crt-static"),
        OsString::from("-C"),
        OsString::from("linker=rust-lld"),
        OsString::from("-C"),
        no_comment,
        remap_workspace,
        remap_cargo_home,
    ];
    let mut out = OsString::new();
    for (i, flag) in flags.iter().enumerate() {
        if i > 0 {
            out.push("\u{1f}");
        }
        out.push(flag);
    }
    out
}

/// Whether the child `cargo` must not see a variable of the caller, because it could change the
/// bytes of the helper or move the outputs. `RUSTC_WRAPPER` and `CARGO_BUILD_RUSTC_WRAPPER` are
/// removed too, but their value runs inside the wrapper of xtask (see `child_env`).
fn is_removed(name: &str) -> bool {
    const EXACT: [&str; 11] = [
        "RUSTFLAGS",
        "CARGO_BUILD_RUSTFLAGS",
        "CARGO_INCREMENTAL",
        "RUSTC",
        "CARGO_BUILD_RUSTC",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
        "RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_TARGET_DIR",
        "CARGO_BUILD_TARGET_DIR",
    ];
    EXACT.contains(&name)
        || name.starts_with("CARGO_PROFILE_HELPER_")
        || name.starts_with("CARGO_PROFILE_RELEASE_")
        || (name.starts_with("CARGO_TARGET_")
            && (name.ends_with("_RUSTFLAGS") || name.ends_with("_LINKER")))
}

/// The environment changes of a child `cargo`.
#[derive(Debug, PartialEq, Eq)]
struct ChildEnv {
    remove: Vec<OsString>,
    set: Vec<(OsString, OsString)>,
}

/// Builds the environment of the child `cargo` from the caller's variables. `helper-build` and
/// `helper-test` both call it, so the flags live in one place.
///
/// `xtask` is the path of this program. It becomes `RUSTC_WRAPPER`, so that every rustc run of
/// the child goes through `wrapped_rustc_args`. The caller's `RUSTC_WRAPPER`, else its
/// `CARGO_BUILD_RUSTC_WRAPPER`, goes in `XTASK_INNER_RUSTC_WRAPPER`, and the wrapper runs rustc
/// through it.
fn child_env(
    vars: &[(OsString, OsString)],
    workspace: &Path,
    cargo_home: &Path,
    xtask: &Path,
) -> ChildEnv {
    let remove = vars
        .iter()
        .filter(|(k, _)| k.to_str().is_some_and(is_removed))
        .map(|(k, _)| k.clone())
        .collect();
    let get = |name: &str| {
        vars.iter()
            .find(|(k, v)| k == name && !v.is_empty())
            .map(|(_, v)| v.clone())
    };
    let inner = get("RUSTC_WRAPPER")
        .or_else(|| get("CARGO_BUILD_RUSTC_WRAPPER"))
        .unwrap_or_default();
    let set = vec![
        (
            OsString::from("CARGO_ENCODED_RUSTFLAGS"),
            encoded_rustflags(workspace, cargo_home),
        ),
        (
            OsString::from("RUSTC_WRAPPER"),
            xtask.as_os_str().to_owned(),
        ),
        (OsString::from(WRAPPER_VAR), inner),
    ];
    ChildEnv { remove, set }
}

/// The arguments that the wrapper gives rustc. For a crate built with `--target`, the value of
/// `-C metadata` becomes a hash of the package name and version, the crate name, the crate types,
/// the target and `--test`. Cargo's own value mixes in the hashes of the build scripts, which
/// are built for the host and hash the host triple (cargo issue 8140), and the value decides the
/// symbol names and so the order of the code in the helper. Every other run of rustc, such as a
/// build script or `rustc -vV`, keeps its arguments.
fn wrapped_rustc_args(args: &[OsString], pkg_name: &str, pkg_version: &str) -> Vec<OsString> {
    let value_of = |flag: &str| -> Vec<&OsStr> {
        args.windows(2)
            .filter(|w| w[0] == flag)
            .map(|w| w[1].as_os_str())
            .collect()
    };
    let Some(target) = value_of("--target").first().copied() else {
        return args.to_vec();
    };
    let mut key = OsString::new();
    for part in [OsStr::new(pkg_name), OsStr::new(pkg_version), target] {
        key.push(part);
        key.push("\n");
    }
    for name in value_of("--crate-name") {
        key.push("crate-name=");
        key.push(name);
        key.push("\n");
    }
    for kind in value_of("--crate-type") {
        key.push("crate-type=");
        key.push(kind);
        key.push("\n");
    }
    if args.iter().any(|a| a == "--test") {
        key.push("--test\n");
    }
    let hash = sha256_hex(key.as_encoded_bytes());
    let metadata = format!("metadata={}", &hash[..16]);
    let mut out = Vec::with_capacity(args.len());
    let mut after_c = false;
    for arg in args {
        let text = arg.to_str().unwrap_or("");
        if after_c && text.starts_with("metadata=") {
            out.push(OsString::from(&metadata));
        } else if text.starts_with("-Cmetadata=") {
            out.push(OsString::from(format!("-C{metadata}")));
        } else {
            out.push(arg.clone());
        }
        after_c = arg == "-C";
    }
    out
}

/// Runs as the rustc wrapper of the child `cargo`: `args` are the rustc path and its arguments.
fn rustc_wrapper(inner: OsString, args: &[OsString]) -> ExitCode {
    let Some((rustc, rest)) = args.split_first() else {
        eprintln!("xtask: the rustc wrapper got no rustc");
        return ExitCode::from(1);
    };
    let var = |name: &str| std::env::var(name).unwrap_or_default();
    let rest = wrapped_rustc_args(rest, &var("CARGO_PKG_NAME"), &var("CARGO_PKG_VERSION"));
    let mut cmd = if inner.is_empty() {
        Command::new(rustc)
    } else {
        let mut cmd = Command::new(&inner);
        cmd.arg(rustc);
        cmd
    };
    cmd.args(rest);
    match cmd.status() {
        Ok(status) => match status.code() {
            Some(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
            None => ExitCode::from(1),
        },
        Err(err) => {
            eprintln!("xtask: cannot start rustc: {err}");
            ExitCode::from(1)
        }
    }
}

/// The runner variable that `helper-test` sets: `qemu-aarch64` for aarch64, none for x86_64.
fn test_runner(target: Target) -> Option<(OsString, OsString)> {
    match target {
        Target::X86_64 => None,
        Target::Aarch64 => Some((
            OsString::from("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER"),
            OsString::from("qemu-aarch64"),
        )),
    }
}

fn target_dir_args(workspace: &Path) -> [OsString; 2] {
    [
        OsString::from("--target-dir"),
        workspace.join("target").into_os_string(),
    ]
}

/// The arguments of `cargo build` for one target.
fn build_args(target: Target, workspace: &Path) -> Vec<OsString> {
    let mut args: Vec<OsString> = [
        "build",
        "--locked",
        "-p",
        "helper",
        "--bin",
        "seawall-helper",
        "--profile",
        "helper",
        "--target",
        target.triple(),
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    args.extend(target_dir_args(workspace));
    args
}

/// The arguments of `cargo test` for one target.
fn test_args(target: Target, workspace: &Path) -> Vec<OsString> {
    let mut args: Vec<OsString> = [
        "test",
        "--locked",
        "-p",
        "helper",
        "--profile",
        "helper",
        "--target",
        target.triple(),
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    args.extend(target_dir_args(workspace));
    args
}

/// The SHA-256 of some bytes in lower-case hex.
fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        // Writing to a String cannot fail.
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// One line of `helper/SHA256SUMS`, with its newline.
fn sums_line(target: Target, hex: &str) -> String {
    format!("{hex}  {}\n", target.file_name())
}

/// The whole `helper/SHA256SUMS` for the built targets, in the order given.
fn sums_text(built: &[(Target, String)]) -> String {
    built.iter().map(|(t, hex)| sums_line(*t, hex)).collect()
}

/// The hash that a sums file gives for a target: the first line that names its file, if any.
fn hash_in_file(file: &str, target: Target) -> Option<&str> {
    file.lines().find_map(|line| {
        let (hash, name) = line.split_once("  ")?;
        (name == target.file_name()).then_some(hash)
    })
}

/// Compares the built hashes with the sums file. Without `--target` (`whole`), the file must be
/// exactly the lines of the build; with it, the built line must be one of the file's lines.
/// The result holds one reason per difference, empty when the file matches.
fn check_sums(file: &str, built: &[(Target, String)], whole: bool) -> Vec<String> {
    let mut reasons = Vec::new();
    for (target, hex) in built {
        let line = sums_line(*target, hex);
        let found = file.lines().any(|l| l == line.trim_end_matches('\n'));
        if !found {
            let says = hash_in_file(file, *target).unwrap_or("no line");
            reasons.push(format!(
                "the SHA-256 of {} is {hex}, {SUMS_PATH} says {says}",
                target.file_name()
            ));
        }
    }
    if whole && reasons.is_empty() && file != sums_text(built) {
        reasons.push(format!(
            "{SUMS_PATH} is not exactly the {} lines of the build",
            built.len()
        ));
    }
    reasons
}

/// A failure of a command, as its reason and exit code.
struct Failure {
    reason: String,
    code: u8,
}

fn fail(reason: String) -> Failure {
    Failure { reason, code: 1 }
}

/// The context of a run: where the workspace is and what the child `cargo` gets.
struct Ctx {
    workspace: PathBuf,
    cargo: OsString,
    env: ChildEnv,
}

impl Ctx {
    fn new() -> Result<Self, Failure> {
        let vars: Vec<(OsString, OsString)> = std::env::vars_os().collect();
        let workspace = workspace_root();
        let Some(home) = cargo_home(&vars) else {
            return Err(fail("neither CARGO_HOME nor HOME is set".to_string()));
        };
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"));
        let xtask = std::env::current_exe()
            .map_err(|err| fail(format!("cannot find the path of xtask: {err}")))?;
        let env = child_env(&vars, &workspace, &home, &xtask);
        Ok(Self {
            workspace,
            cargo,
            env,
        })
    }

    /// Runs the child `cargo` from the workspace root, its output going through to the caller.
    fn cargo(&self, args: &[OsString], extra: Option<(OsString, OsString)>) -> Result<(), Failure> {
        let mut cmd = Command::new(&self.cargo);
        cmd.args(args).current_dir(&self.workspace);
        for name in &self.env.remove {
            cmd.env_remove(name);
        }
        for (name, value) in self.env.set.iter().chain(extra.iter()) {
            cmd.env(name, value);
        }
        let sub = args
            .first()
            .map(|a| a.to_string_lossy())
            .unwrap_or_default();
        match cmd.status() {
            Ok(status) if status.success() => Ok(()),
            Ok(status) => Err(fail(format!("cargo {sub} failed: {status}"))),
            Err(err) => Err(fail(format!(
                "cannot start {}: {err}",
                Path::new(&self.cargo).display()
            ))),
        }
    }

    /// Builds one target, copies its output to `target/helper/` and returns its hash.
    fn build(&self, target: Target) -> Result<String, Failure> {
        self.cargo(&build_args(target, &self.workspace), None)?;
        let built = self
            .workspace
            .join("target")
            .join(target.triple())
            .join("helper")
            .join("seawall-helper");
        let bytes = fs::read(&built)
            .map_err(|err| fail(format!("cannot read {}: {err}", built.display())))?;
        let out_dir = self.workspace.join("target").join("helper");
        fs::create_dir_all(&out_dir)
            .map_err(|err| fail(format!("cannot create {}: {err}", out_dir.display())))?;
        let copy = out_dir.join(target.file_name());
        fs::write(&copy, &bytes)
            .map_err(|err| fail(format!("cannot write {}: {err}", copy.display())))?;
        copy_mode(&built, &copy)?;
        Ok(sha256_hex(&bytes))
    }
}

/// Gives the copy the permissions of the built file, so that it stays executable.
fn copy_mode(from: &Path, to: &Path) -> Result<(), Failure> {
    let perms = fs::metadata(from)
        .map_err(|err| fail(format!("cannot read {}: {err}", from.display())))?
        .permissions();
    fs::set_permissions(to, perms)
        .map_err(|err| fail(format!("cannot set the mode of {}: {err}", to.display())))
}

fn helper_build(target: Option<Target>, check: bool) -> Result<(), Failure> {
    let ctx = Ctx::new()?;
    let targets: Vec<Target> = target.map_or_else(|| Target::ALL.to_vec(), |t| vec![t]);
    let mut built = Vec::new();
    for t in targets {
        let hex = ctx.build(t)?;
        print!("{}", sums_line(t, &hex));
        built.push((t, hex));
    }
    let sums = ctx.workspace.join(SUMS_PATH);
    if check {
        let file = fs::read_to_string(&sums)
            .map_err(|err| fail(format!("cannot read {SUMS_PATH}: {err}")))?;
        let reasons = check_sums(&file, &built, target.is_none());
        if reasons.is_empty() {
            return Ok(());
        }
        let last = reasons.len() - 1;
        for reason in &reasons[..last] {
            eprintln!("xtask: {reason}");
        }
        return Err(fail(reasons[last].clone()));
    }
    if target.is_none() {
        let new = sums.with_file_name("SHA256SUMS.new");
        fs::write(&new, sums_text(&built))
            .map_err(|err| fail(format!("cannot write {}: {err}", new.display())))?;
        fs::rename(&new, &sums).map_err(|err| fail(format!("cannot write {SUMS_PATH}: {err}")))?;
    }
    Ok(())
}

fn helper_test(target: Target) -> Result<(), Failure> {
    if !cfg!(target_os = "linux") {
        return Err(fail("helper-test runs on Linux only".to_string()));
    }
    let ctx = Ctx::new()?;
    ctx.cargo(&test_args(target, &ctx.workspace), test_runner(target))
}

fn main() -> ExitCode {
    if let Some(inner) = std::env::var_os(WRAPPER_VAR) {
        let args: Vec<OsString> = std::env::args_os().skip(1).collect();
        return rustc_wrapper(inner, &args);
    }
    let args: Vec<String> = match std::env::args_os()
        .skip(1)
        .map(OsString::into_string)
        .collect::<Result<_, _>>()
    {
        Ok(args) => args,
        Err(bad) => {
            eprintln!(
                "xtask: argument is not UTF-8: {}",
                OsStr::new(&bad).display()
            );
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let result = match parse_args(&args) {
        Ok(Cmd::HelperBuild { target, check }) => helper_build(target, check),
        Ok(Cmd::HelperTest { target }) => helper_test(target),
        Err(reason) => Err(Failure { reason, code: 2 }),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure { reason, code }) => {
            eprintln!("xtask: {reason}");
            if code == 2 {
                eprintln!("{USAGE}");
            }
            ExitCode::from(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| (*w).to_string()).collect()
    }

    fn os(s: &str) -> OsString {
        OsString::from(s)
    }

    const X: &str = "x86_64-unknown-linux-musl";
    const A: &str = "aarch64-unknown-linux-musl";
    const HX: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const HA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HZ: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    #[test]
    fn parses_helper_build() {
        assert_eq!(
            parse_args(&args(&["helper-build"])),
            Ok(Cmd::HelperBuild {
                target: None,
                check: false
            })
        );
        assert_eq!(
            parse_args(&args(&["helper-build", "--check", "--target", A])),
            Ok(Cmd::HelperBuild {
                target: Some(Target::Aarch64),
                check: true
            })
        );
        assert_eq!(
            parse_args(&args(&["helper-build", "--target", X, "--check"])),
            Ok(Cmd::HelperBuild {
                target: Some(Target::X86_64),
                check: true
            })
        );
    }

    #[test]
    fn parses_helper_test() {
        assert_eq!(
            parse_args(&args(&["helper-test", "--target", X])),
            Ok(Cmd::HelperTest {
                target: Target::X86_64
            })
        );
        assert_eq!(
            parse_args(&args(&["helper-test", "--target", A])),
            Ok(Cmd::HelperTest {
                target: Target::Aarch64
            })
        );
    }

    #[test]
    fn refuses_usage_errors_with_their_reason() {
        let cases: &[(&[&str], &str)] = &[
            (&[], "no subcommand"),
            (&["helper-run"], "unknown subcommand: helper-run"),
            (
                &["helper-run", "--target", "x"],
                "unknown subcommand: helper-run",
            ),
            (&["helper-build", "--fast"], "unknown option: --fast"),
            (
                &["helper-build", "--check", "--check"],
                "--check given twice",
            ),
            (
                &["helper-build", "--target", X, "--target", X],
                "--target given twice",
            ),
            (&["helper-build", "--target"], "--target needs a triple"),
            (
                &["helper-build", "--target", "x86_64-unknown-linux-gnu"],
                "unknown target: x86_64-unknown-linux-gnu",
            ),
            (&["helper-test"], "helper-test needs --target <triple>"),
            (
                &["helper-test", "--check", "--target", X],
                "unknown option: --check",
            ),
            (
                &["helper-test", "--target", X, "extra"],
                "unknown option: extra",
            ),
            (
                &["helper-test", "--target", A, "--target", A],
                "--target given twice",
            ),
        ];
        for (words, reason) in cases {
            assert_eq!(
                parse_args(&args(words)),
                Err((*reason).to_string()),
                "{words:?}"
            );
        }
    }

    #[test]
    fn normalizes_the_workspace_root_by_hand() {
        assert_eq!(
            normalize(Path::new("/tmp/clone/crates/xtask/../..")),
            PathBuf::from("/tmp/clone")
        );
        assert_eq!(normalize(Path::new("/a/./b/../c")), PathBuf::from("/a/c"));
        assert_eq!(normalize(Path::new("../x")), PathBuf::from("../x"));
        assert!(workspace_root().join("Cargo.toml").is_file());
        assert!(!workspace_root().to_string_lossy().contains(".."));
    }

    #[test]
    fn encodes_the_flags_with_a_space_in_a_path() {
        let flags = encoded_rustflags(Path::new("/w s/clone"), Path::new("/h/.cargo"));
        let parts: Vec<&str> = flags.to_str().unwrap().split('\u{1f}').collect();
        assert_eq!(
            parts,
            [
                "-C",
                "target-feature=+crt-static",
                "-C",
                "linker=rust-lld",
                "-C",
                "link-arg=-T/w s/clone/crates/xtask/no-comment.ld",
                "--remap-path-prefix=/w s/clone=/seawall",
                "--remap-path-prefix=/h/.cargo=/cargo",
            ]
        );
    }

    #[test]
    fn finds_the_cargo_home() {
        let vars = [(os("HOME"), os("/h")), (os("CARGO_HOME"), os("/c"))];
        assert_eq!(cargo_home(&vars), Some(PathBuf::from("/c")));
        assert_eq!(cargo_home(&vars[..1]), Some(PathBuf::from("/h/.cargo")));
        assert_eq!(cargo_home(&[]), None);
    }

    #[test]
    fn removes_the_variables_that_change_the_bytes() {
        let removed = [
            "RUSTFLAGS",
            "CARGO_BUILD_RUSTFLAGS",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS",
            "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS",
            "CARGO_PROFILE_HELPER_OPT_LEVEL",
            "CARGO_PROFILE_HELPER_LTO",
            "CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS",
            "CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS",
            "CARGO_PROFILE_RELEASE_RPATH",
            "CARGO_PROFILE_RELEASE_SPLIT_DEBUGINFO",
            "CARGO_INCREMENTAL",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER",
            "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER",
            "RUSTC",
            "CARGO_BUILD_RUSTC",
            "RUSTC_WORKSPACE_WRAPPER",
            "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
            "RUSTC_WRAPPER",
            "CARGO_BUILD_RUSTC_WRAPPER",
            "CARGO_TARGET_DIR",
            "CARGO_BUILD_TARGET_DIR",
        ];
        let kept = [
            "HOME",
            "PATH",
            "RUSTUP_TOOLCHAIN",
            "CARGO_HOME",
            "CARGO_PROFILE_DEV_OPT_LEVEL",
        ];
        let vars: Vec<(OsString, OsString)> = removed
            .iter()
            .chain(kept.iter())
            .map(|k| (os(k), os("v")))
            .collect();
        let env = child_env(
            &vars,
            Path::new("/w"),
            Path::new("/c"),
            Path::new("/x/xtask"),
        );
        let expected: Vec<OsString> = removed.iter().map(|k| os(k)).collect();
        assert_eq!(env.remove, expected);
        assert_eq!(
            env.set,
            vec![
                (
                    os("CARGO_ENCODED_RUSTFLAGS"),
                    encoded_rustflags(Path::new("/w"), Path::new("/c"))
                ),
                (os("RUSTC_WRAPPER"), os("/x/xtask")),
                (os("XTASK_INNER_RUSTC_WRAPPER"), os("v")),
            ]
        );
    }

    #[test]
    fn runs_the_callers_wrapper_inside_its_own() {
        let inner = |vars: &[(OsString, OsString)]| {
            child_env(vars, Path::new("/w"), Path::new("/c"), Path::new("/x"))
                .set
                .into_iter()
                .find(|(k, _)| k == "XTASK_INNER_RUSTC_WRAPPER")
                .map(|(_, v)| v)
        };
        let both = [
            (os("CARGO_BUILD_RUSTC_WRAPPER"), os("b")),
            (os("RUSTC_WRAPPER"), os("sccache")),
        ];
        assert_eq!(inner(&both), Some(os("sccache")));
        assert_eq!(inner(&both[..1]), Some(os("b")));
        assert_eq!(inner(&[(os("RUSTC_WRAPPER"), os(""))]), Some(os("")));
        assert_eq!(inner(&[]), Some(os("")));
    }

    fn rustc_args(words: &[&str]) -> Vec<OsString> {
        words.iter().map(|w| os(w)).collect()
    }

    #[test]
    fn fixes_the_metadata_of_target_crates_only() {
        let unit = |meta: &str, extra: &str| {
            rustc_args(&[
                "--crate-name",
                "libc",
                "--crate-type",
                "lib",
                "-C",
                meta,
                "-C",
                extra,
                "--target",
                A,
                "-Cmetadata=0123",
            ])
        };
        let mac = wrapped_rustc_args(
            &unit("metadata=aaaa", "extra-filename=-aaaa"),
            "libc",
            "0.2.191",
        );
        let linux = wrapped_rustc_args(
            &unit("metadata=bbbb", "extra-filename=-bbbb"),
            "libc",
            "0.2.191",
        );
        assert_eq!(mac[5], linux[5]);
        assert_ne!(mac[5], os("metadata=aaaa"));
        assert!(mac[5].to_str().unwrap().starts_with("metadata="));
        assert_eq!(mac[5].len(), "metadata=".len() + 16);
        assert_eq!(mac[10], os(&format!("-C{}", mac[5].to_str().unwrap())));
        // The extra file name, which names cargo's outputs, stays.
        assert_eq!(mac[7], os("extra-filename=-aaaa"));
        assert_eq!(linux[7], os("extra-filename=-bbbb"));

        // Another version, target, crate type or a test build gets another value.
        let other = |args: &[OsString], name: &str, version: &str| {
            wrapped_rustc_args(args, name, version)[5].clone()
        };
        let base = unit("metadata=aaaa", "extra-filename=-aaaa");
        assert_ne!(other(&base, "libc", "0.2.192"), mac[5]);
        let mut x86 = base.clone();
        x86[9] = os(X);
        assert_ne!(other(&x86, "libc", "0.2.191"), mac[5]);
        let mut rlib = base.clone();
        rlib[3] = os("rlib");
        assert_ne!(other(&rlib, "libc", "0.2.191"), mac[5]);
        let mut test = base.clone();
        test.push(os("--test"));
        assert_ne!(other(&test, "libc", "0.2.191"), mac[5]);

        // A build script, built for the host with no --target, and rustc -vV keep their arguments.
        let host = rustc_args(&["--crate-name", "build_script_build", "-C", "metadata=cccc"]);
        assert_eq!(wrapped_rustc_args(&host, "libc", "0.2.191"), host);
        let version = rustc_args(&["-vV"]);
        assert_eq!(wrapped_rustc_args(&version, "", ""), version);
    }

    #[test]
    fn sets_a_runner_for_aarch64_only() {
        assert_eq!(test_runner(Target::X86_64), None);
        assert_eq!(
            test_runner(Target::Aarch64),
            Some((
                os("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER"),
                os("qemu-aarch64")
            ))
        );
    }

    #[test]
    fn builds_the_cargo_argument_lists() {
        let ws = Path::new("/w s");
        let build: Vec<OsString> = [
            "build",
            "--locked",
            "-p",
            "helper",
            "--bin",
            "seawall-helper",
            "--profile",
            "helper",
            "--target",
            A,
            "--target-dir",
            "/w s/target",
        ]
        .iter()
        .map(|a| os(a))
        .collect();
        assert_eq!(build_args(Target::Aarch64, ws), build);
        let test: Vec<OsString> = [
            "test",
            "--locked",
            "-p",
            "helper",
            "--profile",
            "helper",
            "--target",
            X,
            "--target-dir",
            "/w s/target",
        ]
        .iter()
        .map(|a| os(a))
        .collect();
        assert_eq!(test_args(Target::X86_64, ws), test);
    }

    #[test]
    fn hashes_in_lower_case_hex() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    fn both() -> Vec<(Target, String)> {
        vec![
            (Target::X86_64, HX.to_string()),
            (Target::Aarch64, HA.to_string()),
        ]
    }

    #[test]
    fn writes_the_sums_text() {
        assert_eq!(
            sums_text(&both()),
            format!("{HX}  seawall-helper-x86_64\n{HA}  seawall-helper-aarch64\n")
        );
    }

    #[test]
    fn checks_the_whole_file() {
        let good = sums_text(&both());
        assert!(check_sums(&good, &both(), true).is_empty());

        let changed = format!("{HZ}  seawall-helper-x86_64\n{HA}  seawall-helper-aarch64\n");
        assert_eq!(
            check_sums(&changed, &both(), true),
            [format!(
                "the SHA-256 of seawall-helper-x86_64 is {HX}, helper/SHA256SUMS says {HZ}"
            )]
        );

        let missing = format!("{HX}  seawall-helper-x86_64\n");
        assert_eq!(
            check_sums(&missing, &both(), true),
            [format!(
                "the SHA-256 of seawall-helper-aarch64 is {HA}, helper/SHA256SUMS says no line"
            )]
        );

        let extra = format!("{good}{HZ}  seawall-helper-riscv64\n");
        assert_eq!(
            check_sums(&extra, &both(), true),
            ["helper/SHA256SUMS is not exactly the 2 lines of the build"]
        );

        let swapped = format!("{HA}  seawall-helper-aarch64\n{HX}  seawall-helper-x86_64\n");
        assert_eq!(check_sums(&swapped, &both(), true).len(), 1);
        assert!(!check_sums("", &both(), true).is_empty());
    }

    #[test]
    fn checks_one_target_by_its_line() {
        let file = format!("{HX}  seawall-helper-x86_64\n{HZ}  seawall-helper-aarch64\n");
        let x = vec![(Target::X86_64, HX.to_string())];
        assert!(check_sums(&file, &x, false).is_empty());
        let a = vec![(Target::Aarch64, HA.to_string())];
        assert_eq!(
            check_sums(&file, &a, false),
            [format!(
                "the SHA-256 of seawall-helper-aarch64 is {HA}, helper/SHA256SUMS says {HZ}"
            )]
        );
    }
}
