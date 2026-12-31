//! The build tool of the workspace: builds and tests the static helper `seawall-helper` and
//! writes `helper/SHA256SUMS`, or compares the build with `helper/SHA256SUMS.release`. It builds
//! the command line `seawall` for a release. It also starts the test binaries of
//! `scripts/check.sh`, counts the lines of tests and of the product, and builds the page of `web/`.
//!
//! docs/designs/check_library.md, "The Rust helper", and its paragraph "Reproducible builds" give
//! the commands of the helper. docs/reproducible-builds.md gives those of the command line.
//! crates/xtask/README.md describes every command for a reader.
//!
//! This file holds the arguments, the build of the helper and what both builds share. `cli.rs`
//! builds the command line, and `files.rs` holds the checksum file, the comparison and the copy of
//! the source.

#![forbid(unsafe_code)]

mod cli;
mod files;
mod test_lines;
mod test_run;
mod web;

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode};

use xtask::inputs::{self, INPUTS_PATH, RELEASE_PATH, SUMS_PATH};
use xtask::programs::{self, Origin, Set};
use xtask::sha256_hex;

use test_run::TestRun;

const USAGE: &str = "usage: xtask helper-build [--target <triple>] [--check-release]
       xtask helper-test --target <triple>
       xtask web-build [--check]
       xtask check-plan <file of the crates> <file of the changed files>
       xtask range-plan <file of the crates> <file of the changed files>
       xtask range-digest <part> <cases> <file of the crates> <file of the tree> <file of the facts>
       xtask range-programs make <set> <folder> <commit> <run>
       xtask range-programs take <from> <folder> <commit> <run> <set>...
       xtask test-run <ledger> <refuse|skip> [--only <file>] [--part <part>] <test binary> [<argument of the test binary>...]
       xtask test-lines <base>
       xtask cli-build --target <triple> [--release <name>]
       xtask cli-check --target <triple> [--release <name>]
       xtask sums <folder>
       xtask compare <file> <file>
<triple> is x86_64-unknown-linux-musl or aarch64-unknown-linux-musl, and for cli-build and
cli-check also aarch64-apple-darwin or x86_64-apple-darwin. <name> has the form v1.2.3.
<set> is runner, host or machines";

/// The lock that one `helper-build` holds for its whole run, relative to the workspace root.
const LOCK_PATH: &str = "target/xtask/helper-build.lock";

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
    HelperBuild {
        target: Option<Target>,
        check_release: bool,
    },
    HelperTest {
        target: Target,
    },
    Plan {
        /// `range-plan` instead of `check-plan`.
        range: bool,
        crates: PathBuf,
        files: PathBuf,
    },
    RangeDigest {
        part: String,
        cases: String,
        /// The files of the crates, the tree and the facts.
        files: [PathBuf; 3],
    },
    /// `range-programs make`.
    MakePrograms {
        set: Set,
        folder: PathBuf,
        origin: Origin,
    },
    /// `range-programs take`.
    TakePrograms {
        from: PathBuf,
        folder: PathBuf,
        origin: Origin,
        sets: Vec<Set>,
    },
    TestRun(TestRun),
    TestLines {
        base: String,
    },
    WebBuild {
        check: bool,
    },
    /// `cli-build`, or with `check` the command `cli-check`.
    Cli {
        target: &'static cli::CliTarget,
        release: Option<String>,
        check: bool,
    },
    Sums {
        dir: PathBuf,
    },
    Compare {
        a: PathBuf,
        b: PathBuf,
    },
}

/// Parses the arguments after the program name. The error is the reason of a usage error.
fn parse_args(args: &[String]) -> Result<Cmd, String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err("no subcommand".to_string());
    };
    match sub.as_str() {
        "helper-build" | "helper-test" => {}
        "test-run" => return TestRun::parse(rest).map(Cmd::TestRun),
        "test-lines" => {
            return match rest {
                [base] => Ok(Cmd::TestLines { base: base.clone() }),
                _ => Err("test-lines needs one base commit".to_string()),
            };
        }
        "web-build" => {
            return match rest {
                [] => Ok(Cmd::WebBuild { check: false }),
                [word] if word == "--check" => Ok(Cmd::WebBuild { check: true }),
                _ => Err("web-build takes no argument but --check".to_string()),
            };
        }
        "cli-build" | "cli-check" => return parse_cli_args(sub, rest),
        "check-plan" | "range-plan" => {
            let [crates, files] = paths_only(rest)?[..] else {
                return Err(format!("{sub} needs two files"));
            };
            return Ok(Cmd::Plan {
                range: sub == "range-plan",
                crates: crates.into(),
                files: files.into(),
            });
        }
        "range-digest" => {
            let [part, cases, crates, tree, facts] = rest else {
                return Err("range-digest needs a part, its cases and three files".to_string());
            };
            return Ok(Cmd::RangeDigest {
                part: part.clone(),
                cases: cases.clone(),
                files: [crates, tree, facts].map(PathBuf::from),
            });
        }
        "range-programs" => return parse_range_programs(rest),
        "sums" => {
            let [dir] = paths_only(rest)?[..] else {
                return Err("sums needs one folder".to_string());
            };
            return Ok(Cmd::Sums { dir: dir.into() });
        }
        "compare" => {
            let [a, b] = paths_only(rest)?[..] else {
                return Err("compare needs two files".to_string());
            };
            return Ok(Cmd::Compare {
                a: a.into(),
                b: b.into(),
            });
        }
        _ => return Err(format!("unknown subcommand: {sub}")),
    }
    let mut target = None;
    let mut check_release = false;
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
            "--check-release" if sub == "helper-build" => {
                if check_release {
                    return Err("--check-release given twice".to_string());
                }
                check_release = true;
            }
            other => return Err(format!("unknown option: {other}")),
        }
    }
    if sub == "helper-build" {
        return Ok(Cmd::HelperBuild {
            target,
            check_release,
        });
    }
    match target {
        Some(target) => Ok(Cmd::HelperTest { target }),
        None => Err("helper-test needs --target <triple>".to_string()),
    }
}

/// Parses the arguments of `range-programs`.
fn parse_range_programs(rest: &[String]) -> Result<Cmd, String> {
    let set_of = |name: &str| Set::from_name(name).ok_or(format!("unknown set: {name:?}"));
    let origin = |commit: &str, run: &str| {
        if commit.is_empty() || run.is_empty() {
            return Err("range-programs needs a commit and a run".to_string());
        }
        Ok(Origin {
            commit: commit.to_string(),
            run: run.to_string(),
        })
    };
    match paths_only(rest)?[..] {
        ["make", set, folder, commit, run] => Ok(Cmd::MakePrograms {
            set: set_of(set)?,
            folder: folder.into(),
            origin: origin(commit, run)?,
        }),
        ["take", from, folder, commit, run, ref sets @ ..] if !sets.is_empty() => {
            Ok(Cmd::TakePrograms {
                from: from.into(),
                folder: folder.into(),
                origin: origin(commit, run)?,
                sets: sets
                    .iter()
                    .map(|name| set_of(name))
                    .collect::<Result<_, _>>()?,
            })
        }
        _ => Err(
            "range-programs needs make or take, with its folders, a commit, a run and the sets"
                .to_string(),
        ),
    }
}

/// Parses the options of `cli-build` and `cli-check`.
fn parse_cli_args(sub: &str, rest: &[String]) -> Result<Cmd, String> {
    let mut target = None;
    let mut release = None;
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
                let Some(t) = cli::CliTarget::from_triple(triple) else {
                    return Err(format!("unknown target: {triple}"));
                };
                target = Some(t);
            }
            "--release" => {
                if release.is_some() {
                    return Err("--release given twice".to_string());
                }
                let Some(name) = words.next() else {
                    return Err("--release needs a name".to_string());
                };
                if !is_release_name(name) {
                    return Err(format!("not a release name of the form v1.2.3: {name:?}"));
                }
                release = Some(name.clone());
            }
            other => return Err(format!("unknown option: {other}")),
        }
    }
    match target {
        Some(target) => Ok(Cmd::Cli {
            target,
            release,
            check: sub == "cli-check",
        }),
        None => Err(format!("{sub} needs --target <triple>")),
    }
}

/// The words of a command that takes paths and no option.
fn paths_only(rest: &[String]) -> Result<Vec<&str>, String> {
    match rest.iter().find(|word| word.starts_with("--")) {
        Some(option) => Err(format!("unknown option: {option}")),
        None => Ok(rest.iter().map(String::as_str).collect()),
    }
}

/// Whether a name has the form of a release tag, `vX.Y.Z`, as the tag filter of
/// `.github/workflows/release.yml` takes it.
fn is_release_name(name: &str) -> bool {
    let Some(numbers) = name.strip_prefix('v') else {
        return false;
    };
    let parts: Vec<&str> = numbers.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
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

/// The workspace root: two folders above this crate. `manifest_dir` is the `CARGO_MANIFEST_DIR`
/// that `cargo run` sets when xtask starts, so a moved clone gives its new folder. A value fixed
/// at compile time would keep the old folder until cargo rebuilds xtask.
fn workspace_root(manifest_dir: Option<&OsStr>) -> Result<PathBuf, String> {
    match manifest_dir {
        Some(dir) if !dir.is_empty() && Path::new(dir).is_absolute() => {
            Ok(normalize(&Path::new(dir).join("../..")))
        }
        _ => Err(
            "CARGO_MANIFEST_DIR is not an absolute path: run xtask with cargo run -p xtask"
                .to_string(),
        ),
    }
}

/// The cargo home: `CARGO_HOME` when set, else `$HOME/.cargo`. A relative `CARGO_HOME` is joined
/// onto `cwd`, the current folder, as cargo does, so that the remap matches the absolute paths
/// that rustc sees.
fn cargo_home(vars: &[(OsString, OsString)], cwd: &Path) -> Option<PathBuf> {
    let get = |name: &str| {
        vars.iter()
            .find(|(k, v)| k == name && !v.is_empty())
            .map(|(_, v)| PathBuf::from(v))
    };
    let home = get("CARGO_HOME").or_else(|| get("HOME").map(|home| home.join(".cargo")))?;
    Some(if home.is_absolute() {
        home
    } else {
        cwd.join(home)
    })
}

/// The channel that `rust-toolchain.toml` pins: the value of its `channel` line.
fn pinned_channel(toml: &str) -> Option<String> {
    toml.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        if key.trim() != "channel" {
            return None;
        }
        let value = value.trim().strip_prefix('"')?.strip_suffix('"')?;
        (!value.is_empty()).then(|| value.to_string())
    })
}

/// Why the output of `rustc -vV` shows another toolchain than the pinned channel, if it does.
fn toolchain_mismatch(version: &str, channel: &str) -> Option<String> {
    let release = version
        .lines()
        .find_map(|line| line.strip_prefix("release: "))
        .map(str::trim);
    match release {
        Some(release) if release == channel => None,
        Some(release) => Some(format!(
            "rustc is {release}, rust-toolchain.toml pins {channel}"
        )),
        None => Some(format!(
            "rustc -vV gave no release line, rust-toolchain.toml pins {channel}"
        )),
    }
}

/// The linker script that drops the `.comment` section, relative to the workspace root.
const NO_COMMENT_LD: &str = "crates/xtask/no-comment.ld";

/// The version of the fixed build settings that cargo cannot see: the contents of the linker
/// script and the `-C metadata` scheme of `wrapped_rustc_args`. Raise it with every change to
/// `wrapped_rustc_args`. It goes into the metadata key and into the name of the linker script's
/// copy, so a change gives new `CARGO_ENCODED_RUSTFLAGS` and cargo rebuilds every crate. The macOS
/// flags of `cli.rs` do not name the script, so it also goes into the name of the build folder there.
const SCHEME: &str = "2";

/// The file name of the linker script's copy under `target/xtask/`: a hash of `SCHEME` and of the
/// script, so that a change to either changes the `-T` flag, which cargo fingerprints.
fn linker_script_name(scheme: &str, script: &[u8]) -> String {
    let mut input = format!("scheme={scheme}\n").into_bytes();
    input.extend_from_slice(script);
    format!("no-comment-{}.ld", &sha256_hex(&input)[..16])
}

/// Writes the copy of the linker script to `dir` and returns its path. A file with the right bytes
/// stays as it is. Otherwise the text goes to a name of this process and is renamed, so that a
/// second run never reads half a script.
fn write_linker_script(dir: &Path, script: &[u8]) -> Result<PathBuf, Failure> {
    let path = dir.join(linker_script_name(SCHEME, script));
    if fs::read(&path).ok().as_deref() == Some(script) {
        return Ok(path);
    }
    create_dir(dir)?;
    let new = path.with_extension(format!("{}.new", std::process::id()));
    if let Err(err) = fs::write(&new, script).and_then(|()| fs::rename(&new, &path)) {
        let _ = fs::remove_file(&new);
        return Err(fail(format!("cannot write {}: {err}", path.display())));
    }
    Ok(path)
}

/// Makes a folder with its parents.
fn create_dir(dir: &Path) -> Result<(), Failure> {
    fs::create_dir_all(dir).map_err(|err| fail(format!("cannot create {}: {err}", dir.display())))
}

/// The variable that tells the rustc wrapper the pinned channel.
const CHANNEL_VAR: &str = "XTASK_TOOLCHAIN";

/// The variable that makes xtask run as the rustc wrapper of the child `cargo`. Its value is the
/// caller's own wrapper, such as sccache, or empty.
const WRAPPER_VAR: &str = "XTASK_INNER_RUSTC_WRAPPER";

/// The value of `CARGO_ENCODED_RUSTFLAGS`: the flags of "Reproducible builds", one per
/// field, separated by the 0x1f byte, so that a folder name with a space stays one flag.
fn encoded_rustflags(workspace: &Path, cargo_home: &Path, linker_script: &Path) -> OsString {
    let [remap_workspace, remap_cargo_home] = remap_flags(workspace, cargo_home);
    let mut no_comment = OsString::from("link-arg=-T");
    no_comment.push(linker_script);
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
    join_flags(&flags)
}

/// The names that a program holds in place of the folder of the clone and of the cargo home.
const REMAP_NAMES: [&str; 2] = ["/seawall", "/cargo"];

/// The flags that keep the folder of the clone and the cargo home out of a program.
fn remap_flags(workspace: &Path, cargo_home: &Path) -> [OsString; 2] {
    let [workspace_name, cargo_home_name] = REMAP_NAMES;
    [(workspace, workspace_name), (cargo_home, cargo_home_name)].map(|(path, name)| {
        let mut flag = OsString::from("--remap-path-prefix=");
        flag.push(path);
        flag.push("=");
        flag.push(name);
        flag
    })
}

/// Joins flags with the 0x1f byte, the form of `CARGO_ENCODED_RUSTFLAGS`.
fn join_flags(flags: &[OsString]) -> OsString {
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
    const EXACT: [&str; 14] = [
        "RUSTFLAGS",
        "CARGO_BUILD_RUSTFLAGS",
        "CARGO_BUILD_INCREMENTAL",
        "CARGO_INCREMENTAL",
        "RUSTC",
        "CARGO_BUILD_RUSTC",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
        "RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_TARGET_DIR",
        "CARGO_BUILD_TARGET_DIR",
        "RUSTUP_TOOLCHAIN",
        "CARGO",
    ];
    EXACT.contains(&name)
        || name.starts_with("CARGO_PROFILE_HELPER_")
        || name.starts_with("CARGO_PROFILE_RELEASE_")
        || (name.starts_with("CARGO_TARGET_")
            && (name.ends_with("_RUSTFLAGS") || name.ends_with("_LINKER")))
}

/// The folders and files that the flags of the child `cargo` name.
#[derive(Debug)]
struct Paths {
    workspace: PathBuf,
    cargo_home: PathBuf,
    /// The copy of the linker script under `target/xtask/`, named by `linker_script_name`.
    linker_script: PathBuf,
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
///
/// `RUSTUP_TOOLCHAIN` and `CARGO` are removed, so that the rustup proxy of the child takes the
/// toolchain from `rust-toolchain.toml` and not from a `cargo +<toolchain> run`. `XTASK_TOOLCHAIN`
/// holds the pinned `channel`, and the wrapper refuses a rustc of another release. `CARGO_HOME`
/// gets the absolute cargo home, because the child runs in another folder. `CARGO_INCREMENTAL` is
/// `0`, because it wins over a `build.incremental` of a `.cargo/config.toml`, and an incremental
/// build gives other bytes.
fn child_env(
    vars: &[(OsString, OsString)],
    paths: &Paths,
    xtask: &Path,
    channel: &str,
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
            encoded_rustflags(&paths.workspace, &paths.cargo_home, &paths.linker_script),
        ),
        (
            OsString::from("RUSTC_WRAPPER"),
            xtask.as_os_str().to_owned(),
        ),
        (OsString::from(WRAPPER_VAR), inner),
        (OsString::from(CHANNEL_VAR), OsString::from(channel)),
        (
            OsString::from("CARGO_HOME"),
            paths.cargo_home.as_os_str().to_owned(),
        ),
        (OsString::from("CARGO_INCREMENTAL"), OsString::from("0")),
    ];
    ChildEnv { remove, set }
}

/// The `-C` values that stay out of the metadata key: the two that the wrapper replaces or keeps
/// for cargo, and those that hold a path of the build host. `link-arg` acts only at the final
/// link, and the name of the linker script's copy already reaches cargo's fingerprint.
const UNKEYED_C: [&str; 5] = [
    "metadata=",
    "extra-filename=",
    "incremental=",
    "link-arg=",
    "link-args=",
];

/// The arguments that the wrapper gives rustc. For a crate built with `--target`, the value of
/// `-C metadata` becomes a hash of `SCHEME`, the package name and version, the target, the crate
/// name, the crate types, `--test`, the `--emit` values, the enabled features (sorted) and every
/// `-C` value but those of `UNKEYED_C` (sorted), such as `opt-level`, `panic`, `debuginfo`,
/// `lto` and `codegen-units`. So two builds of one crate that differ in features or codegen
/// settings never share a value, as with cargo's own. Cargo's own value mixes in the hashes of
/// the build scripts, which are built for the host and hash the host triple (cargo issue 8140),
/// and the value decides the symbol names and so the order of the code in the helper. Every other
/// run of rustc, such as a build script or `rustc -vV`, keeps its arguments.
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
    for part in [
        OsStr::new(SCHEME),
        OsStr::new(pkg_name),
        OsStr::new(pkg_version),
        target,
    ] {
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
    let emit = args
        .iter()
        .filter_map(|a| a.to_str()?.strip_prefix("--emit="))
        .map(OsStr::new)
        .chain(value_of("--emit"));
    for value in emit {
        key.push("emit=");
        key.push(value);
        key.push("\n");
    }
    let mut features: Vec<&OsStr> = value_of("--cfg")
        .into_iter()
        .filter(|v| v.to_str().is_some_and(|s| s.starts_with("feature=")))
        .collect();
    features.sort();
    for feature in features {
        key.push("cfg=");
        key.push(feature);
        key.push("\n");
    }
    let joined = args
        .iter()
        .filter_map(|a| a.to_str()?.strip_prefix("-C"))
        .filter(|v| !v.is_empty())
        .map(OsStr::new);
    let mut codegen: Vec<&OsStr> = value_of("-C")
        .into_iter()
        .chain(joined)
        .filter(|v| {
            let text = v.to_str().unwrap_or("");
            !UNKEYED_C.iter().any(|p| text.starts_with(p))
        })
        .collect();
    codegen.sort();
    for value in codegen {
        key.push("-C");
        key.push(value);
        key.push("\n");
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
    let version_query = rest.len() == 1 && rest[0] == "-vV";
    let rest = wrapped_rustc_args(rest, &var("CARGO_PKG_NAME"), &var("CARGO_PKG_VERSION"));
    let mut cmd = if inner.is_empty() {
        Command::new(rustc)
    } else {
        let mut cmd = Command::new(&inner);
        cmd.arg(rustc);
        cmd
    };
    cmd.args(rest);
    if version_query {
        return check_toolchain(&mut cmd, &var(CHANNEL_VAR));
    }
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

/// Runs `rustc -vV` for cargo and passes its output on when its release is the pinned channel.
/// Cargo asks every rustc for `-vV` before it builds, so another toolchain stops the build here.
fn check_toolchain(cmd: &mut Command, channel: &str) -> ExitCode {
    use std::io::Write as _;
    let output = match cmd.output() {
        Ok(output) => output,
        Err(err) => {
            eprintln!("xtask: cannot start rustc: {err}");
            return ExitCode::from(1);
        }
    };
    // A failed write to cargo's pipes leaves cargo with a short output, which it reports.
    let _ = std::io::stderr().write_all(&output.stderr);
    if !output.status.success() {
        return ExitCode::from(1);
    }
    let text = String::from_utf8_lossy(&output.stdout);
    if let Some(reason) = toolchain_mismatch(&text, channel) {
        eprintln!("xtask: {reason}");
        return ExitCode::from(1);
    }
    let _ = std::io::stdout().write_all(&output.stdout);
    ExitCode::SUCCESS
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

/// The arguments of the one `cargo build` for the targets. In one call, cargo builds them side by
/// side. The link of each uses one processor for most of the time.
fn build_args(targets: &[Target], workspace: &Path) -> Vec<OsString> {
    let mut args: Vec<OsString> = [
        "build",
        "--locked",
        "-p",
        "helper",
        "--bin",
        "seawall-helper",
        "--profile",
        "helper",
    ]
    .into_iter()
    .chain(targets.iter().flat_map(|t| ["--target", t.triple()]))
    .map(OsString::from)
    .collect();
    args.extend(target_dir_args(workspace));
    args
}

/// The tests of `crates/helper/tests/runner_only.rs`. They read only source text, so their result is the same on each
/// target. They run in the step `test` of `scripts/check.sh`, and `helper-test` leaves them out for aarch64, where QEMU
/// makes them slow.
const SOURCE_TESTS: [&str; 6] = [
    "only_the_runner_starts_a_program_or_changes_a_file",
    "a_side_door_is_refused",
    "a_program_start_after_a_string_or_a_comment_is_refused",
    "a_comment_a_string_and_a_test_module_may_name_everything",
    "a_test_file_is_read_when_its_mod_line_loses_the_attribute",
    "every_function_of_fsops_is_in_a_list",
];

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
    if target == Target::Aarch64 {
        // QEMU answers ENOSYS to the system call seccomp, with which this test sets the filter. The run for
        // x86_64 has the test, and another test checks the numbers of both architectures.
        args.extend(
            [
                "--",
                "--skip",
                "filter::tests::a_program_inherits_the_filter",
            ]
            .map(OsString::from),
        );
        for test in SOURCE_TESTS {
            args.extend(["--skip", test].map(OsString::from));
        }
    }
    args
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

/// Compares the built hashes with the text of `helper/SHA256SUMS.release`. Without `--target` (`whole`), the file must be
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
                "the SHA-256 of {} is {hex}, {RELEASE_PATH} says {says}",
                target.file_name()
            ));
        }
    }
    if whole && reasons.is_empty() && file != sums_text(built) {
        reasons.push(format!(
            "{RELEASE_PATH} is not exactly the {} lines of the build",
            built.len()
        ));
    }
    reasons
}

/// A failure of a command, as its reason and exit code.
#[derive(Debug)]
struct Failure {
    reason: String,
    code: u8,
}

fn fail(reason: String) -> Failure {
    Failure { reason, code: 1 }
}

/// What every build reads first: the caller's variables, the folders and the pinned toolchain.
struct Base {
    vars: Vec<(OsString, OsString)>,
    /// The current folder of the caller.
    cwd: PathBuf,
    workspace: PathBuf,
    cargo_home: PathBuf,
    channel: String,
    /// The contents of the linker script `NO_COMMENT_LD`.
    script: Vec<u8>,
    /// The path of this program.
    xtask: PathBuf,
}

impl Base {
    fn read() -> Result<Self, Failure> {
        let vars: Vec<(OsString, OsString)> = std::env::vars_os().collect();
        let workspace =
            workspace_root(std::env::var_os("CARGO_MANIFEST_DIR").as_deref()).map_err(fail)?;
        let cwd = std::env::current_dir()
            .map_err(|err| fail(format!("cannot read the current folder: {err}")))?;
        let Some(cargo_home) = cargo_home(&vars, &cwd) else {
            return Err(fail("neither CARGO_HOME nor HOME is set".to_string()));
        };
        let read = |rel: &str| {
            let path = workspace.join(rel);
            fs::read(&path).map_err(|err| fail(format!("cannot read {}: {err}", path.display())))
        };
        let toml = read("rust-toolchain.toml")?;
        let Some(channel) = pinned_channel(&String::from_utf8_lossy(&toml)) else {
            return Err(fail("rust-toolchain.toml has no channel line".to_string()));
        };
        let script = read(NO_COMMENT_LD)?;
        let xtask = std::env::current_exe()
            .map_err(|err| fail(format!("cannot find the path of xtask: {err}")))?;
        Ok(Self {
            vars,
            cwd,
            workspace,
            cargo_home,
            channel,
            script,
            xtask,
        })
    }
}

/// Runs a child `cargo` in `dir`, its output going through to the caller.
fn run_cargo(
    cargo: &OsStr,
    dir: &Path,
    env: &ChildEnv,
    args: &[OsString],
    extra: Option<(OsString, OsString)>,
) -> Result<(), Failure> {
    let mut cmd = Command::new(cargo);
    cmd.args(args).current_dir(dir);
    for name in &env.remove {
        cmd.env_remove(name);
    }
    for (name, value) in env.set.iter().chain(extra.iter()) {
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
            Path::new(cargo).display()
        ))),
    }
}

/// The context of a run for the helper: where the workspace is and what the child `cargo` gets.
struct Ctx {
    workspace: PathBuf,
    cargo: OsString,
    env: ChildEnv,
}

impl Ctx {
    fn new() -> Result<Self, Failure> {
        let base = Base::read()?;
        let dir = base.workspace.join("target").join("xtask");
        let linker_script = write_linker_script(&dir, &base.script)?;
        let paths = Paths {
            workspace: base.workspace,
            cargo_home: base.cargo_home,
            linker_script,
        };
        let env = child_env(&base.vars, &paths, &base.xtask, &base.channel);
        Ok(Self {
            workspace: paths.workspace,
            cargo: OsString::from("cargo"),
            env,
        })
    }

    /// Runs the child `cargo` from the workspace root, its output going through to the caller.
    fn cargo(&self, args: &[OsString], extra: Option<(OsString, OsString)>) -> Result<(), Failure> {
        run_cargo(&self.cargo, &self.workspace, &self.env, args, extra)
    }

    /// The program that cargo builds for one target.
    fn output(&self, target: Target) -> PathBuf {
        let dir = self.workspace.join("target").join(target.triple());
        dir.join("helper").join("seawall-helper")
    }

    /// Builds the targets and returns the hash of each, in the same order. The programs of an older
    /// build go first, so a target that cargo does not build fails the copy.
    fn build(&self, targets: &[Target]) -> Result<Vec<(Target, String)>, Failure> {
        for target in targets {
            let old = self.output(*target);
            files::remove_if_there(&old)
                .map_err(|err| fail(format!("cannot remove {}: {err}", old.display())))?;
        }
        self.cargo(&build_args(targets, &self.workspace), None)?;
        targets.iter().map(|t| Ok((*t, self.copy(*t)?))).collect()
    }

    /// Copies the output of one target to `target/helper/` and returns its hash.
    fn copy(&self, target: Target) -> Result<String, Failure> {
        let built = self.output(target);
        let bytes = fs::read(&built)
            .map_err(|err| fail(format!("cannot read {}: {err}", built.display())))?;
        let out_dir = self.workspace.join("target").join("helper");
        create_dir(&out_dir)?;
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

/// The inputs below `crates/xtask`, as this program was compiled from them. The build settings,
/// such as `SCHEME`, are part of the program, and a run can wait for the lock long after cargo
/// compiled it.
const SOURCES: [(&str, &[u8]); 15] = [
    ("crates/xtask/Cargo.toml", include_bytes!("../Cargo.toml")),
    (NO_COMMENT_LD, include_bytes!("../no-comment.ld")),
    (
        "crates/xtask/src/check_plan.rs",
        include_bytes!("check_plan.rs"),
    ),
    ("crates/xtask/src/cli.rs", include_bytes!("cli.rs")),
    ("crates/xtask/src/files.rs", include_bytes!("files.rs")),
    ("crates/xtask/src/inputs.rs", include_bytes!("inputs.rs")),
    ("crates/xtask/src/lib.rs", include_bytes!("lib.rs")),
    ("crates/xtask/src/main.rs", include_bytes!("main.rs")),
    (
        "crates/xtask/src/programs.rs",
        include_bytes!("programs.rs"),
    ),
    (
        "crates/xtask/src/range_digest.rs",
        include_bytes!("range_digest.rs"),
    ),
    (
        "crates/xtask/src/range_plan.rs",
        include_bytes!("range_plan.rs"),
    ),
    (
        "crates/xtask/src/test_lines.rs",
        include_bytes!("test_lines.rs"),
    ),
    (
        "crates/xtask/src/test_run.rs",
        include_bytes!("test_run.rs"),
    ),
    ("crates/xtask/src/web.rs", include_bytes!("web.rs")),
    (
        "crates/xtask/tests/cc_wrapper.rs",
        include_bytes!("../tests/cc_wrapper.rs"),
    ),
];

/// Refuses a run whose program is not the one of the tree, because it would build with other
/// settings than the digest of the tree says.
fn check_program(root: &Path) -> Result<(), Failure> {
    for (path, compiled) in SOURCES {
        let found =
            fs::read(root.join(path)).map_err(|err| fail(format!("cannot read {path}: {err}")))?;
        if found != compiled {
            return Err(fail(format!(
                "the running xtask was built from another {path}: run helper-build again"
            )));
        }
    }
    Ok(())
}

/// Takes the lock and returns it with the digest of the inputs. The digest comes before the check
/// of the program: a source that changes after the check then differs from the digest at the end of
/// the build.
fn start_build(root: &Path) -> Result<(fs::File, String), Failure> {
    let lock = take_lock(root)?;
    let digest = inputs::digest(root).map_err(fail)?;
    check_program(root)?;
    Ok((lock, digest))
}

/// Takes the lock `target/xtask/helper-build.lock`, so that two runs in one folder never mix their
/// files. A second run says that it waits. The system frees the lock when the process ends.
fn take_lock(root: &Path) -> Result<fs::File, Failure> {
    let path = root.join(LOCK_PATH);
    let cannot =
        |err: &dyn std::fmt::Display| fail(format!("cannot lock {}: {err}", path.display()));
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|err| cannot(&err))?;
    }
    let file = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|err| cannot(&err))?;
    match file.try_lock() {
        Ok(()) => return Ok(file),
        Err(fs::TryLockError::WouldBlock) => {}
        Err(fs::TryLockError::Error(err)) => return Err(cannot(&err)),
    }
    eprintln!("xtask: another helper-build is running, waiting for it");
    file.lock().map_err(|err| cannot(&err))?;
    Ok(file)
}

/// One change of the write phase of `helper-build`. A run that ends between two of them leaves
/// sums that `inputs::verdict` calls stale.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    /// Writes the text to the `.new` file of the path.
    Prepare(&'static str, String),
    Remove(&'static str),
    /// Renames the `.new` file of the path over the path.
    Replace(&'static str),
}

/// The `.new` file next to a file of the workspace.
fn new_path(root: &Path, path: &str) -> PathBuf {
    root.join(format!("{path}.new"))
}

/// The steps that give both generated files their texts. A file that already has its text is not
/// written, because a new modification time makes cargo rebuild every crate that embeds it. When the
/// sums change, the digest goes first and comes back last: an old digest next to new sums would call
/// them fresh once the sources are changed back.
fn write_steps(root: &Path, sums: &str, inputs: &str) -> Result<Vec<Step>, Failure> {
    let has = |path: &str, text: &str| match fs::read(root.join(path)) {
        Ok(found) => Ok(found == text.as_bytes()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(fail(format!("cannot read {path}: {err}"))),
    };
    let new_sums = !has(SUMS_PATH, sums)?;
    if !new_sums && has(INPUTS_PATH, inputs)? {
        return Ok(Vec::new());
    }
    let mut steps = Vec::new();
    if new_sums {
        steps.push(Step::Prepare(SUMS_PATH, sums.to_string()));
    }
    steps.push(Step::Prepare(INPUTS_PATH, inputs.to_string()));
    if new_sums {
        steps.push(Step::Remove(INPUTS_PATH));
        steps.push(Step::Replace(SUMS_PATH));
    }
    steps.push(Step::Replace(INPUTS_PATH));
    Ok(steps)
}

fn run_step(root: &Path, step: &Step) -> Result<(), Failure> {
    let (path, result) = match step {
        Step::Prepare(path, text) => (path, fs::write(new_path(root, path), text)),
        Step::Remove(path) => (
            path,
            match fs::remove_file(root.join(path)) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                other => other,
            },
        ),
        Step::Replace(path) => (path, fs::rename(new_path(root, path), root.join(path))),
    };
    result.map_err(|err| fail(format!("cannot write {path}: {err}")))
}

fn helper_build(target: Option<Target>, check_release: bool) -> Result<(), Failure> {
    let root = workspace_root(std::env::var_os("CARGO_MANIFEST_DIR").as_deref()).map_err(fail)?;
    let (_lock, before) = start_build(&root)?;
    let ctx = Ctx::new()?;
    let targets: Vec<Target> = target.map_or_else(|| Target::ALL.to_vec(), |t| vec![t]);
    let built = ctx.build(&targets)?;
    print!("{}", sums_text(&built));
    if check_release {
        let file = fs::read_to_string(root.join(RELEASE_PATH))
            .map_err(|err| fail(format!("cannot read {RELEASE_PATH}: {err}")))?;
        let mut reasons = check_sums(&file, &built, target.is_none());
        if let Some(last) = reasons.pop() {
            for reason in &reasons {
                eprintln!("xtask: {reason}");
            }
            return Err(fail(last));
        }
    }
    // With --target, the run knows one line only and writes neither file.
    if target.is_some() {
        return Ok(());
    }
    if inputs::digest(&root).map_err(fail)? != before {
        return Err(fail(
            "a source of the helper changed during the build: run helper-build again".to_string(),
        ));
    }
    for step in write_steps(&root, &sums_text(&built), &inputs::inputs_text(&before))? {
        run_step(&root, &step)?;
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

fn web_build(check: bool) -> Result<(), Failure> {
    let workspace =
        workspace_root(std::env::var_os("CARGO_MANIFEST_DIR").as_deref()).map_err(fail)?;
    web::web_build(&workspace, check).map_err(fail)
}

fn main() -> ExitCode {
    // Before the variable of the rustc wrapper: a build script that starts the C compiler has it too.
    let mut words = std::env::args_os();
    if words.next().is_some_and(|name| cli::is_cc_wrapper(&name)) {
        return cli::cc_wrapper(&words.collect::<Vec<OsString>>());
    }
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
        Ok(Cmd::HelperBuild {
            target,
            check_release,
        }) => helper_build(target, check_release),
        Ok(Cmd::HelperTest { target }) => helper_test(target),
        Ok(Cmd::Plan {
            range,
            crates,
            files,
        }) => {
            let plan = match range {
                true => xtask::range_plan::range_plan,
                false => xtask::check_plan::check_plan,
            };
            match plan(&crates, &files) {
                Ok(plan) => {
                    print!("{plan}");
                    Ok(())
                }
                Err(reason) => Err(fail(reason)),
            }
        }
        Ok(Cmd::RangeDigest {
            part,
            cases,
            files: [crates, tree, facts],
        }) => {
            let root = Path::new(".");
            match xtask::range_digest::range_digest(root, &part, &cases, &crates, &tree, &facts) {
                Ok(text) => {
                    print!("{text}");
                    Ok(())
                }
                Err(reason) => Err(fail(reason)),
            }
        }
        Ok(Cmd::MakePrograms {
            set,
            folder,
            origin,
        }) => programs::BuildPlaces::of_the_tree()
            .and_then(|places| programs::make(&places, &folder, set, &origin))
            .map_err(fail),
        Ok(Cmd::TakePrograms {
            from,
            folder,
            origin,
            sets,
        }) => programs::BuildPlaces::of_the_tree()
            .and_then(|places| programs::take(&places.tree, &from, &folder, &sets, &origin))
            .map_err(fail),
        Ok(Cmd::TestRun(run)) => run.run(),
        Ok(Cmd::TestLines { base }) => match test_lines::table(&base) {
            Ok(table) => {
                print!("{table}");
                Ok(())
            }
            Err(reason) => Err(fail(reason)),
        },
        Ok(Cmd::WebBuild { check }) => web_build(check),
        Ok(Cmd::Cli {
            target,
            release,
            check,
        }) => cli::run(target, release, check),
        Ok(Cmd::Sums { dir }) => files::sums(&dir),
        Ok(Cmd::Compare { a, b }) => files::compare(&a, &b),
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

/// Shared with the tests of other crates: writes a script that a test starts.
#[cfg(test)]
#[path = "../../cli/tests/support/script.rs"]
mod script;

/// A temporary folder of a test, removed on drop.
#[cfg(test)]
struct TempDir(PathBuf);

#[cfg(test)]
impl TempDir {
    fn new() -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("xtask-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

#[cfg(test)]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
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
                check_release: false
            })
        );
        assert_eq!(
            parse_args(&args(&["helper-build", "--check-release", "--target", A])),
            Ok(Cmd::HelperBuild {
                target: Some(Target::Aarch64),
                check_release: true
            })
        );
        assert_eq!(
            parse_args(&args(&["helper-build", "--target", X, "--check-release"])),
            Ok(Cmd::HelperBuild {
                target: Some(Target::X86_64),
                check_release: true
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
        // The arguments of the test binary go through, also one that looks like an option.
        assert_eq!(
            parse_args(&args(&["test-run", "ledger", "refuse", "bin", "--quiet"])),
            Ok(Cmd::TestRun(TestRun {
                ledger: "ledger".to_string(),
                mode: test_run::Mode::Refuse,
                only: None,
                part: None,
                program: "bin".to_string(),
                args: args(&["--quiet"]),
            }))
        );
    }

    #[test]
    fn parses_web_build() {
        assert_eq!(
            parse_args(&args(&["web-build"])),
            Ok(Cmd::WebBuild { check: false })
        );
        assert_eq!(
            parse_args(&args(&["web-build", "--check"])),
            Ok(Cmd::WebBuild { check: true })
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
                &["helper-build", "--check-release", "--check-release"],
                "--check-release given twice",
            ),
            // The name before helper/SHA256SUMS became a build output.
            (&["helper-build", "--check"], "unknown option: --check"),
            (
                &["helper-build", "--target", X, "--target", X],
                "--target given twice",
            ),
            (&["helper-build", "--target"], "--target needs a triple"),
            (
                &["helper-build", "--target", "x86_64-unknown-linux-gnu"],
                "unknown target: x86_64-unknown-linux-gnu",
            ),
            (
                &["web-build", "--check", "--check"],
                "web-build takes no argument but --check",
            ),
            (
                &["web-build", "--fast"],
                "web-build takes no argument but --check",
            ),
            (&["helper-test"], "helper-test needs --target <triple>"),
            (
                &["helper-test", "--check-release", "--target", X],
                "unknown option: --check-release",
            ),
            (
                &["helper-test", "--target", X, "extra"],
                "unknown option: extra",
            ),
            (
                &["helper-test", "--target", A, "--target", A],
                "--target given twice",
            ),
            (
                &["test-run", "ledger", "refuse"],
                "test-run needs a ledger, a mode and a test binary",
            ),
            (
                &["test-run", "ledger", "bin-0123456789abcdef", "refuse"],
                "unknown mode: bin-0123456789abcdef",
            ),
            (
                &["test-run", "ledger", "skip", "bin", "a_filter"],
                "test-run skip takes no argument for the test binary",
            ),
            (&["test-lines"], "test-lines needs one base commit"),
            (
                &["range-digest", "machines", "", "crates", "tree"],
                "range-digest needs a part, its cases and three files",
            ),
            (
                &["range-programs", "make", "every", "out", "c1", "7"],
                "unknown set: \"every\"",
            ),
            // Faults: a leg without its run, or without a set, passes the check of nothing.
            (
                &["range-programs", "make", "host", "out", "c1", ""],
                "range-programs needs a commit and a run",
            ),
            (
                &["range-programs", "take", "in", "out", "", "7", "host"],
                "range-programs needs a commit and a run",
            ),
            (
                &["range-programs", "take", "in", "out", "c1", "7"],
                "range-programs needs make or take, with its folders, a commit, a run and the sets",
            ),
            (
                &[
                    "range-programs",
                    "take",
                    "in",
                    "out",
                    "c1",
                    "7",
                    "host",
                    "x",
                ],
                "unknown set: \"x\"",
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
    fn parses_the_commands_of_the_command_line() {
        for (sub, check) in [("cli-build", false), ("cli-check", true)] {
            for target in &cli::TARGETS {
                assert_eq!(
                    parse_args(&args(&[sub, "--target", target.triple])),
                    Ok(Cmd::Cli {
                        target,
                        release: None,
                        check
                    })
                );
                let named = Ok(Cmd::Cli {
                    target,
                    release: Some("v10.0.1".to_string()),
                    check,
                });
                let words = [sub, "--target", target.triple, "--release", "v10.0.1"];
                assert_eq!(parse_args(&args(&words)), named);
                let words = [sub, "--release", "v10.0.1", "--target", target.triple];
                assert_eq!(parse_args(&args(&words)), named);
            }
        }
        assert_eq!(
            parse_args(&args(&["sums", "out"])),
            Ok(Cmd::Sums { dir: "out".into() })
        );
        assert_eq!(
            parse_args(&args(&["compare", "a", "b"])),
            Ok(Cmd::Compare {
                a: "a".into(),
                b: "b".into()
            })
        );
    }

    #[test]
    fn refuses_usage_errors_of_the_new_commands() {
        const M: &str = "aarch64-apple-darwin";
        let cases: &[(&[&str], &str)] = &[
            (&["cli-build"], "cli-build needs --target <triple>"),
            (
                &["cli-check", "--release", "v1.2.3"],
                "cli-check needs --target <triple>",
            ),
            (&["cli-build", "--target"], "--target needs a triple"),
            (
                &["cli-build", "--target", "x86_64-unknown-linux-gnu"],
                "unknown target: x86_64-unknown-linux-gnu",
            ),
            (
                &["cli-build", "--target", M, "--target", M],
                "--target given twice",
            ),
            (
                &["cli-build", "--target", M, "--release"],
                "--release needs a name",
            ),
            (
                &["cli-build", "--release", "v1.2.3", "--release", "v1.2.3"],
                "--release given twice",
            ),
            (
                &["cli-build", "--target", M, "--check"],
                "unknown option: --check",
            ),
            (
                &["cli-check", "--target", M, "extra"],
                "unknown option: extra",
            ),
            (&["sums"], "sums needs one folder"),
            (&["sums", "a", "b"], "sums needs one folder"),
            (&["sums", "--all"], "unknown option: --all"),
            (&["compare", "a"], "compare needs two files"),
            (&["compare", "a", "b", "c"], "compare needs two files"),
            (&["compare", "a", "--b"], "unknown option: --b"),
            // The helper has no macOS build.
            (
                &["helper-build", "--target", M],
                "unknown target: aarch64-apple-darwin",
            ),
            (
                &["helper-test", "--target", "x86_64-apple-darwin"],
                "unknown target: x86_64-apple-darwin",
            ),
        ];
        for (words, reason) in cases {
            assert_eq!(
                parse_args(&args(words)),
                Err((*reason).to_string()),
                "{words:?}"
            );
        }
        for name in [
            "",
            "v",
            "1.2.3",
            "v1.2",
            "v1.2.3.4",
            "v1.2.3-rc1",
            "v1..3",
            "v1.2.x",
            "v1.2.3\n",
        ] {
            assert_eq!(
                parse_args(&args(&["cli-build", "--target", M, "--release", name])),
                Err(format!("not a release name of the form v1.2.3: {name:?}"))
            );
        }
    }

    #[test]
    fn writes_the_linker_script_whole() {
        let tmp = TempDir::new();
        let dir = tmp.0.join("target/xtask");
        let names = || -> Vec<OsString> {
            fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect()
        };
        let path = write_linker_script(&dir, b"SECTIONS {}").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"SECTIONS {}");
        assert_eq!(names(), [path.file_name().unwrap()]);

        // A cut file is repaired.
        fs::write(&path, "SECT").unwrap();
        assert_eq!(write_linker_script(&dir, b"SECTIONS {}").unwrap(), path);
        assert_eq!(fs::read(&path).unwrap(), b"SECTIONS {}");

        // A file with the right bytes is not written again.
        let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1000);
        let file = fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(old).unwrap();
        write_linker_script(&dir, b"SECTIONS {}").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), old);

        // A folder where the file must be.
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        let err = write_linker_script(&dir, b"SECTIONS {}").unwrap_err();
        assert_eq!(err.code, 1);
        let start = format!("cannot write {}: ", path.display());
        assert!(err.reason.starts_with(&start), "{}", err.reason);
        assert_eq!(names(), [path.file_name().unwrap()]);
    }

    #[test]
    fn normalizes_the_workspace_root_by_hand() {
        assert_eq!(
            normalize(Path::new("/tmp/clone/crates/xtask/../..")),
            PathBuf::from("/tmp/clone")
        );
        assert_eq!(normalize(Path::new("/a/./b/../c")), PathBuf::from("/a/c"));
        assert_eq!(normalize(Path::new("../x")), PathBuf::from("../x"));
    }

    #[test]
    fn takes_the_workspace_root_at_run_time() {
        // A moved clone: the value of the run, not of the build, decides.
        assert_eq!(
            workspace_root(Some(OsStr::new("/moved/clone/crates/xtask"))),
            Ok(PathBuf::from("/moved/clone"))
        );
        let here = std::env::var_os("CARGO_MANIFEST_DIR");
        let root = workspace_root(here.as_deref()).unwrap();
        assert!(root.join("Cargo.toml").is_file());
        assert!(!root.to_string_lossy().contains(".."));
        let refused =
            "CARGO_MANIFEST_DIR is not an absolute path: run xtask with cargo run -p xtask";
        assert_eq!(workspace_root(None), Err(refused.to_string()));
        assert_eq!(
            workspace_root(Some(OsStr::new(""))),
            Err(refused.to_string())
        );
        assert_eq!(
            workspace_root(Some(OsStr::new("crates/xtask"))),
            Err(refused.to_string())
        );
    }

    #[test]
    fn encodes_the_flags_with_a_space_in_a_path() {
        let flags = encoded_rustflags(
            Path::new("/w s/clone"),
            Path::new("/h/.cargo"),
            Path::new("/w s/clone/target/xtask/no-comment-0123456789abcdef.ld"),
        );
        let parts: Vec<&str> = flags.to_str().unwrap().split('\u{1f}').collect();
        assert_eq!(
            parts,
            [
                "-C",
                "target-feature=+crt-static",
                "-C",
                "linker=rust-lld",
                "-C",
                "link-arg=-T/w s/clone/target/xtask/no-comment-0123456789abcdef.ld",
                "--remap-path-prefix=/w s/clone=/seawall",
                "--remap-path-prefix=/h/.cargo=/cargo",
            ]
        );
    }

    #[test]
    fn finds_the_cargo_home() {
        let cwd = Path::new("/cwd");
        let vars = [(os("HOME"), os("/h")), (os("CARGO_HOME"), os("/c"))];
        assert_eq!(cargo_home(&vars, cwd), Some(PathBuf::from("/c")));
        assert_eq!(
            cargo_home(&vars[..1], cwd),
            Some(PathBuf::from("/h/.cargo"))
        );
        assert_eq!(cargo_home(&[], cwd), None);
        // A relative CARGO_HOME, as cargo reads it: joined onto the current folder.
        let relative = [(os("CARGO_HOME"), os(".cargo"))];
        assert_eq!(
            cargo_home(&relative, cwd),
            Some(PathBuf::from("/cwd/.cargo"))
        );
        let flags = encoded_rustflags(
            Path::new("/w"),
            &cargo_home(&relative, cwd).unwrap(),
            Path::new("/w/t.ld"),
        );
        assert!(
            flags
                .to_str()
                .unwrap()
                .ends_with("--remap-path-prefix=/cwd/.cargo=/cargo")
        );
    }

    #[test]
    fn reads_the_pinned_channel() {
        let toml = "[toolchain]\nchannel = \"1.100.1\"\nprofile = \"minimal\"\n";
        assert_eq!(pinned_channel(toml), Some("1.100.1".to_string()));
        assert_eq!(pinned_channel("[toolchain]\nprofile = \"minimal\"\n"), None);
        let file = include_str!("../../../rust-toolchain.toml");
        let manifest = include_str!("../../../Cargo.toml");
        let channel = pinned_channel(file).unwrap();
        assert!(manifest.contains(&format!("rust-version = \"{channel}\"")));
    }

    #[test]
    fn refuses_a_rustc_of_another_release() {
        let version = |release: &str| {
            format!(
                "rustc {release} (abc 2026-12-01)\nbinary: rustc\nhost: x\nrelease: {release}\n"
            )
        };
        assert_eq!(toolchain_mismatch(&version("1.100.1"), "1.100.1"), None);
        assert_eq!(
            toolchain_mismatch(&version("1.101.0-nightly"), "1.100.1"),
            Some("rustc is 1.101.0-nightly, rust-toolchain.toml pins 1.100.1".to_string())
        );
        assert_eq!(
            toolchain_mismatch("", "1.100.1"),
            Some("rustc -vV gave no release line, rust-toolchain.toml pins 1.100.1".to_string())
        );
    }

    #[test]
    fn names_the_linker_script_copy_by_its_contents_and_scheme() {
        let name = linker_script_name("2", b"SECTIONS {}");
        assert!(name.starts_with("no-comment-") && name.ends_with(".ld"));
        assert_eq!(name.len(), "no-comment-".len() + 16 + ".ld".len());
        assert_eq!(name, linker_script_name("2", b"SECTIONS {}"));
        // A changed script or a new scheme gives another -T flag, so cargo rebuilds.
        assert_ne!(name, linker_script_name("2", b"SECTIONS { }"));
        assert_ne!(name, linker_script_name("3", b"SECTIONS {}"));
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
            "CARGO_BUILD_INCREMENTAL",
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
            "RUSTUP_TOOLCHAIN",
            "CARGO",
        ];
        let kept = [
            "HOME",
            "PATH",
            "RUSTUP_HOME",
            "CARGO_HOME",
            "CARGO_PROFILE_DEV_OPT_LEVEL",
        ];
        let vars: Vec<(OsString, OsString)> = removed
            .iter()
            .chain(kept.iter())
            .map(|k| (os(k), os("v")))
            .collect();
        let env = child_env(&vars, &paths(), Path::new("/x/xtask"), "1.100.1");
        let expected: Vec<OsString> = removed.iter().map(|k| os(k)).collect();
        assert_eq!(env.remove, expected);
        assert_eq!(
            env.set,
            vec![
                (
                    os("CARGO_ENCODED_RUSTFLAGS"),
                    encoded_rustflags(Path::new("/w"), Path::new("/c"), Path::new("/w/t.ld"))
                ),
                (os("RUSTC_WRAPPER"), os("/x/xtask")),
                (os("XTASK_INNER_RUSTC_WRAPPER"), os("v")),
                (os("XTASK_TOOLCHAIN"), os("1.100.1")),
                (os("CARGO_HOME"), os("/c")),
                (os("CARGO_INCREMENTAL"), os("0")),
            ]
        );
    }

    fn paths() -> Paths {
        Paths {
            workspace: PathBuf::from("/w"),
            cargo_home: PathBuf::from("/c"),
            linker_script: PathBuf::from("/w/t.ld"),
        }
    }

    #[test]
    fn runs_the_callers_wrapper_inside_its_own() {
        let inner = |vars: &[(OsString, OsString)]| {
            child_env(vars, &paths(), Path::new("/x"), "1.100.1")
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

        // The scheme goes into the key.
        assert_eq!(mac[5].to_str().unwrap().len(), "metadata=".len() + 16);

        // Features and codegen settings: each difference gets another value, the order does not.
        let with = |extra: &[&str]| {
            let mut args = base.clone();
            args.extend(extra.iter().map(|w| os(w)));
            other(&args, "libc", "0.2.191")
        };
        let std_feature = with(&["--cfg", "feature=\"std\""]);
        assert_ne!(std_feature, mac[5]);
        let two = with(&["--cfg", "feature=\"std\"", "--cfg", "feature=\"extra\""]);
        assert_ne!(two, std_feature);
        assert_eq!(
            two,
            with(&["--cfg", "feature=\"extra\"", "--cfg", "feature=\"std\""])
        );
        let abort = with(&["-C", "panic=abort"]);
        assert_ne!(abort, mac[5]);
        assert_ne!(abort, with(&["-C", "panic=unwind"]));
        assert_eq!(abort, with(&["-Cpanic=abort"]));
        assert_ne!(with(&["-C", "opt-level=z"]), with(&["-C", "opt-level=3"]));
        assert_ne!(with(&["-C", "debuginfo=2"]), mac[5]);
        assert_ne!(with(&["-C", "lto"]), mac[5]);
        assert_ne!(with(&["-C", "codegen-units=1"]), mac[5]);
        assert_ne!(with(&["--emit=dep-info,metadata,link"]), mac[5]);
        // A cfg that is not a feature, and the values that hold host paths, stay out of the key.
        assert_eq!(with(&["--cfg", "linux_raw"]), mac[5]);
        assert_eq!(with(&["-C", "link-arg=-T/mac/target/xtask/a.ld"]), mac[5]);
        assert_eq!(with(&["-C", "incremental=/mac/target/incr"]), mac[5]);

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
        let build = |targets: &[&str]| -> Vec<OsString> {
            let start = [
                "build",
                "--locked",
                "-p",
                "helper",
                "--bin",
                "seawall-helper",
                "--profile",
                "helper",
            ];
            let words = start.iter().chain(targets);
            words
                .chain(&["--target-dir", "/w s/target"])
                .map(|a| os(a))
                .collect()
        };
        assert_eq!(build_args(&[Target::Aarch64], ws), build(&["--target", A]));
        // One call for both.
        assert_eq!(
            build_args(&Target::ALL, ws),
            build(&["--target", X, "--target", A])
        );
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
        let mut emulated = test;
        emulated[7] = os(A);
        let skipped = "filter::tests::a_program_inherits_the_filter";
        emulated.extend(["--", "--skip", skipped].map(os));
        for name in SOURCE_TESTS {
            emulated.extend(["--skip", name].map(os));
        }
        assert_eq!(test_args(Target::Aarch64, ws), emulated);
    }

    /// Fault: helper-build takes the program of an older build for one that cargo did not build.
    #[test]
    fn copies_no_program_of_an_older_build() {
        let tmp = TempDir::new();
        let cargo = tmp.0.join("cargo");
        let ctx = Ctx {
            workspace: tmp.0.join("w s"),
            cargo: cargo.clone().into_os_string(),
            env: ChildEnv {
                remove: Vec::new(),
                set: Vec::new(),
            },
        };
        fs::create_dir(&ctx.workspace).unwrap();
        // A stand-in for cargo that writes the text for each target of its arguments, but not for `left_out`.
        let build = |text: &str, left_out: &str| {
            script::write_script(
                &cargo,
                &format!(
                    "#!/bin/sh\nwhile [ $# -gt 0 ]; do\n\
                     if [ \"$1\" = --target ] && [ \"$2\" != '{left_out}' ]; then\n\
                     mkdir -p \"target/$2/helper\" && echo {text} >\"target/$2/helper/seawall-helper\" || exit 1\n\
                     fi\nshift\ndone\n"
                ),
            );
            ctx.build(&Target::ALL)
        };
        let all = |text: &str| {
            Target::ALL
                .map(|t| (t, sha256_hex(text.as_bytes())))
                .to_vec()
        };
        // The first build finds nothing to remove.
        assert_eq!(build("old", "").unwrap(), all("old\n"));
        assert_eq!(build("new", "").unwrap(), all("new\n"));
        for target in Target::ALL {
            build("old", "").unwrap();
            let err = build("new", target.triple()).unwrap_err();
            let start = format!("cannot read {}: ", ctx.output(target).display());
            assert!(err.reason.starts_with(&start), "{}", err.reason);
        }
        // Only a missing program is no error.
        let output = ctx.output(Target::Aarch64);
        fs::create_dir_all(&output).unwrap();
        let err = build("new", "").unwrap_err();
        let start = format!("cannot remove {}: ", output.display());
        assert!(err.reason.starts_with(&start), "{}", err.reason);
    }

    /// Faults: the aarch64 run leaves out a test of another file, because `--skip` takes each test whose name has the
    /// word. Or the list differs from `runner_only.rs`, or a test there depends on the target.
    #[test]
    fn the_tests_left_out_for_aarch64_read_only_source_text() {
        let helper = Path::new(env!("CARGO_MANIFEST_DIR")).join("../helper");
        let mut folders = vec![helper.clone()];
        let mut own = String::new();
        let mut seen = 0;
        while let Some(folder) = folders.pop() {
            for entry in fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    folders.push(path);
                } else if path == helper.join("tests/runner_only.rs") {
                    own = fs::read_to_string(&path).unwrap();
                } else if path.extension().is_some_and(|e| e == "rs") {
                    seen += 1;
                    let text = fs::read_to_string(&path).unwrap();
                    for name in SOURCE_TESTS {
                        assert!(!text.contains(name), "{} has {name}", path.display());
                    }
                }
            }
        }
        assert!(seen > 20, "{seen}");
        let tests: Vec<&str> = own
            .split("\n#[test]\nfn ")
            .skip(1)
            .map(|rest| rest.split('(').next().unwrap())
            .collect();
        assert_eq!(tests, SOURCE_TESTS);
        assert_eq!(own.matches("#[test]").count(), tests.len());
        let words = [
            "target_arch",
            "target_pointer_width",
            "target_endian",
            "asm!",
            "Command::new(\"",
            "helper::",
        ];
        // A faulty source in a string of the file can name a program, such as `/bin/true`. The quote mark there has a
        // backslash before it, so the word with the plain quote mark finds only a start by the tests themselves.
        for word in words {
            assert!(!own.contains(word), "{word}");
        }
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
                "the SHA-256 of seawall-helper-x86_64 is {HX}, helper/SHA256SUMS.release says {HZ}"
            )]
        );

        let digit = good.replacen('1', "2", 1);
        assert_eq!(check_sums(&digit, &both(), true).len(), 1);

        let missing = format!("{HX}  seawall-helper-x86_64\n");
        assert_eq!(
            check_sums(&missing, &both(), true),
            [format!(
                "the SHA-256 of seawall-helper-aarch64 is {HA}, helper/SHA256SUMS.release says no line"
            )]
        );

        let extra = format!("{good}{HZ}  seawall-helper-riscv64\n");
        assert_eq!(
            check_sums(&extra, &both(), true),
            ["helper/SHA256SUMS.release is not exactly the 2 lines of the build"]
        );

        let swapped = format!("{HA}  seawall-helper-aarch64\n{HX}  seawall-helper-x86_64\n");
        assert_eq!(check_sums(&swapped, &both(), true).len(), 1);
        // Before the first release, the file is empty.
        assert_eq!(
            check_sums("", &both(), true),
            [
                format!(
                    "the SHA-256 of seawall-helper-x86_64 is {HX}, helper/SHA256SUMS.release says no line"
                ),
                format!(
                    "the SHA-256 of seawall-helper-aarch64 is {HA}, helper/SHA256SUMS.release says no line"
                )
            ]
        );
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
                "the SHA-256 of seawall-helper-aarch64 is {HA}, helper/SHA256SUMS.release says {HZ}"
            )]
        );
    }

    /// A small tree with every input of the helper, removed at the end of the test.
    struct Tree(PathBuf);

    impl Tree {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!("xtask-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let tree = Self(root);
            fs::create_dir_all(tree.0.join("helper")).unwrap();
            for file in inputs::FILES {
                tree.write(file, "old");
            }
            for folder in inputs::FOLDERS {
                fs::create_dir_all(tree.0.join(folder)).unwrap();
            }
            tree
        }

        fn write(&self, path: &str, text: &str) {
            fs::write(self.0.join(path), text).unwrap();
        }

        fn read(&self, path: &str) -> String {
            fs::read_to_string(self.0.join(path)).unwrap()
        }

        /// The steps of a run that built these sums from the tree as it is.
        fn steps(&self, sums: &str) -> Vec<Step> {
            let inputs = inputs::inputs_text(&inputs::digest(&self.0).unwrap());
            write_steps(&self.0, sums, &inputs).unwrap_or_else(|f| panic!("{}", f.reason))
        }

        fn run(&self, steps: &[Step]) {
            for step in steps {
                run_step(&self.0, step).unwrap_or_else(|f| panic!("{step:?}: {}", f.reason));
            }
        }

        fn verdict(&self) -> inputs::Verdict {
            inputs::verdict(&self.0).unwrap()
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn every_cut_write_leaves_stale_sums() {
        let count = {
            let tree = Tree::new("steps");
            tree.run(&tree.steps("old sums"));
            tree.write("Cargo.lock", "new");
            tree.steps("new sums").len()
        };
        assert_eq!(count, 5);
        for done in 0..count {
            let tree = Tree::new("cut");
            tree.run(&tree.steps("old sums"));
            assert_eq!(tree.verdict(), inputs::Verdict::Fresh);
            tree.write("Cargo.lock", "new");
            let steps = tree.steps("new sums");
            tree.run(&steps[..done]);
            assert_eq!(tree.verdict(), inputs::Verdict::Stale, "after {done} steps");
            // With the sources changed back, only the old sums can be fresh.
            tree.write("Cargo.lock", "old");
            if tree.verdict() == inputs::Verdict::Fresh {
                assert_eq!(tree.read(SUMS_PATH), "old sums", "after {done} steps");
            }
            tree.write("Cargo.lock", "new");
            // The next run gets over what the cut one left, its .new files too.
            tree.run(&tree.steps("new sums"));
            assert_eq!(tree.verdict(), inputs::Verdict::Fresh, "after {done} steps");
            assert_eq!(tree.read(SUMS_PATH), "new sums");
            assert!(!new_path(&tree.0, SUMS_PATH).exists());
            assert!(!new_path(&tree.0, INPUTS_PATH).exists());
        }
    }

    #[test]
    fn writes_no_file_that_has_its_text() {
        let tree = Tree::new("same");
        // The sums of an earlier version, without a digest: only the digest is new.
        tree.write(SUMS_PATH, "sums");
        tree.write("helper/SHA256SUMS.inputs.new", "left over");
        let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
        let set_old = |path: &str| {
            let file = fs::File::options().write(true).open(tree.0.join(path));
            file.unwrap().set_modified(old).unwrap();
        };
        let is_old = |path: &str| {
            let meta = fs::metadata(tree.0.join(path)).unwrap();
            meta.modified().unwrap() == old
        };
        set_old(SUMS_PATH);
        tree.run(&tree.steps("sums"));
        assert_eq!(tree.verdict(), inputs::Verdict::Fresh);
        assert!(is_old(SUMS_PATH));
        assert!(!is_old(INPUTS_PATH));
        // A second run has nothing to do.
        assert_eq!(tree.steps("sums"), []);
        // Another source with the same helper, such as a test: the sums stay as they are.
        tree.write("Cargo.toml", "new");
        assert_eq!(tree.verdict(), inputs::Verdict::Stale);
        tree.run(&tree.steps("sums"));
        assert_eq!(tree.verdict(), inputs::Verdict::Fresh);
        assert!(is_old(SUMS_PATH));
    }

    #[test]
    fn a_refused_write_names_the_file() {
        let tree = Tree::new("refused");
        fs::create_dir_all(new_path(&tree.0, SUMS_PATH).join("full")).unwrap();
        let steps = tree.steps("sums");
        let error = run_step(&tree.0, &steps[0]).err().unwrap();
        assert_eq!(error.code, 1);
        assert!(error.reason.starts_with("cannot write helper/SHA256SUMS: "));
        // A read that fails for another reason than a missing file stops the run before a write.
        fs::create_dir(tree.0.join(SUMS_PATH)).unwrap();
        let error = write_steps(&tree.0, "sums", "inputs").err().unwrap();
        assert!(error.reason.starts_with("cannot read helper/SHA256SUMS: "));
    }

    #[test]
    fn a_second_run_waits_for_the_lock() {
        let tree = Tree::new("lock");
        let first = take_lock(&tree.0).unwrap_or_else(|f| panic!("{}", f.reason));
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let lock = take_lock(&tree.0).unwrap_or_else(|f| panic!("{}", f.reason));
                sender.send(()).unwrap();
                drop(lock);
            });
            let early = receiver.recv_timeout(std::time::Duration::from_millis(300));
            assert!(early.is_err(), "the second run got the lock");
            drop(first);
            receiver
                .recv_timeout(std::time::Duration::from_secs(20))
                .expect("the lock after the first run");
        });
        // A run after both takes it at once.
        assert!(take_lock(&tree.0).is_ok());
    }

    /// A tree that holds the files that this program was compiled from.
    fn tree_of_the_program(name: &str) -> Tree {
        let tree = Tree::new(name);
        for folder in ["src", "tests"] {
            fs::create_dir_all(tree.0.join("crates/xtask").join(folder)).unwrap();
        }
        for (path, compiled) in SOURCES {
            fs::write(tree.0.join(path), compiled).unwrap();
        }
        tree
    }

    #[test]
    fn embeds_every_input_of_its_own_crate() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut files = inputs::files(&root).unwrap();
        files.retain(|file| file.starts_with("crates/xtask/"));
        assert_eq!(files, SOURCES.map(|(path, _)| path));
    }

    #[test]
    fn refuses_a_program_of_other_sources() {
        let tree = tree_of_the_program("program");
        assert!(check_program(&tree.0).is_ok());
        for (path, compiled) in SOURCES {
            tree.write(path, "changed");
            let error = check_program(&tree.0).err().unwrap();
            assert_eq!(error.code, 1);
            assert_eq!(
                error.reason,
                format!("the running xtask was built from another {path}: run helper-build again")
            );
            fs::remove_file(tree.0.join(path)).unwrap();
            let error = check_program(&tree.0).err().unwrap();
            assert!(error.reason.starts_with(&format!("cannot read {path}: ")));
            fs::write(tree.0.join(path), compiled).unwrap();
        }
        assert!(check_program(&tree.0).is_ok());
    }

    #[test]
    fn refuses_a_source_that_changed_during_the_wait_for_the_lock() {
        let tree = tree_of_the_program("wait");
        let (lock, digest) = start_build(&tree.0).unwrap_or_else(|f| panic!("{}", f.reason));
        assert_eq!(digest, inputs::digest(&tree.0).unwrap());
        std::thread::scope(|scope| {
            let second = scope.spawn(|| start_build(&tree.0));
            tree.write("crates/xtask/src/main.rs", "const SCHEME: &str = \"3\";");
            drop(lock);
            let error = second.join().unwrap().expect_err("a refused run");
            assert!(
                error.reason.contains("another crates/xtask/src/main.rs"),
                "{}",
                error.reason
            );
        });
    }
}
