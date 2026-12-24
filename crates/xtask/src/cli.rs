//! The builds of the command line `seawall`, with the same bytes in every folder.
//!
//! `cli-build` writes `target/seawall/seawall-<triple>`. `cli-check` builds the program in this
//! folder and in a copy of the source in a second folder, and compares the two. The C code of the
//! crate `ring` is compiled by one pinned zig, through a link to this program.
//! docs/reproducible-builds.md describes the settings for a reader.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, TryLockError};
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::files::{copy_source, difference, list_source, remove_if_there, write_new};
use crate::{
    Base, ChildEnv, Failure, Paths, REMAP_NAMES, SCHEME, WRAPPER_VAR, child_env, copy_mode,
    create_dir, encoded_rustflags, fail, is_removed, join_flags, remap_flags, run_cargo,
    sha256_hex, write_linker_script,
};

/// The zig whose `zig cc` compiles the C code. A version update also changes ci.yml, AGENTS.md,
/// docs/reproducible-builds.md and docs/dependencies.md.
const ZIG_VERSION: &str = "0.17.1";

/// The oldest macOS that the macOS programs run on.
const DEPLOYMENT_TARGET: &str = "11.0";

/// The version of the settings of this file that cargo cannot see: the arguments that the C
/// compiler wrapper adds. Raise it with every change to them. It goes into the name of the build
/// folder next to `SCHEME`, the version of the rustc wrapper, so a change starts an empty folder.
const CLI_SCHEME: &str = "1";

/// The time limit of a program that only prints a text, such as `zig version`.
const LIMIT: Duration = Duration::from_secs(60);

/// The name of the link to xtask that is the C compiler of the build scripts.
const CC_NAME: &str = "xtask-cc";

/// The variables that tell the C compiler wrapper the path of zig and the triple of the build.
const ZIG_VAR: &str = "XTASK_ZIG";
const CC_TARGET_VAR: &str = "XTASK_CC_TARGET";

/// The variable that holds the release name while `crates/cli` compiles.
const RELEASE_VAR: &str = "SEAWALL_RELEASE_TAG";

/// The folder of the source copy, relative to the workspace. It holds spaces on purpose: the two
/// builds of `cli-check` differ in the length and in the form of their path.
const COPY_DIR: &str = "target/xtask/cli copy/other folder";

/// A target that the command line is built for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CliTarget {
    pub(crate) triple: &'static str,
    /// The value of `--target=` that the crate `cc` gives the compiler.
    cc_target: &'static str,
    /// The same target in the form of zig.
    zig_target: &'static str,
    /// The system and the architecture, as `std::env::consts` names them.
    os: &'static str,
    arch: &'static str,
}

pub(crate) static TARGETS: [CliTarget; 4] = [
    CliTarget {
        triple: "x86_64-unknown-linux-musl",
        cc_target: "x86_64-unknown-linux-musl",
        zig_target: "x86_64-linux-musl",
        os: "linux",
        arch: "x86_64",
    },
    CliTarget {
        triple: "aarch64-unknown-linux-musl",
        cc_target: "aarch64-unknown-linux-musl",
        zig_target: "aarch64-linux-musl",
        os: "linux",
        arch: "aarch64",
    },
    CliTarget {
        triple: "aarch64-apple-darwin",
        cc_target: "arm64-apple-macosx",
        zig_target: "aarch64-macos.11.0",
        os: "macos",
        arch: "aarch64",
    },
    CliTarget {
        triple: "x86_64-apple-darwin",
        cc_target: "x86_64-apple-macosx",
        zig_target: "x86_64-macos.11.0",
        os: "macos",
        arch: "x86_64",
    },
];

impl CliTarget {
    pub(crate) fn from_triple(triple: &str) -> Option<&'static Self> {
        TARGETS.iter().find(|t| t.triple == triple)
    }

    fn is_macos(&self) -> bool {
        self.os == "macos"
    }

    /// Whether a program of this target runs on this host.
    fn runs_here(&self) -> bool {
        self.os == std::env::consts::OS && self.arch == std::env::consts::ARCH
    }

    /// The name of the built program under `target/seawall/` and in its checksum line.
    fn file_name(&self) -> String {
        format!("seawall-{}", self.triple)
    }
}

/// Runs `cli-build`, or with `check` the command `cli-check`.
pub(crate) fn run(
    target: &'static CliTarget,
    release: Option<String>,
    check: bool,
) -> Result<(), Failure> {
    // The macOS targets need the SDK of Apple's tools.
    if target.is_macos() && std::env::consts::OS != "macos" {
        return Err(fail(format!("{} builds on macOS only", target.triple)));
    }
    let base = Base::read()?;
    let start = start(&base, target, check, LIMIT)?;
    let build = Build {
        base: &base,
        zig: start.zig,
        sdk: start.sdk,
        cc: link_cc(&xtask_dir(&base.workspace), &base.xtask)?,
        target,
        release,
        cargo: OsString::from("cargo"),
    };
    let hex = match start.lib_dir {
        Some(lib_dir) => build.check(&lib_dir)?,
        None => build.build_and_copy()?,
    };
    println!("{hex}  {}", target.file_name());
    Ok(())
}

/// The folder of xtask's own files in a source folder.
fn xtask_dir(folder: &Path) -> PathBuf {
    folder.join("target").join("xtask")
}

/// What a run has before it builds.
#[derive(Debug)]
struct Start {
    /// The path that `real_zig` gives.
    zig: PathBuf,
    /// The library folder of zig, which only `cli-check` needs.
    lib_dir: Option<PathBuf>,
    /// The build number of Apple's SDK, which only a macOS target needs.
    sdk: Option<String>,
    /// Held until the run ends.
    _lock: File,
}

/// Finds and checks zig and the SDK, then takes the lock. In this order, a program that hangs holds
/// up no other run.
fn start(base: &Base, target: &CliTarget, check: bool, limit: Duration) -> Result<Start, Failure> {
    let found = find_zig(&base.vars, &base.cwd).map_err(fail)?;
    let zig = real_zig(&found, &base.vars, &base.cwd, limit).map_err(fail)?;
    check_zig(&zig, &base.vars, limit).map_err(fail)?;
    let lib_dir = check
        .then(|| zig_lib_dir(&zig, &base.vars, limit))
        .transpose()
        .map_err(fail)?;
    let sdk = target
        .is_macos()
        .then(|| sdk_build(Path::new("xcrun"), &base.vars, limit))
        .transpose()
        .map_err(fail)?;
    Ok(Start {
        zig,
        lib_dir,
        sdk,
        _lock: lock(&xtask_dir(&base.workspace))?,
    })
}

/// Takes the lock of the builds of the command line. A second run in the same clone waits for the
/// first. The system frees the lock when the process ends.
fn lock(dir: &Path) -> Result<File, Failure> {
    create_dir(dir)?;
    let path = dir.join("cli.lock");
    let cannot = |err| fail(format!("cannot lock {}: {err}", path.display()));
    let file = File::options()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&path)
        .map_err(cannot)?;
    match file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            eprintln!("xtask: waiting for another build of the command line");
            file.lock().map_err(cannot)?;
        }
        Err(TryLockError::Error(err)) => return Err(cannot(err)),
    }
    Ok(file)
}

/// Makes the link in `dir` through which the build scripts start xtask as their C compiler. The
/// link is made under another name and renamed, so it is absent or whole.
fn link_cc(dir: &Path, xtask: &Path) -> Result<PathBuf, Failure> {
    create_dir(dir)?;
    let link = dir.join(CC_NAME);
    let new = dir.join(format!("{CC_NAME}.new"));
    remove_if_there(&new)
        .and_then(|()| std::os::unix::fs::symlink(xtask, &new))
        .and_then(|()| fs::rename(&new, &link))
        .map_err(|err| fail(format!("cannot create {}: {err}", link.display())))?;
    Ok(link)
}

/// Runs a program that only prints a text and returns its output. The limit covers its exit and
/// the end of its output, which a child of the program can hold open. After the limit, the program
/// is killed.
pub(crate) fn run_limited(mut cmd: Command, name: &str, limit: Duration) -> Result<Output, String> {
    let deadline = Instant::now() + limit;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("cannot start {name}: {err}"))?;
    // A thread reads each stream, so that a full pipe never stops the program. A thread whose pipe
    // stays open ends with this process.
    let (send, receive) = mpsc::channel();
    let streams: [Option<Box<dyn std::io::Read + Send>>; 2] = [
        child.stdout.take().map(|s| Box::new(s) as _),
        child.stderr.take().map(|s| Box::new(s) as _),
    ];
    for (i, stream) in streams.into_iter().enumerate() {
        let send = send.clone();
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let result = match stream {
                Some(mut stream) => stream.read_to_end(&mut bytes).map(|_| bytes),
                None => Ok(bytes),
            };
            // The receiver is gone after the limit.
            let _ = send.send((i, result));
        });
    }
    let mut finish = || -> Result<Output, String> {
        let late = || format!("{name} did not end within {} seconds", limit.as_secs_f32());
        let mut texts = [Vec::new(), Vec::new()];
        for _ in 0..texts.len() {
            let left = deadline.saturating_duration_since(Instant::now());
            let (i, result) = receive.recv_timeout(left).map_err(|_| late())?;
            texts[i] = result.map_err(|err| format!("cannot read the output of {name}: {err}"))?;
        }
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() >= deadline => return Err(late()),
                Ok(None) => thread::sleep(Duration::from_millis(5)),
                Err(err) => return Err(format!("cannot wait for {name}: {err}")),
            }
        };
        let [stdout, stderr] = texts;
        Ok(Output {
            status,
            stdout,
            stderr,
        })
    };
    let result = finish();
    if result.is_err() {
        // The program can have ended by itself.
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

/// The value of a variable of the caller that is not empty.
fn value_of<'a>(vars: &'a [(OsString, OsString)], name: &str) -> Option<&'a OsStr> {
    vars.iter()
        .find(|(k, v)| k == name && !v.is_empty())
        .map(|(_, v)| v.as_os_str())
}

/// The absolute path of zig: `SEAWALL_ZIG`, else the first program `zig` in the folders of `PATH`.
/// A relative path counts from `cwd`, because the build scripts run in other folders.
fn find_zig(vars: &[(OsString, OsString)], cwd: &Path) -> Result<PathBuf, String> {
    if let Some(zig) = value_of(vars, "SEAWALL_ZIG") {
        return Ok(cwd.join(zig));
    }
    let path = value_of(vars, "PATH").unwrap_or_default();
    std::env::split_paths(path)
        .map(|dir| cwd.join(dir).join("zig"))
        .find(|zig| {
            fs::metadata(zig)
                .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        })
        .ok_or_else(|| zig_needed("there is no zig on PATH"))
}

fn zig_needed(reason: &str) -> String {
    format!("{reason}: install zig {ZIG_VERSION}, or set SEAWALL_ZIG to its path")
}

/// A command that runs zig or xcrun without the variables of the caller that change its result.
fn tool_command(program: &Path, vars: &[(OsString, OsString)]) -> Command {
    let removed = Removed::new();
    let mut cmd = Command::new(program);
    for (name, _) in vars {
        if removed.contains(name) {
            cmd.env_remove(name);
        }
    }
    cmd
}

/// The path of the program behind the `zig` that was found: the `zig_exe` of `zig env`. The `zig` on
/// `PATH` can be the shim of a version manager, which chooses a zig for each folder, and the build
/// scripts run in other folders. So the shim runs once, in the folder of the caller. The version
/// check and the C compiles use the path that it gave.
fn real_zig(
    zig: &Path,
    vars: &[(OsString, OsString)],
    cwd: &Path,
    limit: Duration,
) -> Result<PathBuf, String> {
    zig_env(zig, "zig_exe", vars, cwd, limit).map_err(|reason| zig_needed(&reason))
}

/// Refuses a zig of another version. It runs in `/` and not in the folder of the caller, so a shim
/// that `zig env` names again does not pass for the version of that folder.
fn check_zig(zig: &Path, vars: &[(OsString, OsString)], limit: Duration) -> Result<(), String> {
    let mut cmd = tool_command(zig, vars);
    cmd.arg("version").current_dir("/");
    let name = format!("{} version", zig.display());
    let output = run_limited(cmd, &name, limit).map_err(|reason| zig_needed(&reason))?;
    if !output.status.success() {
        return Err(zig_needed(&format!("{name} failed: {}", output.status)));
    }
    match String::from_utf8_lossy(&output.stdout).trim() {
        ZIG_VERSION => Ok(()),
        "" => Err(zig_needed(&format!("{name} printed no version"))),
        found => Err(zig_needed(&format!("{} is zig {found:?}", zig.display()))),
    }
}

/// The library folder of zig, which holds its C headers: the `lib_dir` of `zig env`. zig prints a
/// relative path when it runs above its own folder, so it runs in `/`.
fn zig_lib_dir(
    zig: &Path,
    vars: &[(OsString, OsString)],
    limit: Duration,
) -> Result<PathBuf, String> {
    zig_env(zig, "lib_dir", vars, Path::new("/"), limit)
}

/// One absolute path of the output of `zig env`, run in the folder `cwd`.
fn zig_env(
    zig: &Path,
    key: &str,
    vars: &[(OsString, OsString)],
    cwd: &Path,
    limit: Duration,
) -> Result<PathBuf, String> {
    let mut cmd = tool_command(zig, vars);
    cmd.arg("env").current_dir(cwd);
    let name = format!("{} env", zig.display());
    let output = run_limited(cmd, &name, limit)?;
    if !output.status.success() {
        return Err(format!("{name} failed: {}", output.status));
    }
    let start = format!(".{key} = \"");
    std::str::from_utf8(&output.stdout)
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                let value = line.trim().strip_prefix(&start)?;
                value.trim_end_matches(',').strip_suffix('"')
            })
        })
        // zig writes a special character as an escape, which this reader does not decode.
        .filter(|dir| dir.starts_with('/') && !dir.contains(['\\', '"']))
        .map(PathBuf::from)
        .ok_or_else(|| format!("{name} gave no absolute {key}"))
}

/// The build number of the macOS SDK, such as `26C57`. rustc asks xcrun for the same SDK. cargo does
/// not see another SDK, so the number goes into the name of the build folder.
fn sdk_build(
    xcrun: &Path,
    vars: &[(OsString, OsString)],
    limit: Duration,
) -> Result<String, String> {
    let mut cmd = tool_command(xcrun, vars);
    cmd.args(["--sdk", "macosx", "--show-sdk-build-version"]);
    let needed =
        |reason: &str| format!("{reason}: a macOS target needs Xcode or the Command Line Tools");
    let output = run_limited(cmd, "xcrun", limit).map_err(|reason| needed(&reason))?;
    if !output.status.success() {
        return Err(needed(&format!("xcrun failed: {}", output.status)));
    }
    match String::from_utf8_lossy(&output.stdout).trim() {
        "" => Err(needed("xcrun printed no build number of the SDK")),
        build => Ok(build.to_string()),
    }
}

/// Whether xtask was started through the link of `link_cc`.
pub(crate) fn is_cc_wrapper(name: &OsStr) -> bool {
    Path::new(name).file_name() == Some(OsStr::new(CC_NAME))
}

/// Runs as the C compiler of a build script: `args` are the arguments of the compiler.
pub(crate) fn cc_wrapper(args: &[OsString]) -> ExitCode {
    let var = |name: &str| std::env::var_os(name);
    let reason = match cc_command(var(ZIG_VAR), var(CC_TARGET_VAR), args) {
        // zig takes the place of this process, so its exit code is the one of the wrapper.
        Ok((zig, args)) => {
            let err = Command::new(&zig).args(args).exec();
            format!("cannot start {}: {err}", Path::new(&zig).display())
        }
        Err(reason) => reason,
    };
    eprintln!("xtask: {reason}");
    ExitCode::from(1)
}

/// The zig and the arguments that the C compiler wrapper runs. zig cannot read the `--target=` of
/// the crate `cc`, so the wrapper replaces it with `-target` in the form of zig. The target comes
/// from xtask and never from the arguments.
fn cc_command(
    zig: Option<OsString>,
    triple: Option<OsString>,
    args: &[OsString],
) -> Result<(OsString, Vec<OsString>), String> {
    let zig = zig
        .filter(|zig| !zig.is_empty())
        .ok_or_else(|| format!("the C compiler wrapper needs {ZIG_VAR}"))?;
    let target = triple
        .as_deref()
        .and_then(OsStr::to_str)
        .and_then(CliTarget::from_triple)
        .ok_or_else(|| format!("the C compiler wrapper needs a known target in {CC_TARGET_VAR}"))?;
    let mut out: Vec<OsString> = ["cc", "-target", target.zig_target]
        .map(OsString::from)
        .to_vec();
    for arg in args {
        match arg.as_encoded_bytes().strip_prefix(b"--target=") {
            None => out.push(arg.clone()),
            Some(value) if value == target.cc_target.as_bytes() => {}
            Some(_) => {
                return Err(format!(
                    "the C compiler wrapper builds for {} and got {}",
                    target.triple,
                    arg.display()
                ));
            }
        }
    }
    Ok((zig, out))
}

/// The names of the caller's variables that the builds of the command line must not see, because
/// they could change the bytes. `cli-check` cannot find a missing name: both of its builds have
/// the same variables.
struct Removed(BTreeSet<String>);

impl Removed {
    /// The names on top of those of `is_removed`. docs/reproducible-builds.md and README.md of this
    /// crate describe the groups.
    const EXACT: [&str; 27] = [
        RELEASE_VAR,
        // Read by the build scripts of the libraries.
        "ICU4X_DATA_DIR",
        "LIBC_CI",
        "RING_PREGENERATE_ASM",
        "RUSTC_BOOTSTRAP",
        "RUSTC_STAGE",
        // Read by the crate cc.
        "CC_FORCE_DISABLE",
        "CC_KNOWN_WRAPPER_CUSTOM",
        "CC_SHELL_ESCAPED_FLAGS",
        "CRATE_CC_NO_DEFAULTS",
        "CROSS_COMPILE",
        // Read by clang, zig or xcrun.
        "CCC_OVERRIDE_OPTIONS",
        "CLANG_NO_DEFAULT_CONFIG",
        "COMPILER_PATH",
        "CPATH",
        "C_INCLUDE_PATH",
        "GCC_EXEC_PREFIX",
        "MACOSX_DEPLOYMENT_TARGET",
        "RC_DEBUG_OPTIONS",
        "RC_DEBUG_PREFIX_MAP",
        "SDKROOT",
        "SOURCE_DATE_EPOCH",
        "TOOLCHAINS",
        "ZIG_LIBC",
        "ZIG_LIB_DIR",
        // Set again by xtask.
        ZIG_VAR,
        CC_TARGET_VAR,
    ];

    /// The start of the only names with `CARGO_` that stay. cargo reads each of its settings from
    /// such a name, so a list of the ones that change the bytes would miss some. These choose the
    /// number of jobs, the network and the messages.
    const CARGO_KEPT: [&str; 4] = [
        "CARGO_BUILD_JOBS",
        "CARGO_HTTP_",
        "CARGO_NET_",
        "CARGO_TERM_",
    ];

    /// The names that the crate `cc` reads in several forms.
    const CC_FORMS: [&str; 7] = [
        "CC",
        "CFLAGS",
        "CPPFLAGS",
        "AR",
        "ARFLAGS",
        "RANLIB",
        "RANLIBFLAGS",
    ];

    fn new() -> Self {
        let mut names: BTreeSet<String> = Self::EXACT.map(String::from).into();
        for name in Self::CC_FORMS {
            names.insert(name.to_string());
            names.insert(format!("TARGET_{name}"));
            names.insert(format!("HOST_{name}"));
            for target in &TARGETS {
                names.insert(format!("{name}_{}", target.triple));
                names.insert(format!("{name}_{}", target.triple.replace('-', "_")));
            }
        }
        Self(names)
    }

    fn contains(&self, name: &OsStr) -> bool {
        name.to_str().is_some_and(|name| {
            is_removed(name)
                || (name.starts_with("CARGO_")
                    && !Self::CARGO_KEPT.iter().any(|kept| name.starts_with(kept)))
                || name.starts_with("RUST_LIBC_UNSTABLE_")
                || self.0.contains(name)
        })
    }
}

/// What decides the program and what cargo cannot see. cargo knows only the paths of its two
/// wrappers, not the code or the zig behind them, and it does not see another SDK of Apple.
struct Unseen<'a> {
    /// `SCHEME`, the version of the rustc wrapper.
    rustc_scheme: &'a str,
    /// `CLI_SCHEME`, the version of the C compiler wrapper.
    cc_scheme: &'a str,
    zig: &'a str,
    deployment_target: &'a str,
    /// The build number of the SDK, for a macOS target.
    sdk: Option<&'a str>,
}

/// The name of the build folder below `target/xtask/`: a hash of what cargo cannot see, so that a
/// change to any of it starts an empty folder.
fn build_dir_name(unseen: &Unseen) -> String {
    let text = format!(
        "rustc={}\ncc={}\nzig={}\nmacosx={}\nsdk={}\n",
        unseen.rustc_scheme,
        unseen.cc_scheme,
        unseen.zig,
        unseen.deployment_target,
        unseen.sdk.unwrap_or_default()
    );
    format!("cli-{}", &sha256_hex(text.as_bytes())[..16])
}

/// The value of `CARGO_ENCODED_RUSTFLAGS`. A Linux program has the flags of the helper. A macOS
/// program is linked by the linker of the Rust toolchain, so Apple's linker has no part in it.
fn rustflags(target: &CliTarget, paths: &Paths) -> OsString {
    if !target.is_macos() {
        return encoded_rustflags(&paths.workspace, &paths.cargo_home, &paths.linker_script);
    }
    // `-S` leaves out the debug entries. Without it, the linker mixes the path of the toolchain
    // folder into the LC_UUID of the program. cli-check cannot show that: both of its builds use
    // one toolchain folder.
    let mut flags: Vec<OsString> = [
        "-C",
        "linker=rust-lld",
        "-C",
        "linker-flavor=ld64.lld",
        "-C",
        "link-arg=-S",
    ]
    .map(OsString::from)
    .to_vec();
    flags.extend(remap_flags(&paths.workspace, &paths.cargo_home));
    join_flags(&flags)
}

/// One build of the command line, in this folder or in a copy of the source.
struct Build<'a> {
    base: &'a Base,
    zig: PathBuf,
    /// The build number of the SDK, for a macOS target.
    sdk: Option<String>,
    /// The link of `link_cc`.
    cc: PathBuf,
    target: &'static CliTarget,
    release: Option<String>,
    /// `cargo`, or the stand-in of a test.
    cargo: OsString,
}

impl Build<'_> {
    /// The build folder of one source folder.
    fn build_dir(&self, folder: &Path) -> PathBuf {
        xtask_dir(folder).join(build_dir_name(&Unseen {
            rustc_scheme: SCHEME,
            cc_scheme: CLI_SCHEME,
            zig: ZIG_VERSION,
            deployment_target: DEPLOYMENT_TARGET,
            sdk: self.sdk.as_deref(),
        }))
    }

    /// The environment of the child `cargo`: the one of the helper, without the further variables
    /// of `Removed`, and with the settings of the command line.
    fn env(&self, folder: &Path, linker_script: PathBuf) -> ChildEnv {
        let paths = Paths {
            workspace: folder.to_path_buf(),
            cargo_home: self.base.cargo_home.clone(),
            linker_script,
        };
        let base = self.base;
        let mut env = child_env(&base.vars, &paths, &base.xtask, &base.channel);
        let removed = Removed::new();
        env.remove = base
            .vars
            .iter()
            .map(|(name, _)| name)
            .filter(|name| removed.contains(name))
            .cloned()
            .collect();
        let mut set = |name: &str, value: OsString| {
            env.set.retain(|(k, _)| k != name);
            env.set.push((OsString::from(name), value));
        };
        set("CARGO_ENCODED_RUSTFLAGS", rustflags(self.target, &paths));
        // The caller's wrapper, such as sccache, could give the second build the output of the
        // first, and a comparison would prove nothing. The caches of zig are apart for the same
        // reason.
        set(WRAPPER_VAR, OsString::new());
        let cache = self.build_dir(folder).join("zig-cache");
        set("ZIG_GLOBAL_CACHE_DIR", cache.clone().into_os_string());
        set("ZIG_LOCAL_CACHE_DIR", cache.into_os_string());
        let cc = format!("CC_{}", self.target.triple.replace('-', "_"));
        set(&cc, self.cc.clone().into_os_string());
        set(ZIG_VAR, self.zig.clone().into_os_string());
        set(CC_TARGET_VAR, OsString::from(self.target.triple));
        if self.target.is_macos() {
            set("MACOSX_DEPLOYMENT_TARGET", DEPLOYMENT_TARGET.into());
        }
        if let Some(release) = &self.release {
            set(RELEASE_VAR, OsString::from(release));
        }
        env
    }

    fn cargo_args(&self, folder: &Path) -> Vec<OsString> {
        let mut args = [
            "build",
            "--locked",
            "-p",
            "cli",
            "--bin",
            "seawall",
            "--profile",
            "cli",
            "--target",
            self.target.triple,
            "--target-dir",
        ]
        .map(OsString::from)
        .to_vec();
        args.push(self.build_dir(folder).into_os_string());
        args
    }

    /// Builds the program in a source folder. Returns its path and its bytes.
    fn build_in(&self, folder: &Path) -> Result<(PathBuf, Vec<u8>), Failure> {
        let linker_script = write_linker_script(&xtask_dir(folder), &self.base.script)?;
        let env = self.env(folder, linker_script);
        run_cargo(&self.cargo, folder, &env, &self.cargo_args(folder), None)?;
        let program = self
            .build_dir(folder)
            .join(self.target.triple)
            .join("cli")
            .join("seawall");
        let bytes = fs::read(&program)
            .map_err(|err| fail(format!("cannot read {}: {err}", program.display())))?;
        if !self.target.is_macos() {
            check_static(&bytes)
                .map_err(|reason| fail(format!("{}: {reason}", program.display())))?;
        }
        Ok((program, bytes))
    }

    /// Builds the program in this folder, copies it to `target/seawall/` and returns its hash.
    fn build_and_copy(&self) -> Result<String, Failure> {
        let workspace = &self.base.workspace;
        let (program, bytes) = self.build_in(workspace)?;
        let out_dir = workspace.join("target").join("seawall");
        create_dir(&out_dir)?;
        let copy = out_dir.join(self.target.file_name());
        // The bytes go to another name first, so the copy is never half a program.
        let new = xtask_dir(workspace).join(format!("{}.new", self.target.file_name()));
        let cannot = |err: std::io::Error| fail(format!("cannot write {}: {err}", copy.display()));
        remove_if_there(&new)
            .and_then(|()| write_new(&new, &bytes))
            .map_err(cannot)?;
        copy_mode(&program, &new)?;
        fs::rename(&new, &copy).map_err(cannot)?;
        Ok(sha256_hex(&bytes))
    }

    /// Builds the program in this folder and in a copy of the source, and returns its hash when
    /// both are equal, name no path of this machine and print the release name.
    fn check(&self, lib_dir: &Path) -> Result<String, Failure> {
        let base = self.base;
        let files = list_source(&base.workspace, &base.vars, LIMIT)?;
        let copy = copy_source(&base.workspace, Path::new(COPY_DIR), &files)?;
        let (program_a, a) = self.build_in(&base.workspace)?;
        let (program_b, b) = self.build_in(&copy)?;
        if let Some(reason) = difference(&program_a, &a, &program_b, &b) {
            return Err(fail(reason));
        }
        // The two are equal, so one search covers both.
        let paths = machine_paths(base, &copy, lib_dir);
        if let Some(path) = find_path(&a, &paths) {
            return Err(fail(format!(
                "{} holds a path of this machine: {path}",
                program_a.display()
            )));
        }
        if self.target.runs_here() {
            check_version(&program_a, self.release.as_deref())?;
        }
        Ok(sha256_hex(&a))
    }
}

/// The folders of this machine that a program must not name, each as bytes with a trailing `/`,
/// so that a longer name with the same start does not count. A folder behind a symbolic link is
/// searched under both names. The two names of `REMAP_NAMES` are left out: every program holds them,
/// so they show nothing about a cargo home at `/cargo` or a clone at `/seawall`.
fn machine_paths(base: &Base, copy: &Path, lib_dir: &Path) -> BTreeSet<Vec<u8>> {
    let home = value_of(&base.vars, "HOME").map(PathBuf::from);
    let rustup_home = value_of(&base.vars, "RUSTUP_HOME")
        .map(|dir| base.cwd.join(dir))
        .or_else(|| home.as_ref().map(|home| home.join(".rustup")));
    // Seawall names /root/ itself.
    let home = home.filter(|home| {
        let parts = home.components();
        parts.filter(|c| matches!(c, Component::Normal(_))).count() >= 2
    });
    let folders = [
        Some(base.workspace.clone()),
        Some(copy.to_path_buf()),
        Some(base.cargo_home.clone()),
        rustup_home,
        Some(lib_dir.to_path_buf()),
        home,
    ];
    let mut out = BTreeSet::new();
    for folder in folders.into_iter().flatten() {
        let real = fs::canonicalize(&folder).ok();
        for path in [Some(folder), real].into_iter().flatten() {
            let mut bytes = path.into_os_string().into_encoded_bytes();
            while bytes.last() == Some(&b'/') {
                bytes.pop();
            }
            if bytes.first() == Some(&b'/') {
                bytes.push(b'/');
                out.insert(bytes);
            }
        }
    }
    for name in REMAP_NAMES {
        out.remove(format!("{name}/").as_bytes());
    }
    out
}

/// The first of the paths that the bytes hold, if any. Each path starts with `/`.
fn find_path(bytes: &[u8], paths: &BTreeSet<Vec<u8>>) -> Option<String> {
    bytes
        .iter()
        .enumerate()
        .filter(|(_, b)| **b == b'/')
        .find_map(|(i, _)| paths.iter().find(|path| bytes[i..].starts_with(path)))
        .map(|path| String::from_utf8_lossy(path).into_owned())
}

/// Runs the program with `--version` and checks the release name that it prints.
fn check_version(program: &Path, release: Option<&str>) -> Result<(), Failure> {
    let name = format!("{} --version", program.display());
    let output = Command::new(program)
        .arg("--version")
        .output()
        .map_err(|err| fail(format!("cannot start {name}: {err}")))?;
    let text = String::from_utf8_lossy(&output.stdout);
    let want = release.unwrap_or("not a release build");
    let version = text
        .strip_prefix("seawall ")
        .and_then(|rest| rest.strip_suffix(&format!(" {want}\n")));
    if output.status.success() && version.is_some_and(|v| !v.is_empty() && !v.contains(' ')) {
        return Ok(());
    }
    Err(fail(format!(
        "{name} gave {} and {text:?}, not seawall <version> {want}",
        output.status
    )))
}

/// Refuses a Linux program that needs a program interpreter or a shared library, read from its ELF
/// program headers.
fn check_static(bytes: &[u8]) -> Result<(), String> {
    const PT_DYNAMIC: u64 = 2;
    const PT_INTERP: u64 = 3;
    const DT_NULL: u64 = 0;
    const DT_NEEDED: u64 = 1;
    // A little-endian number of `len` bytes at an offset of the file.
    let read = |at: u64, len: u64| -> Result<u64, String> {
        let cut = || "the ELF headers point past the end of the file".to_string();
        let start = usize::try_from(at).map_err(|_| cut())?;
        let end = usize::try_from(at.checked_add(len).ok_or_else(cut)?).map_err(|_| cut())?;
        let field = bytes.get(start..end).ok_or_else(cut)?;
        Ok(field.iter().rev().fold(0, |n, b| n << 8 | u64::from(*b)))
    };
    let add = |a: u64, b: u64| {
        a.checked_add(b)
            .ok_or_else(|| "an ELF offset is too large".to_string())
    };
    // The magic number, 64 bits, little-endian.
    if !bytes.starts_with(b"\x7fELF\x02\x01") {
        return Err("not a 64-bit little-endian ELF file".to_string());
    }
    let (table, entry_size, count) = (read(0x20, 8)?, read(0x36, 2)?, read(0x38, 2)?);
    if count == 0 || entry_size < 56 {
        return Err("the ELF file has no program headers".to_string());
    }
    for i in 0..count {
        let header = add(table, i * entry_size)?;
        let kind = read(header, 4)?;
        if kind == PT_INTERP {
            return Err("the program needs a program interpreter, so it is not static".to_string());
        }
        if kind != PT_DYNAMIC {
            continue;
        }
        let (start, size) = (read(add(header, 8)?, 8)?, read(add(header, 32)?, 8)?);
        for j in 0..size / 16 {
            match read(add(start, j * 16)?, 8)? {
                DT_NULL => break,
                DT_NEEDED => {
                    return Err("the program needs a shared library, so it is not static".into());
                }
                _ => {}
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::TempDir;
    use crate::script::write_script;

    const X: &str = "x86_64-unknown-linux-musl";
    const M: &str = "aarch64-apple-darwin";

    fn os(text: &str) -> OsString {
        OsString::from(text)
    }

    fn vars(list: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        list.iter().map(|(k, v)| (os(k), os(v))).collect()
    }

    fn target(triple: &str) -> &'static CliTarget {
        CliTarget::from_triple(triple).unwrap()
    }

    fn base(workspace: &Path, vars: Vec<(OsString, OsString)>) -> Base {
        Base {
            vars,
            cwd: workspace.to_path_buf(),
            workspace: workspace.to_path_buf(),
            cargo_home: PathBuf::from("/c h/.cargo"),
            channel: "1.100.1".to_string(),
            script: b"SECTIONS {}".to_vec(),
            xtask: PathBuf::from("/x/xtask"),
        }
    }

    fn build<'a>(base: &'a Base, triple: &str, release: Option<&str>) -> Build<'a> {
        Build {
            base,
            zig: PathBuf::from("/z/zig"),
            sdk: target(triple).is_macos().then(|| "26C57".to_string()),
            cc: PathBuf::from("/w s/target/xtask/xtask-cc"),
            target: target(triple),
            release: release.map(String::from),
            cargo: os("cargo"),
        }
    }

    fn set_value(env: &ChildEnv, name: &str) -> Option<String> {
        let mut found = env.set.iter().filter(|(k, _)| k == name);
        let value = found.next().map(|(_, v)| v.to_str().unwrap().to_string());
        assert_eq!(found.next(), None, "{name} set twice");
        value
    }

    #[test]
    fn gives_the_flags_of_each_target() {
        let paths = Paths {
            workspace: PathBuf::from("/w s"),
            cargo_home: PathBuf::from("/c h"),
            linker_script: PathBuf::from("/w s/t.ld"),
        };
        for linux in &TARGETS[..2] {
            assert_eq!(
                rustflags(linux, &paths),
                encoded_rustflags(Path::new("/w s"), Path::new("/c h"), Path::new("/w s/t.ld"))
            );
        }
        for macos in &TARGETS[2..] {
            let flags = rustflags(macos, &paths);
            let parts: Vec<&str> = flags.to_str().unwrap().split('\u{1f}').collect();
            assert_eq!(
                parts,
                [
                    "-C",
                    "linker=rust-lld",
                    "-C",
                    "linker-flavor=ld64.lld",
                    "-C",
                    "link-arg=-S",
                    "--remap-path-prefix=/w s=/seawall",
                    "--remap-path-prefix=/c h=/cargo",
                ]
            );
        }
    }

    #[test]
    fn removes_every_variable_that_changes_the_bytes() {
        let mut names: Vec<String> = [
            // The list of the helper, and the settings of the profile.
            "RUSTFLAGS",
            "CARGO_TARGET_DIR",
            "RUSTC_WRAPPER",
            "CARGO_BUILD_INCREMENTAL",
            "CARGO_INCREMENTAL",
            "CARGO_PROFILE_CLI_OPT_LEVEL",
            "CARGO_PROFILE_RELEASE_LTO",
            "SEAWALL_RELEASE_TAG",
            // Settings of cargo that no list names, a future one among them.
            "CARGO_BUILD_BUILD_DIR",
            "CARGO_REGISTRIES_CRATES_IO_PROTOCOL",
            "CARGO_SOME_NEW_SETTING",
            // The build scripts of the libraries.
            "ICU4X_DATA_DIR",
            "LIBC_CI",
            "RING_PREGENERATE_ASM",
            "RUSTC_BOOTSTRAP",
            "RUSTC_STAGE",
            "RUST_LIBC_UNSTABLE_MUSL_V1_2_3",
            // The crate cc.
            "CARGO_TRIM_PATHS_REMAP",
            "CARGO_TRIM_PATHS_SCOPE",
            "CC_FORCE_DISABLE",
            "CC_KNOWN_WRAPPER_CUSTOM",
            "CC_SHELL_ESCAPED_FLAGS",
            "CRATE_CC_NO_DEFAULTS",
            "CROSS_COMPILE",
            // clang, zig and xcrun.
            "CCC_OVERRIDE_OPTIONS",
            "CLANG_NO_DEFAULT_CONFIG",
            "COMPILER_PATH",
            "CPATH",
            "C_INCLUDE_PATH",
            "GCC_EXEC_PREFIX",
            "MACOSX_DEPLOYMENT_TARGET",
            "RC_DEBUG_OPTIONS",
            "RC_DEBUG_PREFIX_MAP",
            "SDKROOT",
            "SOURCE_DATE_EPOCH",
            "TOOLCHAINS",
            "ZIG_LIBC",
            "ZIG_LIB_DIR",
            "XTASK_ZIG",
            "XTASK_CC_TARGET",
        ]
        .map(String::from)
        .to_vec();
        // Every form in which the crate cc reads its seven names, for each target.
        for name in [
            "CC",
            "CFLAGS",
            "CPPFLAGS",
            "AR",
            "ARFLAGS",
            "RANLIB",
            "RANLIBFLAGS",
        ] {
            for form in [
                "",
                "TARGET_",
                "HOST_",
                "_x86_64-unknown-linux-musl",
                "_x86_64_unknown_linux_musl",
                "_aarch64-unknown-linux-musl",
                "_aarch64_unknown_linux_musl",
                "_aarch64-apple-darwin",
                "_aarch64_apple_darwin",
                "_x86_64-apple-darwin",
                "_x86_64_apple_darwin",
            ] {
                names.push(if form.starts_with('_') {
                    format!("{name}{form}")
                } else {
                    format!("{form}{name}")
                });
            }
        }
        let kept = [
            "HOME",
            "PATH",
            "RUSTUP_HOME",
            "DEVELOPER_DIR",
            "SEAWALL_ZIG",
            "CC_ENABLE_DEBUG_OUTPUT",
            "CXXFLAGS",
            "CARGO_BUILD_JOBS",
            "CARGO_HTTP_PROXY",
            "CARGO_NET_OFFLINE",
            "CARGO_TERM_COLOR",
        ];
        let mut caller: Vec<(OsString, OsString)> =
            names.iter().map(|name| (os(name), os("caller"))).collect();
        caller.extend(kept.iter().map(|name| (os(name), os("caller"))));
        let base = base(Path::new("/w s"), caller);

        for t in &TARGETS {
            let env = build(&base, t.triple, None).env(Path::new("/f"), "/f/t.ld".into());
            let expected: Vec<OsString> = names.iter().map(|name| os(name)).collect();
            assert_eq!(env.remove, expected);
            // No value of the caller comes back, and one form of CC is set.
            assert!(env.set.iter().all(|(_, v)| v != "caller"));
            let cc = format!("CC_{}", t.triple.replace('-', "_"));
            let set: Vec<&str> = env
                .set
                .iter()
                .map(|(k, _)| k.to_str().unwrap())
                .filter(|k| k.starts_with("CC") || k.contains("FLAGS"))
                .collect();
            assert_eq!(set, ["CARGO_ENCODED_RUSTFLAGS", &cc]);
            assert_eq!(set_value(&env, "SEAWALL_RELEASE_TAG"), None);
        }
    }

    #[test]
    fn sets_the_variables_of_a_build() {
        let caller = vars(&[
            ("RUSTC_WRAPPER", "sccache"),
            ("XTASK_ZIG", "/other/zig"),
            ("XTASK_CC_TARGET", "other"),
            ("SEAWALL_RELEASE_TAG", "v9.9.9"),
            ("ZIG_GLOBAL_CACHE_DIR", "/shared"),
            ("CARGO_INCREMENTAL", "1"),
        ]);
        let base = base(Path::new("/w s"), caller);
        let linux = build(&base, X, Some("v1.2.3"));
        let env = linux.env(Path::new("/copy"), "/copy/t.ld".into());
        let get = |name: &str| set_value(&env, name).unwrap();
        assert_eq!(get("RUSTC_WRAPPER"), "/x/xtask");
        assert_eq!(get("XTASK_INNER_RUSTC_WRAPPER"), "");
        assert_eq!(get("XTASK_TOOLCHAIN"), "1.100.1");
        assert_eq!(get("CARGO_HOME"), "/c h/.cargo");
        assert_eq!(get("CARGO_INCREMENTAL"), "0");
        assert_eq!(get("SEAWALL_RELEASE_TAG"), "v1.2.3");
        assert_eq!(get("XTASK_ZIG"), "/z/zig");
        assert_eq!(get("XTASK_CC_TARGET"), X);
        assert_eq!(
            get("CC_x86_64_unknown_linux_musl"),
            "/w s/target/xtask/xtask-cc"
        );
        assert!(get("CARGO_ENCODED_RUSTFLAGS").contains("--remap-path-prefix=/copy=/seawall"));
        assert_eq!(set_value(&env, "MACOSX_DEPLOYMENT_TARGET"), None);
        // The caches of zig are below the build folder of the source folder that is built.
        let cache = linux.build_dir(Path::new("/copy")).join("zig-cache");
        assert!(cache.starts_with("/copy/target/xtask"));
        assert_eq!(get("ZIG_GLOBAL_CACHE_DIR"), cache.to_str().unwrap());
        assert_eq!(get("ZIG_LOCAL_CACHE_DIR"), cache.to_str().unwrap());

        let env = build(&base, M, None).env(Path::new("/copy"), "/copy/t.ld".into());
        assert_eq!(
            set_value(&env, "MACOSX_DEPLOYMENT_TARGET").as_deref(),
            Some("11.0")
        );
        assert_eq!(set_value(&env, "SEAWALL_RELEASE_TAG"), None);
        assert!(set_value(&env, "CC_aarch64_apple_darwin").is_some());
    }

    #[test]
    fn names_the_build_folder_by_what_decides_the_objects() {
        // The version of each wrapper, zig, the deployment target and the SDK, one changed at a
        // time. The two versions of the wrappers are not mixed up.
        let names: BTreeSet<String> = [
            ("2", "1", "0.17.1", "11.0", Some("26C57")),
            ("3", "1", "0.17.1", "11.0", Some("26C57")),
            ("2", "2", "0.17.1", "11.0", Some("26C57")),
            ("1", "2", "0.17.1", "11.0", Some("26C57")),
            ("2", "1", "0.17.2", "11.0", Some("26C57")),
            ("2", "1", "0.17.1", "12.0", Some("26C57")),
            ("2", "1", "0.17.1", "11.0", Some("26B118")),
            ("2", "1", "0.17.1", "11.0", None),
        ]
        .map(|(rustc_scheme, cc_scheme, zig, deployment_target, sdk)| {
            build_dir_name(&Unseen {
                rustc_scheme,
                cc_scheme,
                zig,
                deployment_target,
                sdk,
            })
        })
        .into();
        assert_eq!(names.len(), 8);
        assert!(names.iter().all(|name| name.len() == "cli-".len() + 16));
        // The folder of a build follows its SDK, and stays the same for the same one.
        let base = base(Path::new("/w"), Vec::new());
        let dir = |sdk: &str| {
            let mut build = build(&base, M, None);
            build.sdk = Some(sdk.to_string());
            build.build_dir(Path::new("/w"))
        };
        assert_eq!(dir("26C57"), dir("26C57"));
        assert_ne!(dir("26C57"), dir("26B118"));
        // The zig target of macOS holds the deployment target too.
        for t in &TARGETS[2..] {
            assert!(
                t.zig_target
                    .ends_with(&format!("-macos.{DEPLOYMENT_TARGET}"))
            );
        }
    }

    #[test]
    fn gives_zig_its_own_form_of_the_target() {
        let command = |triple: &str, words: &[&str]| {
            let args: Vec<OsString> = words.iter().map(|w| os(w)).collect();
            cc_command(Some(os("/z/zig")), Some(os(triple)), &args)
        };
        for (triple, cc, zig) in [
            (X, "--target=x86_64-unknown-linux-musl", "x86_64-linux-musl"),
            (
                "aarch64-unknown-linux-musl",
                "--target=aarch64-unknown-linux-musl",
                "aarch64-linux-musl",
            ),
            (M, "--target=arm64-apple-macosx", "aarch64-macos.11.0"),
            (
                "x86_64-apple-darwin",
                "--target=x86_64-apple-macosx",
                "x86_64-macos.11.0",
            ),
        ] {
            let want = ["cc", "-target", zig, "-O3", "-c", "a b.c", "-o", "a.o"];
            let want = Ok((os("/z/zig"), want.map(OsString::from).to_vec()));
            let with = ["-O3", cc, "-c", "a b.c", "-o", "a.o"];
            assert_eq!(command(triple, &with), want);
            let without = ["-O3", "-c", "a b.c", "-o", "a.o"];
            assert_eq!(command(triple, &without), want);
        }
        assert_eq!(
            command(X, &["--target=aarch64-unknown-linux-musl"]),
            Err(format!(
                "the C compiler wrapper builds for {X} and got --target=aarch64-unknown-linux-musl"
            ))
        );
        assert!(command(X, &["--target=riscv64"]).is_err());
        assert!(command(X, &["--target="]).is_err());
        assert_eq!(
            command("riscv64", &[]),
            Err("the C compiler wrapper needs a known target in XTASK_CC_TARGET".to_string())
        );
        assert!(cc_command(Some(os("/z")), None, &[]).is_err());
        for zig in [None, Some(os(""))] {
            assert_eq!(
                cc_command(zig, Some(os(X)), &[]),
                Err("the C compiler wrapper needs XTASK_ZIG".to_string())
            );
        }
        assert!(is_cc_wrapper(OsStr::new("/w s/target/xtask/xtask-cc")));
        assert!(!is_cc_wrapper(OsStr::new("/w/target/debug/xtask")));
    }

    #[test]
    fn makes_the_link_of_the_c_compiler() {
        let tmp = TempDir::new();
        let dir = tmp.0.join("target/xtask");
        for xtask in ["/old/xtask", "/x/xtask", "/x/xtask"] {
            // A left-over of a run that was cut short.
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("xtask-cc.new"), "x").unwrap();
            let link = link_cc(&dir, Path::new(xtask)).unwrap();
            assert_eq!(link, dir.join("xtask-cc"));
            assert_eq!(fs::read_link(&link).unwrap(), Path::new(xtask));
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        }
        fs::remove_dir_all(&dir).unwrap();
        fs::write(&dir, "x").unwrap();
        let err = link_cc(&dir, Path::new("/x/xtask")).unwrap_err();
        assert_eq!(err.code, 1);
        let start = format!("cannot create {}: ", dir.display());
        assert!(err.reason.starts_with(&start), "{}", err.reason);
    }

    /// A stand-in for zig or xcrun that runs a line of shell.
    fn stub(dir: &Path, line: &str) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let path = dir.join("zig");
        write_script(&path, &format!("#!/bin/sh\n{line}\n"));
        path
    }

    /// A stand-in for a whole zig, which names itself in `zig env`.
    fn zig_stub(dir: &Path, version: &str) -> PathBuf {
        let env = format!(
            ".zig_exe = \"{}\",\n.lib_dir = \"/z/lib\",",
            dir.join("zig").display()
        );
        stub(
            dir,
            &format!("[ \"$1\" = env ] && cat <<'E' && exit\n{env}\nE\necho {version}"),
        )
    }

    #[test]
    fn accepts_one_version_of_zig() {
        let tmp = TempDir::new();
        let check = |line: &str| check_zig(&stub(&tmp.0, line), &[], LIMIT);
        assert_eq!(check(r#"[ "$1" = version ] && echo 0.17.1"#), Ok(()));
        for (line, part) in [
            ("echo 0.16.0", "is zig \"0.16.0\""),
            ("echo 0.17.10", "is zig \"0.17.10\""),
            ("exit 0", "printed no version"),
            ("echo 0.17.1; exit 3", "failed: exit status: 3"),
        ] {
            let reason = check(line).unwrap_err();
            for part in [part, "install zig 0.17.1", "SEAWALL_ZIG"] {
                assert!(reason.contains(part), "{reason}");
            }
        }
        let reason = check_zig(&tmp.0.join("missing"), &[], LIMIT).unwrap_err();
        assert!(reason.starts_with("cannot start "), "{reason}");
        assert!(reason.contains("install zig 0.17.1"), "{reason}");
        // A variable that changes zig does not reach it.
        let caller: Vec<_> = std::env::vars_os()
            .chain(vars(&[("ZIG_LIB_DIR", "/x")]))
            .collect();
        let cmd = tool_command(Path::new("zig"), &caller);
        assert!(
            cmd.get_envs()
                .any(|(k, v)| k == "ZIG_LIB_DIR" && v.is_none())
        );
        assert!(cmd.get_envs().all(|(k, _)| k != "PATH"));
    }

    #[test]
    fn finds_zig_with_an_absolute_path() {
        let tmp = TempDir::new();
        let cwd = tmp.0.as_path();
        stub(&cwd.join("bin"), "exit 0");
        stub(&cwd.join("later"), "exit 0");
        // A folder and a file that is no program are no zig.
        fs::create_dir_all(cwd.join("folder/zig")).unwrap();
        fs::create_dir_all(cwd.join("plain")).unwrap();
        fs::write(cwd.join("plain/zig"), "x").unwrap();
        let find = |list: &[(&str, &str)]| find_zig(&vars(list), cwd);
        let path = "missing:folder:plain:bin:later";
        assert_eq!(find(&[("PATH", path)]), Ok(cwd.join("bin/zig")));
        let named = [("PATH", path), ("SEAWALL_ZIG", "other/zig")];
        assert_eq!(find(&named), Ok(cwd.join("other/zig")));
        let absolute = [("PATH", path), ("SEAWALL_ZIG", "/z/zig")];
        assert_eq!(find(&absolute), Ok(PathBuf::from("/z/zig")));
        let empty = [("PATH", path), ("SEAWALL_ZIG", "")];
        assert_eq!(find(&empty), Ok(cwd.join("bin/zig")));
        for none in [&[("PATH", "missing")][..], &[]] {
            assert_eq!(
                find(none),
                Err(
                    "there is no zig on PATH: install zig 0.17.1, or set SEAWALL_ZIG to its path"
                        .to_string()
                )
            );
        }
    }

    #[test]
    fn stops_a_zig_that_hangs_before_it_takes_the_lock() {
        let tmp = TempDir::new();
        let env = format!(
            "[ \"$1\" = env ] && echo '.zig_exe = \"{}\",' && exit",
            tmp.0.join("zig").display()
        );
        // One program that does not end, one whose child holds its output open, and one that
        // answers `zig env` only.
        for (line, part) in [
            ("exec sleep 20", "env did not end"),
            ("sleep 20 &\necho 0.17.1", "env did not end"),
            (&format!("{env}\nexec sleep 20"), "version did not end"),
        ] {
            let zig = stub(&tmp.0, line);
            let base = base(&tmp.0, vars(&[("SEAWALL_ZIG", zig.to_str().unwrap())]));
            let begun = Instant::now();
            let err = start(&base, target(X), true, Duration::from_millis(500)).unwrap_err();
            assert!(begun.elapsed() < Duration::from_secs(10));
            assert_eq!(err.code, 1);
            let part = format!("{part} within 0.5 seconds");
            assert!(err.reason.contains(&part), "{}", err.reason);
            assert!(!tmp.0.join("target").exists());
        }
        // The lock is free, and a good zig takes it.
        let zig = zig_stub(&tmp.0, "0.17.1");
        let base = base(&tmp.0, vars(&[("SEAWALL_ZIG", zig.to_str().unwrap())]));
        let run = start(&base, target(X), true, LIMIT).unwrap();
        assert_eq!(run.zig, zig);
        assert_eq!(run.lib_dir.as_deref(), Some(Path::new("/z/lib")));
        assert_eq!(run.sdk, None);
        drop(run);
        let run = start(&base, target(X), false, LIMIT).unwrap();
        assert_eq!(run.lib_dir, None);
    }

    #[test]
    fn compiles_with_the_zig_that_it_checked() {
        let tmp = TempDir::new();
        let good = zig_stub(&tmp.0.join("good"), "0.17.1");
        let other = zig_stub(&tmp.0.join("other"), "0.16.0");
        // The shim of a version manager: it starts one zig in the clone and another elsewhere.
        let clone = tmp.0.join("clone");
        fs::create_dir(&clone).unwrap();
        fs::write(clone.join(".tool-versions"), "").unwrap();
        let shim = |here: &Path, elsewhere: &Path| {
            let line = format!(
                "[ -e .tool-versions ] && exec '{}' \"$@\"\nexec '{}' \"$@\"",
                here.display(),
                elsewhere.display()
            );
            stub(&tmp.0.join("shims"), &line)
        };
        let run = |zig: PathBuf| {
            let base = base(&clone, vars(&[("SEAWALL_ZIG", zig.to_str().unwrap())]));
            start(&base, target(X), true, LIMIT)
        };
        // The build scripts run in other folders, so they get the program and not the shim.
        let begun = run(shim(&good, &other)).unwrap();
        assert_eq!(begun.zig, good);
        assert_eq!(begun.lib_dir.as_deref(), Some(Path::new("/z/lib")));
        drop(begun);
        let err = run(shim(&other, &good)).unwrap_err();
        let part = format!("{} is zig \"0.16.0\"", other.display());
        assert!(err.reason.contains(&part), "{}", err.reason);
        // A program that names no zig is refused, with the way out.
        let err = run(stub(&tmp.0.join("shims"), "echo 0.17.1")).unwrap_err();
        for part in ["gave no absolute zig_exe", "install zig 0.17.1"] {
            assert!(err.reason.contains(part), "{}", err.reason);
        }
        // A zig that names a shim again: the version of the caller's folder does not count.
        let again = stub(
            &tmp.0.join("again"),
            &format!(
                "[ \"$1\" = env ] && echo '.zig_exe = \"{}\",' && exit\n[ -e .tool-versions ] && echo 0.17.1 || echo 0.16.0",
                tmp.0.join("again/zig").display()
            ),
        );
        let err = run(again).unwrap_err();
        assert!(err.reason.contains("is zig \"0.16.0\""), "{}", err.reason);
    }

    #[test]
    fn asks_xcrun_for_the_build_of_the_sdk() {
        let tmp = TempDir::new();
        let ask = |line: &str, limit: Duration| sdk_build(&stub(&tmp.0, line), &[], limit);
        assert_eq!(
            ask(
                r#"[ "$*" = "--sdk macosx --show-sdk-build-version" ] && echo 26C57"#,
                LIMIT
            ),
            Ok("26C57".to_string())
        );
        for (line, limit, part) in [
            ("exit 0", LIMIT, "printed no build number"),
            ("echo 26C57; exit 1", LIMIT, "failed: exit status: 1"),
            (
                "exec sleep 20",
                Duration::from_millis(500),
                "did not end within 0.5 seconds",
            ),
        ] {
            let reason = ask(line, limit).unwrap_err();
            for part in [part, "needs Xcode or the Command Line Tools"] {
                assert!(reason.contains(part), "{reason}");
            }
        }
        let reason = sdk_build(&tmp.0.join("missing"), &[], LIMIT).unwrap_err();
        assert!(reason.starts_with("cannot start xcrun: "), "{reason}");
    }

    #[test]
    fn reads_the_output_of_a_program_whole() {
        let mut cmd = Command::new("sh");
        cmd.args([
            "-c",
            "i=0; while [ $i -lt 9000 ]; do echo 0123456789abcdef; echo e >&2; i=$((i+1)); done; exit 4",
        ]);
        let output = run_limited(cmd, "sh", LIMIT).unwrap();
        assert_eq!(output.status.code(), Some(4));
        assert_eq!(output.stdout.len(), 9000 * 17);
        assert_eq!(output.stderr.len(), 9000 * 2);
    }

    #[test]
    fn asks_zig_for_its_library_folder() {
        let tmp = TempDir::new();
        let ask = |line: &str| zig_lib_dir(&stub(&tmp.0, line), &[], LIMIT);
        let text = ".{\n    .zig_exe = \"/z/bin/zig\",\n    .lib_dir = \"/z/lib zig\",\n}";
        assert_eq!(
            ask(&format!("[ \"$1\" = env ] && cat <<'E'\n{text}\nE")),
            Ok(PathBuf::from("/z/lib zig"))
        );
        // It runs in the root folder.
        assert_eq!(
            ask(r#"echo ".lib_dir = \"$(pwd)here\",""#),
            Ok(PathBuf::from("/here"))
        );
        for line in [
            r#"echo '.lib_dir = "lib/zig",'"#,
            r#"echo '.std_dir = "/z/lib/std",'"#,
            r#"printf '%s\n' '.lib_dir = "/z/l\x69b",'"#,
            r#"echo '.lib_dir = null,'"#,
            "exit 0",
        ] {
            let reason = ask(line).unwrap_err();
            assert!(reason.ends_with("gave no absolute lib_dir"), "{reason}");
        }
        let reason = ask(r#"echo '.lib_dir = "/z/lib",'; exit 1"#).unwrap_err();
        assert!(reason.ends_with("failed: exit status: 1"), "{reason}");
    }

    #[test]
    fn locks_the_builds_of_one_clone() {
        let tmp = TempDir::new();
        let first = lock(&tmp.0).unwrap();
        let second = File::options()
            .write(true)
            .open(tmp.0.join("cli.lock"))
            .unwrap();
        assert!(matches!(second.try_lock(), Err(TryLockError::WouldBlock)));
        // A second run waits, and goes on when the first ends.
        let (send, receive) = mpsc::channel();
        let dir = tmp.0.clone();
        let waiting = thread::spawn(move || send.send(lock(&dir).is_ok()).unwrap());
        assert!(receive.recv_timeout(Duration::from_millis(300)).is_err());
        drop(first);
        assert_eq!(receive.recv_timeout(LIMIT), Ok(true));
        waiting.join().unwrap();
        // The left-over file is no held lock. A process that another test starts has a copy of the
        // open file until its own exec, so the lock can take a moment to be free.
        let deadline = Instant::now() + LIMIT;
        while second.try_lock().is_err() {
            assert!(Instant::now() < deadline, "the lock is still held");
            thread::sleep(Duration::from_millis(5));
        }

        let other = TempDir::new();
        fs::create_dir(other.0.join("cli.lock")).unwrap();
        let err = lock(&other.0).unwrap_err();
        assert_eq!(err.code, 1);
        let start = format!("cannot lock {}: ", other.0.join("cli.lock").display());
        assert!(err.reason.starts_with(&start), "{}", err.reason);
    }

    /// A small ELF file: program headers of the given kinds, and one dynamic section.
    fn elf(kinds: &[u32], dynamic: &[u64]) -> Vec<u8> {
        let mut out = b"\x7fELF\x02\x01\x01".to_vec();
        out.resize(0x40, 0);
        out[0x20] = 0x40;
        out[0x36] = 56;
        out[0x38] = u8::try_from(kinds.len()).unwrap();
        let section = 0x40 + 56 * kinds.len() as u64;
        for kind in kinds {
            out.extend(kind.to_le_bytes());
            out.extend([0; 4]);
            out.extend(section.to_le_bytes());
            out.extend([0; 16]);
            out.extend((dynamic.len() as u64 * 16).to_le_bytes());
            out.extend([0; 16]);
        }
        for tag in dynamic {
            out.extend(tag.to_le_bytes());
            out.extend([0; 8]);
        }
        out
    }

    #[test]
    fn accepts_only_a_static_program() {
        assert_eq!(check_static(&elf(&[1, 1], &[])), Ok(()));
        // A static PIE has a dynamic section with no library. What follows its end does not count.
        assert_eq!(check_static(&elf(&[1, 2], &[5, 6, 0, 1])), Ok(()));
        let refused = |bytes: &[u8]| check_static(bytes).unwrap_err();
        assert!(refused(&elf(&[1, 3], &[])).contains("program interpreter"));
        assert!(refused(&elf(&[1, 2], &[5, 1, 0])).contains("shared library"));
        for bytes in [
            &b""[..],
            b"\x7fELF",
            b"\xcf\xfa\xed\xfe rest of a Mach-O file",
        ] {
            assert!(!refused(bytes).is_empty());
        }
        assert!(refused(b"#!/bin/sh\n").contains("not a 64-bit"));
        assert!(refused(&elf(&[], &[])).contains("no program headers"));
        // Every cut of a file is refused or accepted, and none ends in a panic.
        let whole = elf(&[1, 2], &[5, 6, 0]);
        for len in 0..whole.len() - 16 {
            assert!(check_static(&whole[..len]).is_err(), "{len}");
        }
        // Offsets past the end, near the end of the number range among them.
        for at in [0x20, 0x40 + 8, 0x40 + 32] {
            for value in [u64::MAX, u64::MAX - 8, 1 << 40] {
                let mut bytes = elf(&[2], &[5]);
                bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
                assert!(check_static(&bytes).is_err(), "{at} {value}");
            }
        }
    }

    #[test]
    fn finds_a_path_of_the_machine_anywhere() {
        let base = |home: &str| {
            let mut base = base(Path::new("/src/clone"), vars(&[("HOME", home)]));
            base.cargo_home = PathBuf::from("/opt/cargo/");
            base
        };
        let paths = machine_paths(
            &base("/home/me"),
            Path::new("/src/clone/copy"),
            Path::new("/z/lib"),
        );
        let list: Vec<&str> = paths
            .iter()
            .map(|p| std::str::from_utf8(p).unwrap())
            .collect();
        assert_eq!(
            list,
            [
                "/home/me/",
                "/home/me/.rustup/",
                "/opt/cargo/",
                "/src/clone/",
                "/src/clone/copy/",
                "/z/lib/",
            ]
        );
        for path in &list {
            let file = format!("{path}x");
            for text in [
                file.clone(),
                format!("a\0b/{file}\0c"),
                format!("a/b\0{path}"),
            ] {
                assert!(find_path(text.as_bytes(), &paths).is_some(), "{text:?}");
            }
        }
        for clean in ["", "/", "/home/me", "/home/mean/x", "/cargo/registry/src/"] {
            assert_eq!(find_path(clean.as_bytes(), &paths), None, "{clean:?}");
        }
        // Seawall names /root/ itself, and / is in every path.
        for home in ["/root", "/", ""] {
            let paths = machine_paths(&base(home), Path::new("/f"), Path::new("/z/lib"));
            assert_eq!(find_path(b"/root/.ssh/authorized_keys", &paths), None);
        }
        // RUSTUP_HOME wins over the folder in the home folder.
        let mut named = base("/home/me");
        named.vars.extend(vars(&[("RUSTUP_HOME", "/opt/rustup")]));
        let paths = machine_paths(&named, Path::new("/f"), Path::new("/z/lib"));
        assert!(paths.contains(b"/opt/rustup/".as_slice()));
        assert!(!paths.contains(b"/home/me/.rustup/".as_slice()));
        // A folder with the name that takes its place in every program is not searched.
        let kept = b"/cargo/registry/src/x /seawall/crates/cli/src/main.rs";
        for (workspace, cargo_home) in [("/seawall", "/cargo/"), ("/cargo", "/seawall")] {
            let mut same = base("/home/me");
            same.workspace = PathBuf::from(workspace);
            same.cargo_home = PathBuf::from(cargo_home);
            let copy = same.workspace.join(COPY_DIR);
            let paths = machine_paths(&same, &copy, Path::new("/z/lib"));
            assert_eq!(find_path(kept, &paths), None);
            for path in [copy.join("x"), "/home/me/x".into(), "/z/lib/x".into()] {
                let text = path.to_str().unwrap();
                assert!(find_path(text.as_bytes(), &paths).is_some(), "{text}");
            }
        }
        // A folder behind a link is searched under both names.
        let tmp = TempDir::new();
        let real = fs::canonicalize(&tmp.0).unwrap().join("real");
        fs::create_dir(&real).unwrap();
        let link = tmp.0.join("link");
        symlink(&real, &link).unwrap();
        let paths = machine_paths(&named, Path::new("/f"), &link);
        for path in [&real, &link] {
            assert!(paths.contains(format!("{}/", path.display()).as_bytes()));
        }
    }

    /// A stand-in for cargo that writes `program` where cargo does, after a line of shell. Its
    /// last argument is the target folder.
    fn stub_cargo(tmp: &Path, triple: &str, program: &[u8], line: &str) -> OsString {
        let source = tmp.join("program");
        fs::write(&source, program).unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
        let path = tmp.join("cargo");
        let text = format!(
            "#!/bin/sh\nfor dir; do :; done\nout=\"$dir/{triple}/cli\"\nmkdir -p \"$out\"\n\
             cp -p '{}' \"$out/seawall\"\n{line}\n",
            source.display()
        );
        write_script(&path, &text);
        path.into_os_string()
    }

    #[test]
    fn copies_a_built_program_and_keeps_the_old_one_after_a_failure() {
        let tmp = TempDir::new();
        let workspace = tmp.0.join("w s");
        let base = base(&workspace, Vec::new());
        let copy = workspace
            .join("target/seawall")
            .join(format!("seawall-{X}"));
        fs::create_dir_all(copy.parent().unwrap()).unwrap();
        fs::write(&copy, "old").unwrap();
        let program = elf(&[1], &[]);
        let run = |program: &[u8], line: &str| {
            let mut build = build(&base, X, None);
            build.cargo = stub_cargo(&tmp.0, X, program, line);
            build.build_and_copy()
        };
        let refused = |program: &[u8], line: &str, part: &str| {
            let err = run(program, line).unwrap_err();
            assert_eq!(err.code, 1);
            assert!(err.reason.contains(part), "{}", err.reason);
            assert_eq!(fs::read(&copy).unwrap(), b"old");
        };
        refused(&program, "exit 101", "cargo build failed: exit status: 101");
        refused(&program, "rm \"$out/seawall\"", "cannot read ");
        refused(&elf(&[3], &[]), "", "not static");
        // A left-over of a run that was cut short does not stop the next one.
        let left = xtask_dir(&workspace).join(format!("seawall-{X}.new"));
        fs::write(&left, "cut").unwrap();
        assert_eq!(run(&program, "").unwrap(), sha256_hex(&program));
        assert_eq!(fs::read(&copy).unwrap(), program);
        let mode = fs::metadata(&copy).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755);
        assert!(!left.exists());
        // A folder where the program must be.
        fs::remove_file(&copy).unwrap();
        fs::create_dir(&copy).unwrap();
        let err = run(&program, "").unwrap_err();
        let start = format!("cannot write {}: ", copy.display());
        assert!(err.reason.starts_with(&start), "{}", err.reason);
    }

    #[test]
    fn checks_two_builds_from_two_folders() {
        // A target that does not run here, so the stand-in is never started.
        let t = TARGETS[..2].iter().find(|t| !t.runs_here()).unwrap();
        let tmp = TempDir::new();
        let workspace = tmp.0.join("w s");
        fs::create_dir(&workspace).unwrap();
        fs::write(workspace.join("Cargo.toml"), "[workspace]\n").unwrap();
        fs::write(workspace.join(".gitignore"), "/target/\n").unwrap();
        let caller: Vec<_> = std::env::vars_os().collect();
        let mut git = Command::new("git");
        for (name, _) in &caller {
            if name.to_string_lossy().starts_with("GIT_") {
                git.env_remove(name);
            }
        }
        let made = git.args(["init", "-q"]).current_dir(&workspace).status();
        assert!(made.unwrap().success());
        let base = base(&workspace, caller);
        let program = elf(&[1], &[]);
        let run = |line: &str| {
            let mut build = build(&base, t.triple, Some("v0.0.0"));
            build.cargo = stub_cargo(&tmp.0, t.triple, &program, line);
            build.check(Path::new("/z/lib"))
        };
        assert_eq!(run("").unwrap(), sha256_hex(&program));
        assert!(!workspace.join("target/seawall").exists());
        // cargo runs once in each folder, in the folder itself.
        let copy = workspace.join(COPY_DIR);
        for folder in [&workspace, &copy] {
            assert!(
                build(&base, t.triple, None)
                    .build_dir(folder)
                    .join(t.triple)
                    .join("cli/seawall")
                    .is_file()
            );
        }
        let differ = run("printf %s \"$PWD\" >>\"$out/seawall\"").unwrap_err();
        assert_eq!(differ.code, 1);
        assert!(differ.reason.starts_with("the files differ from byte "));
        let path = run("printf %s '/c h/.cargo/registry' >>\"$out/seawall\"").unwrap_err();
        assert!(
            path.reason
                .ends_with("holds a path of this machine: /c h/.cargo/"),
            "{}",
            path.reason
        );
    }

    #[test]
    fn reads_the_release_name_of_a_program() {
        let tmp = TempDir::new();
        let program = tmp.0.join("seawall");
        let check = |line: &str, release: Option<&str>| {
            write_script(
                &program,
                &format!("#!/bin/sh\n[ \"$1\" = --version ] || exit 9\n{line}\n"),
            );
            check_version(&program, release)
        };
        assert!(check("echo seawall 0.0.0 v1.2.3", Some("v1.2.3")).is_ok());
        assert!(check("echo seawall 0.0.0 not a release build", None).is_ok());
        for (line, release) in [
            ("echo seawall 0.0.0 not a release build", Some("v1.2.3")),
            ("echo seawall 0.0.0 v1.2.30", Some("v1.2.3")),
            ("echo seawall v1.2.3", Some("v1.2.3")),
            ("echo seawall 0.0.0 v1.2.3", None),
            ("echo seawall 0.0.0 v1.2.3; exit 1", Some("v1.2.3")),
        ] {
            let err = check(line, release).unwrap_err();
            assert_eq!(err.code, 1);
            assert!(err.reason.contains(", not seawall <version> "), "{line}");
        }
        let missing = check_version(&tmp.0.join("missing"), None).unwrap_err();
        assert!(missing.reason.starts_with("cannot start "));
    }
}
