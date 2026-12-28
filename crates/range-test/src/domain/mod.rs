//! The domain suite: `--suite domain` and `--lookup-request`.
//!
//! The suite starts the containers of `range/domain/` with `up.sh`, runs the cases of each stage and
//! stops the containers with `down.sh`, also after a failed case or a signal.
//! docs/designs/domain_assessment.md, "Test range for domain assessment", describes the range, and
//! `range/domain/README.md` its files.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::process::{Child, Command};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::time::timeout;

pub(crate) mod capture;
mod discovery;
mod lookup;
#[cfg(test)]
mod range_files;
pub mod request;

pub(crate) use lookup::nothing_dropped;

/// The usage lines of the two forms.
pub const USAGE: &str = "usage: seawall-range-test --suite domain --run <run folder> [--stage <lookup|discovery>]... [--case <name>]
       seawall-range-test --lookup-request <socket>";

/// One case of a stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Case {
    name: &'static str,
    /// The cases of the stage that run before it with `--case`, in order.
    needs: &'static [&'static str],
}

/// The stages in their order, each with its cases in their order. A stage needs every stage before it.
const STAGES: [(&str, &[Case]); 2] = [("lookup", &lookup::CASES), ("discovery", &discovery::CASES)];

/// The arguments of the suite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    run: PathBuf,
    stages: Vec<&'static str>,
    cases: Vec<&'static str>,
}

/// Parses the arguments of a call with `--suite`. An error is the one line of a usage error.
pub fn parse_args(args: &[String]) -> Result<Args, String> {
    let (mut suite, mut run, mut case) = (None, None, None);
    let mut stages: Vec<&'static str> = Vec::new();
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        let known = ["--suite", "--run", "--case", "--stage"];
        if !known.contains(&flag.as_str()) {
            return Err(format!("--suite domain takes no {flag:?}"));
        }
        let Some(value) = rest.next() else {
            return Err(format!("{flag} needs a value"));
        };
        let slot = match flag.as_str() {
            "--suite" => &mut suite,
            "--run" => &mut run,
            "--case" => &mut case,
            _ => {
                let stage = STAGES.iter().find(|(name, _)| name == value);
                let (name, _) = stage.ok_or_else(|| format!("unknown stage {value:?}"))?;
                if stages.contains(name) {
                    return Err(format!("the stage {name} is given twice"));
                }
                stages.push(name);
                continue;
            }
        };
        if slot.is_some() {
            return Err(format!("{flag} is given twice"));
        }
        *slot = Some(value.clone());
    }
    if suite.as_deref() != Some("domain") {
        return Err(format!("unknown suite {:?}", suite.unwrap_or_default()));
    }
    let run = run.ok_or("--run is missing")?;
    if run.is_empty() {
        return Err("--run is empty".to_owned());
    }
    // The stages run in their own order, not in the order of the arguments.
    let chosen = STAGES
        .iter()
        .filter(|(name, _)| stages.is_empty() || stages.contains(name));
    let all = chosen.clone().flat_map(|(_, cases)| cases.iter());
    let cases = match case {
        None => all.map(|case| case.name).collect(),
        Some(name) => {
            let found = all.clone().find(|case| case.name == name);
            let case = found.ok_or_else(|| format!("unknown case {name:?}"))?;
            let mut cases = case.needs.to_vec();
            cases.push(case.name);
            cases
        }
    };
    Ok(Args {
        run: PathBuf::from(run),
        stages: chosen.map(|(name, _)| *name).collect(),
        cases,
    })
}

/// The time limits of a run.
#[derive(Debug, Clone, Copy)]
struct Limits {
    /// `up.sh`, which builds the images.
    up: Duration,
    /// The cleanup of `up.sh` after TERM. Its `down.sh` ends within 270 seconds.
    cleanup: Duration,
    down: Duration,
    /// Each call of `docker compose` or of another program in a case.
    call: Duration,
}

const LIMITS: Limits = Limits {
    up: Duration::from_secs(30 * 60),
    cleanup: Duration::from_secs(5 * 60),
    down: Duration::from_secs(5 * 60),
    call: Duration::from_secs(120),
};

/// What a run works with. The tests put stub programs in it.
struct Suite {
    /// The folder of `--run`, absolute.
    folder: PathBuf,
    stages: Vec<&'static str>,
    up: PathBuf,
    down: PathBuf,
    docker: PathBuf,
    verify_chain: PathBuf,
    limits: Limits,
}

/// Prints one line. A reader that is gone is no reason to stop before the cleanup.
pub(crate) fn say(line: &str) {
    let _ = writeln!(io::stdout(), "{line}");
}

/// Runs the suite and prints its last line. The result is the exit code.
pub fn main(args: &Args) -> i32 {
    let last = match prepare(args) {
        Ok((suite, runtime)) => runtime.block_on(async {
            match signals() {
                Ok(signals) => suite.run(&args.cases, signals).await,
                Err(error) => Err(failure("up", &format!("cannot catch signals: {error}"))),
            }
        }),
        Err(error) => Err(failure("up", &error)),
    };
    match last {
        Ok(()) => {
            say("seawall-range-test: PASS domain");
            0
        }
        Err(case) => {
            say(&format!("seawall-range-test: FAIL domain {case}"));
            1
        }
    }
}

/// Prints why a case failed. The result is the name of the case.
pub(crate) fn failure(case: &str, why: &str) -> String {
    say(&format!("FAIL {case}: {why}"));
    case.to_owned()
}

fn prepare(args: &Args) -> Result<(Suite, tokio::runtime::Runtime), String> {
    let folder = std::path::absolute(&args.run).map_err(|error| format!("--run: {error}"))?;
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let suite = Suite {
        folder,
        stages: args.stages.clone(),
        up: repo.join("range/domain/up.sh"),
        down: repo.join("range/domain/down.sh"),
        docker: PathBuf::from("docker"),
        verify_chain: repo.join("scripts/verify_chain.py"),
        limits: LIMITS,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("cannot start the runtime: {error}"))?;
    Ok((suite, runtime))
}

/// A value that turns true at the first HUP, INT or TERM and stays true. The later ones do nothing.
pub(crate) fn signals() -> io::Result<watch::Receiver<bool>> {
    let (sender, receiver) = watch::channel(false);
    for kind in [
        SignalKind::hangup(),
        SignalKind::interrupt(),
        SignalKind::terminate(),
    ] {
        let mut stream = signal(kind)?;
        let sender = sender.clone();
        tokio::spawn(async move {
            while stream.recv().await.is_some() {
                let _ = sender.send(true);
            }
        });
    }
    Ok(receiver)
}

/// Waits for a signal. It never ends when none can come any more.
pub(crate) async fn signalled(signals: &mut watch::Receiver<bool>) {
    if signals.wait_for(|signal| *signal).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// A child in a process group of its own. Dropping it before its end sends KILL to the group.
pub(crate) struct Group {
    pub(crate) child: Child,
    ended: bool,
}

impl Group {
    pub(crate) fn spawn(command: &mut Command) -> io::Result<Self> {
        let child = command.process_group(0).spawn()?;
        Ok(Group {
            child,
            ended: false,
        })
    }

    pub(crate) async fn wait(&mut self) -> io::Result<ExitStatus> {
        let status = self.child.wait().await?;
        self.ended = true;
        Ok(status)
    }

    /// Sends a signal to the whole group. The leader is not reaped yet, so its id is not reused.
    pub(crate) fn send(&self, signal: &str) {
        if let (Some(id), false) = (self.child.id(), self.ended) {
            let _ = std::process::Command::new("kill")
                .args([&format!("-{signal}"), "--", &format!("-{id}")])
                .stderr(Stdio::null())
                .status();
        }
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        self.send("KILL");
    }
}

/// What a call of a case gave.
pub(crate) struct Output {
    pub(crate) status: ExitStatus,
    stdout: String,
    stderr: String,
}

impl Output {
    /// The standard output of a call that ended with exit 0.
    pub(crate) fn success(self) -> Result<String, String> {
        if self.status.success() {
            Ok(self.stdout)
        } else {
            Err(format!(
                "{}, stdout {:?}, stderr {:?}",
                self.status,
                start(&self.stdout),
                start(&self.stderr)
            ))
        }
    }
}

/// The start of an output, for a message.
fn start(text: &str) -> &str {
    let end = text
        .char_indices()
        .nth(1000)
        .map_or(text.len(), |(at, _)| at);
    &text[..end]
}

impl Suite {
    /// The folder that `up.sh` makes and `down.sh` removes.
    fn run_folder(&self) -> PathBuf {
        self.folder.join("run")
    }

    /// Starts the range, runs the cases and stops the range. An error is the name of the first failure.
    async fn run(
        &self,
        cases: &[&'static str],
        mut signals: watch::Receiver<bool>,
    ) -> Result<(), String> {
        let (up, started) = self.start(&mut signals).await;
        if !started {
            // A failed up.sh ran down.sh itself. One that refused the folder can mean a range of
            // someone else, so this run must not stop it.
            return up;
        }
        let result = match up {
            Ok(()) => tokio::select! {
                biased;
                () = signalled(&mut signals) => Err(failure("interrupted", "a signal came")),
                result = self.run_cases(cases) => result,
            },
            Err(case) => Err(case),
        };
        // From here on, a signal changes nothing: the cleanup has its own limits.
        let stopped = self.stop().await;
        result.and(stopped)
    }

    async fn run_cases(&self, cases: &[&'static str]) -> Result<(), String> {
        for case in cases {
            match self.run_case(case).await {
                Ok(()) => say(&format!("ok {case}")),
                Err(why) => return Err(failure(case, &why)),
            }
        }
        Ok(())
    }

    /// Runs one case with the module of its stage.
    async fn run_case(&self, name: &str) -> Result<(), String> {
        let holds = |cases: &[Case]| cases.iter().any(|case| case.name == name);
        match STAGES.iter().find(|(_, cases)| holds(cases)) {
            Some(("lookup", _)) => lookup::run_case(self, name).await,
            Some(("discovery", _)) => discovery::run_case(self, name).await,
            _ => Err("no stage has the case".to_owned()),
        }
    }

    /// Sets the switch of a service of `stub-ct`. The rename shows the stub the old word or the new
    /// one, never a part.
    fn set_switch(&self, service: &str, word: &str) -> Result<(), String> {
        let folder = self.run_folder().join("switch");
        let (new, file) = (
            folder.join(format!("{service}.new")),
            folder.join(format!("{service}.mode")),
        );
        std::fs::write(&new, format!("{word}\n"))
            .and_then(|()| std::fs::rename(&new, &file))
            .map_err(|error| format!("{}: {error}", file.display()))
    }

    /// Runs `up.sh`. The second value says whether the range runs, also when a signal came just
    /// before `up.sh` ended well.
    async fn start(&self, signals: &mut watch::Receiver<bool>) -> (Result<(), String>, bool) {
        let mut command = Command::new(&self.up);
        command
            .arg(&self.folder)
            .args(&self.stages)
            .stdin(Stdio::null());
        let mut group = match Group::spawn(&mut command) {
            Ok(group) => group,
            Err(error) => {
                let why = format!("cannot start {}: {error}", self.up.display());
                return (Err(failure("up", &why)), false);
            }
        };
        let (case, why) = tokio::select! {
            biased;
            () = signalled(signals) => ("interrupted", "a signal came".to_owned()),
            ended = timeout(self.limits.up, group.wait()) => match ended {
                Ok(Ok(status)) if status.success() => return (Ok(()), true),
                Ok(Ok(status)) => return (Err(failure("up", &format!("up.sh: {status}"))), false),
                Ok(Err(error)) => ("up", error.to_string()),
                Err(_) => ("up", format!("up.sh ran for {:?}", self.limits.up)),
            },
        };
        group.send("TERM");
        let started = match timeout(self.limits.cleanup, group.wait()).await {
            Ok(Ok(status)) => status.success(),
            _ => {
                group.send("KILL");
                let _ = group.wait().await;
                say(&format!(
                    "the cleanup of up.sh did not end, so {} stays: run {} {}",
                    self.run_folder().display(),
                    self.down.display(),
                    self.folder.display()
                ));
                false
            }
        };
        (Err(failure(case, &why)), started)
    }

    /// Runs `down.sh`.
    async fn stop(&self) -> Result<(), String> {
        let mut command = Command::new(&self.down);
        command.arg(&self.folder).stdin(Stdio::null());
        let mut group = Group::spawn(&mut command)
            .map_err(|error| failure("down", &format!("{}: {error}", self.down.display())))?;
        let why = match timeout(self.limits.down, group.wait()).await {
            Ok(Ok(status)) if status.success() => return Ok(()),
            Ok(Ok(status)) => format!("down.sh: {status}"),
            Ok(Err(error)) => error.to_string(),
            Err(_) => format!("down.sh ran for {:?}", self.limits.down),
        };
        let stays = self.run_folder();
        Err(failure(
            "down",
            &format!("{why}, {} stays", stays.display()),
        ))
    }

    /// Runs `docker compose` for the containers of this run.
    async fn compose(&self, args: &[&str], input: Option<&str>) -> Result<Output, String> {
        let env_file = self.run_folder().join("compose.env");
        let mut command = Command::new(&self.docker);
        command
            .args(["compose", "--env-file"])
            .arg(&env_file)
            .args(args);
        // The environment wins over the file for docker compose, so no name of the file may be in it.
        let text = std::fs::read_to_string(&env_file)
            .map_err(|error| format!("{}: {error}", env_file.display()))?;
        for (name, _) in text.lines().filter_map(|line| line.split_once('=')) {
            command.env_remove(name);
        }
        command.env_remove("COMPOSE_ENV_FILES");
        command.env_remove("COMPOSE_PATH_SEPARATOR");
        self.call(command, input)
            .await
            .map_err(|why| format!("docker compose {}: {why}", args.join(" ")))
    }

    /// Runs a program in the container `tool`.
    async fn tool(&self, args: &[&str], input: Option<&str>) -> Result<Output, String> {
        self.compose(&[&["exec", "-T", "tool"], args].concat(), input)
            .await
    }

    /// Runs a program in the container `tool` as the operator.
    async fn operator(&self, args: &[&str], input: Option<&str>) -> Result<Output, String> {
        let exec = ["exec", "-T", "-u", "range-operator", "tool"];
        self.compose(&[&exec, args].concat(), input).await
    }

    /// Runs one program of a case to its end, with the input on its standard input.
    async fn call(&self, command: Command, input: Option<&str>) -> Result<Output, String> {
        call(command, input, self.limits.call).await
    }
}

/// Runs one program to its end, with the input on its standard input. At the limit, its process group gets
/// KILL.
pub(crate) async fn call(
    mut command: Command,
    input: Option<&str>,
    limit: Duration,
) -> Result<Output, String> {
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut group = Group::spawn(&mut command).map_err(|error| error.to_string())?;
    let (stdin, stdout, stderr) = (
        group.child.stdin.take(),
        group.child.stdout.take(),
        group.child.stderr.take(),
    );
    let work = async {
        let feed = async {
            if let (Some(mut stdin), Some(input)) = (stdin, input) {
                // A program that does not read its input says why with its exit code.
                let _ = stdin.write_all(input.as_bytes()).await;
            }
        };
        let ((), stdout, stderr) = tokio::join!(feed, read_all(stdout), read_all(stderr));
        Ok::<_, io::Error>(Output {
            status: group.wait().await?,
            stdout: stdout?,
            stderr: stderr?,
        })
    };
    match timeout(limit, work).await {
        Ok(done) => done.map_err(|error| error.to_string()),
        Err(_) => Err(format!("no end after {limit:?}")),
    }
}

pub(crate) async fn read_all<R: tokio::io::AsyncRead + Unpin>(
    stream: Option<R>,
) -> io::Result<String> {
    let mut bytes = Vec::new();
    if let Some(mut stream) = stream {
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut bytes).await?;
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests;
