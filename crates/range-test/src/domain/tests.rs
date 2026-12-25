use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use super::*;

#[path = "../../../cli/tests/support/script.rs"]
mod script;

/// How long a test waits for something that must happen.
pub(super) const PATIENCE: Duration = Duration::from_secs(20);

/// The limit that a test reaches with `pass_limit`. No test runs this long, so a stub always has the
/// time to get ready first, however busy the machine is.
const LIMIT: Duration = Duration::from_secs(60 * 60);
/// Every other limit. `pass_limit` does not reach it.
const FAR: Duration = Duration::from_secs(2 * 60 * 60);

/// A folder that is removed at the end of the test. Its path is short, for the path of a socket.
pub(super) struct Folder(pub PathBuf);

impl Folder {
    pub(super) fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!("rd-{}-{n}", std::process::id()));
        fs::create_dir(&path).expect("a new folder");
        Folder(path)
    }

    fn script(&self, name: &str, body: &str) -> PathBuf {
        let path = self.0.join(name);
        script::write_script(&path, &format!("#!/bin/bash\n{body}\n"));
        path
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(ToString::to_string).collect()
}

fn parse(args: &[&str]) -> Result<Args, String> {
    parse_args(&strings(&[&["--suite", "domain"], args].concat()))
}

const ALL: [&str; 9] = [
    "lookup-resolve",
    "lookup-refused-key",
    "lookup-scope-check",
    "lookup-planted",
    "lookup-record",
    "lookup-capture",
    "discovery-zones",
    "discovery-stubs",
    "discovery-run",
];

#[test]
fn the_arguments_of_the_suite() {
    let args = parse(&["--run", "/r"]).expect("arguments");
    assert_eq!(args.run, Path::new("/r"));
    assert_eq!(args.stages, ["lookup", "discovery"]);
    assert_eq!(args.cases, ALL);
    // The stages run in their own order.
    let both = ["--stage", "discovery", "--run", "/r", "--stage", "lookup"];
    assert_eq!(parse(&both), Ok(args));
    for (stage, cases) in [("lookup", &ALL[..6]), ("discovery", &ALL[6..])] {
        let args = parse(&["--run", "/r", "--stage", stage]).expect("arguments");
        assert_eq!(args.stages, [stage]);
        assert_eq!(args.cases, cases);
    }
    for (case, cases) in [
        ("lookup-resolve", &["lookup-resolve"][..]),
        ("lookup-record", &["lookup-scope-check", "lookup-record"]),
        (
            "lookup-capture",
            &["lookup-resolve", "lookup-planted", "lookup-capture"],
        ),
        ("discovery-stubs", &["discovery-stubs"]),
    ] {
        let args = parse(&["--run", "/r", "--case", case]).expect("arguments");
        assert_eq!(args.cases, cases);
    }
}

#[test]
fn every_other_argument_is_a_usage_error() {
    for bad in [
        &[][..],
        &["--run"],
        &["--run", ""],
        &["--run", "/r", "--run", "/r"],
        &["--run", "/r", "--suite", "domain"],
        &["--run", "/r", "--stage", "proof"],
        &["--run", "/r", "--stage", "lookup", "--stage", "lookup"],
        &[
            "--run",
            "/r",
            "--stage",
            "lookup",
            "--case",
            "discovery-zones",
        ],
        &["--run", "/r", "--case", "full-check"],
        &[
            "--run",
            "/r",
            "--case",
            "lookup-resolve",
            "--case",
            "lookup-resolve",
        ],
        &["--run", "/r", "--distribution", "debian-13"],
        &["--run", "/r", "--out", "/o"],
        &["--run", "/r", "--export", "/e"],
        &["--run", "/r", "--bless-expected"],
        &["--run", "/r", "--lookup-request", "/s"],
        &["/r"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    for bad in [&["--suite"][..], &["--suite", "machines", "--run", "/r"]] {
        assert!(parse_args(&strings(bad)).is_err(), "{bad:?}");
    }
}

#[test]
fn each_need_is_an_earlier_case_with_its_own_needs() {
    for (stage, cases) in STAGES {
        for (index, case) in cases.iter().enumerate() {
            assert!(case.name.starts_with(&format!("{stage}-")));
            let mut last = 0;
            for need in case.needs {
                let at = cases.iter().position(|c| c.name == *need).expect("a case");
                assert!(at < index && last <= at);
                assert!(cases[at].needs.iter().all(|n| case.needs.contains(n)));
                last = at;
            }
        }
    }
}

/// A suite of stub scripts. Each writes its name to `calls`. up.sh makes `run/`, and down.sh removes it.
struct Stubs {
    folder: Folder,
    suite: Suite,
    /// Turns true to stand for a signal.
    signal: watch::Sender<bool>,
}

const UP: &str = r#"echo up >>"${0%/*}/calls"; mkdir -p "$1/run"; : >"$1/run/compose.env""#;
const DOWN: &str = r#"echo down >>"${0%/*}/calls"; rm -rf "$1/run""#;
/// Waits until it is killed, and leaves a child in its group.
const HANG: &str = r#"/bin/sleep 60 & echo $$ >"${0%/*}/hanging"; wait"#;

impl Stubs {
    fn new(up: &str, down: &str, docker: &str) -> Self {
        let folder = Folder::new();
        let suite = Suite {
            folder: folder.0.join("range"),
            stages: vec!["lookup"],
            up: folder.script("up.sh", up),
            down: folder.script("down.sh", down),
            docker: folder.script("docker", docker),
            verify_chain: folder.0.join("none"),
            limits: Limits {
                up: FAR,
                cleanup: FAR,
                down: FAR,
                call: FAR,
            },
        };
        let signal = watch::Sender::new(false);
        Stubs {
            folder,
            suite,
            signal,
        }
    }

    async fn run(&self) -> Result<(), String> {
        // The patience is real time, which `pass_limit` does not move.
        tokio::select! {
            result = self.suite.run(&["lookup-resolve"], self.signal.subscribe()) => result,
            () = wait_for(|| false) => unreachable!("wait_for panics"),
        }
    }

    /// Waits until a stub has written the file.
    async fn ready(&self, file: &str) {
        let path = self.folder.0.join(file);
        wait_for(|| fs::read_to_string(&path).is_ok_and(|text| text.ends_with('\n'))).await;
    }

    /// Runs, and sends the signal once the file is there.
    async fn run_until(&self, file: &str) -> Result<(), String> {
        let send = async {
            self.ready(file).await;
            self.signal.send_replace(true);
        };
        tokio::join!(self.run(), send).0
    }

    /// Runs, and passes the limit `LIMIT` once the file is there.
    async fn run_over_limit(&self, file: &str) -> Result<(), String> {
        let pass = async {
            self.ready(file).await;
            pass_limit().await;
        };
        tokio::join!(self.run(), pass).0
    }

    fn calls(&self) -> String {
        fs::read_to_string(self.folder.0.join("calls")).unwrap_or_default()
    }

    fn run_stays(&self) -> bool {
        self.suite.run_folder().exists()
    }

    /// Whether the process whose id is in the file, or another one of its group, still runs.
    fn alive(&self, file: &str) -> bool {
        let id = fs::read_to_string(self.folder.0.join(file)).expect("an id");
        let alive = std::process::Command::new("kill")
            .args(["-0", "--", &format!("-{}", id.trim())])
            .stderr(Stdio::null())
            .status();
        alive.expect("kill").success()
    }

    /// Waits until the process whose id is in the file, and its group, are gone.
    async fn gone(&self, file: &str) {
        wait_for(|| !self.alive(file)).await;
    }
}

/// Moves the clock of tokio, so that a limit `LIMIT` that runs already is over.
async fn pass_limit() {
    tokio::time::pause();
    tokio::time::advance(LIMIT).await;
    tokio::time::resume();
}

async fn wait_for(done: impl Fn() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < PATIENCE, "it did not happen");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn failed(case: &str) -> Result<(), String> {
    Err(case.to_owned())
}

/// The stub docker that gives the answer of the lookup service.
const ANSWER: &str = r#"echo '{"ok":true,"name":"www.range.test","rcode":"noerror","error":null,"answers":{"A":["10.89.0.20"],"AAAA":["2001:db8:89::20"]}}'"#;

#[tokio::test]
async fn a_case_runs_between_up_and_down() {
    let stubs = Stubs::new(UP, DOWN, ANSWER);
    // A second run starts a new range.
    for calls in ["up\ndown\n", "up\ndown\nup\ndown\n"] {
        assert_eq!(stubs.run().await, Ok(()));
        assert_eq!(stubs.calls(), calls);
        assert!(!stubs.run_stays());
    }
}

/// Without a run folder, each case ends at its first step, with an error of its own module.
#[tokio::test]
async fn each_case_reaches_the_module_of_its_stage() {
    let stubs = Stubs::new(UP, DOWN, ANSWER);
    for (_, cases) in STAGES {
        for case in cases {
            let why = stubs.suite.run_case(case.name).await.expect_err("no range");
            let folder = stubs.suite.run_folder();
            assert!(why.contains(&folder.display().to_string()), "{why}");
        }
    }
    let why = stubs.suite.run_case("proof-lapse").await;
    assert_eq!(why, failed("no stage has the case"));
}

#[test]
fn a_switch_is_replaced_whole() {
    let stubs = Stubs::new(UP, DOWN, ANSWER);
    let folder = stubs.suite.run_folder().join("switch");
    let why = stubs.suite.set_switch("rdap", "ok").expect_err("no folder");
    assert!(why.contains("rdap.mode"), "{why}");
    fs::create_dir_all(&folder).expect("folder");
    for word in ["huge", "ok", "ok"] {
        assert_eq!(stubs.suite.set_switch("rdap", word), Ok(()));
        let text = fs::read_to_string(folder.join("rdap.mode")).expect("read");
        assert_eq!(text, format!("{word}\n"));
        assert_eq!(fs::read_dir(&folder).expect("read").count(), 1);
    }
}

#[tokio::test]
async fn a_failed_up_calls_no_down() {
    let stubs = Stubs::new(&format!("{UP}; exit 1"), DOWN, ANSWER);
    assert_eq!(stubs.run().await, failed("up"));
    assert_eq!(stubs.calls(), "up\n");
    assert!(stubs.run_stays());
}

#[tokio::test]
async fn a_failed_case_calls_down() {
    for docker in ["exit 1", "echo '{}'", &ANSWER.replace(".20", ".21")] {
        let stubs = Stubs::new(UP, DOWN, docker);
        assert_eq!(stubs.run().await, failed("lookup-resolve"));
        assert_eq!(stubs.calls(), "up\ndown\n");
    }
}

#[tokio::test]
async fn a_failed_down_fails_and_keeps_an_earlier_failure() {
    let stubs = Stubs::new(UP, "exit 1", ANSWER);
    assert_eq!(stubs.run().await, failed("down"));
    let stubs = Stubs::new(UP, "exit 1", "exit 1");
    assert_eq!(stubs.run().await, failed("lookup-resolve"));
}

#[tokio::test]
async fn a_call_over_its_limit_is_killed() {
    let mut stubs = Stubs::new(UP, DOWN, HANG);
    stubs.suite.limits.call = LIMIT;
    assert_eq!(
        stubs.run_over_limit("hanging").await,
        failed("lookup-resolve")
    );
    assert_eq!(stubs.calls(), "up\ndown\n");
    stubs.gone("hanging").await;

    let mut stubs = Stubs::new(UP, HANG, ANSWER);
    stubs.suite.limits.down = LIMIT;
    assert_eq!(stubs.run_over_limit("hanging").await, failed("down"));
    assert!(stubs.run_stays());
    stubs.gone("hanging").await;
}

#[tokio::test]
async fn a_signal_during_a_case_kills_the_call_and_calls_down() {
    let stubs = Stubs::new(UP, DOWN, HANG);
    assert_eq!(stubs.run_until("hanging").await, failed("interrupted"));
    assert_eq!(stubs.calls(), "up\ndown\n");
    assert!(!stubs.run_stays());
    stubs.gone("hanging").await;
}

#[tokio::test]
async fn a_signal_during_down_does_not_stop_it() {
    let down = r#"echo x >"${0%/*}/downing"; sleep 1; "#.to_owned() + DOWN;
    let stubs = Stubs::new(UP, &down, ANSWER);
    assert_eq!(stubs.run_until("downing").await, Ok(()));
    assert!(!stubs.run_stays());
}

/// An up.sh that cleans up after TERM, and hangs before.
fn slow_up(cleanup: &str) -> String {
    format!("trap '{cleanup}' TERM; {UP}; echo $$ >\"${{0%/*}}/upping\"; sleep 60 & wait")
}

#[tokio::test]
async fn a_signal_during_up_waits_for_its_cleanup() {
    let stubs = Stubs::new(&slow_up(r#"rm -rf "$1/run"; exit 1"#), DOWN, ANSWER);
    assert_eq!(stubs.run_until("upping").await, failed("interrupted"));
    assert_eq!(stubs.calls(), "up\n");
    assert!(!stubs.run_stays());

    // One that ends well just then leaves a range, which down.sh stops.
    let stubs = Stubs::new(&slow_up("exit 0"), DOWN, ANSWER);
    assert_eq!(stubs.run_until("upping").await, failed("interrupted"));
    assert_eq!(stubs.calls(), "up\ndown\n");
}

#[tokio::test]
async fn an_up_over_its_limit_gets_term() {
    let mut stubs = Stubs::new(&slow_up(r#"rm -rf "$1/run"; exit 1"#), DOWN, ANSWER);
    stubs.suite.limits.up = LIMIT;
    assert_eq!(stubs.run_over_limit("upping").await, failed("up"));
    assert!(!stubs.run_stays());
}

/// The cleanup of this up.sh is the real down.sh, with a docker that hangs and ignores TERM.
#[tokio::test]
async fn a_cleanup_without_an_end_is_killed_and_its_docker_call_ends_later() {
    let down = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../range/domain/down.sh");
    let cleanup = format!(
        r#"PATH="${{0%/*}}:$PATH" "{}" "$1"; exit 1"#,
        down.display()
    );
    let docker = format!("trap '' TERM; {HANG}");
    for signal in [true, false] {
        let mut stubs = Stubs::new(&slow_up(&cleanup), DOWN, &docker);
        // down.sh starts its docker call, and then a watcher that limits it with a `sleep`. This one
        // says that it runs, and ends when the file is gone, or after a minute.
        let held = stubs.folder.0.join("held");
        fs::write(&held, "").expect("write");
        let sleep = r#"echo x >"${0%/*}/limiting"; for _ in {1..600}; do [ -e "${0%/*}/held" ] || break; /bin/sleep 0.1; done"#;
        stubs.folder.script("sleep", sleep);
        stubs.suite.limits.cleanup = LIMIT;
        stubs.suite.limits.up = LIMIT;
        let end = async {
            stubs.ready("upping").await;
            if signal {
                stubs.signal.send_replace(true);
            } else {
                pass_limit().await;
            }
            stubs.ready("hanging").await;
            stubs.ready("limiting").await;
            pass_limit().await;
        };
        let result = tokio::join!(stubs.run(), end).0;
        let case = if signal { "interrupted" } else { "up" };
        assert_eq!(result, failed(case));
        assert_eq!(stubs.calls(), "up\n");
        assert!(stubs.run_stays());
        stubs.gone("upping").await;
        // The call is in a group of its own, so only its limit ends it.
        assert!(stubs.alive("hanging"));
        fs::remove_file(&held).expect("remove");
        stubs.gone("hanging").await;
    }
}

/// Linux refuses to start a script that a process has open for writing. macOS starts it, so this
/// test checks nothing there. The full size is for the daily run and a release (`SEAWALL_CHECK_ALL`).
#[cfg(target_os = "linux")]
#[test]
fn scripts_start_while_other_threads_write_and_start_theirs() {
    let scripts = if crate::check_all() { 125 } else { 5 };
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                let folder = Folder::new();
                for n in 0..scripts {
                    let path = folder.script(&format!("script-{n}"), "exit 0");
                    let status = std::process::Command::new(&path).status();
                    assert!(status.expect("a start").success());
                }
            });
        }
    });
}
