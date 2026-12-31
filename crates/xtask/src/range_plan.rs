//! `xtask range-plan`: which parts of the range a change can affect, for `scripts/check-integration.sh`.
//!
//! A part is a set of range cases that run together or not at all, or a leg of its own. This file has the
//! rules, and `scripts/check-integration.sh` has the cases of each part. The crates that a part needs
//! come from the graph, and the files that a crate reads from `READS` of `check_plan.rs`. A changed file
//! that no rule names gives everything, so a forgotten rule costs time and hides nothing.
//!
//! The leg `domain` is not here: `scripts/check-integration.sh` has a list of its own for it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use crate::check_plan::{Crates, Kind, READS, covers, is_manifest, read_input};
use crate::programs::EDITS;

/// The last line of a plan. `scripts/check-integration.sh` runs everything when it is missing.
const LAST_LINE: &str = "range plan complete";

const BUILD: &str = "build";
const GATEWAY: &str = "gateway";
const SETUP: &str = "setup";
const FEED: &str = "feed-service";
pub(crate) const HELPER: &str = "helper";
const RESTARTS: &str = "restarts";
pub(crate) const AARCH64: &str = "aarch64";

/// Every part but `domain`.
const PARTS: [&str; 7] = [BUILD, GATEWAY, SETUP, FEED, HELPER, RESTARTS, AARCH64];

/// The parts whose cases use a program of the case `build`.
const NEED_BUILD: [&str; 3] = [GATEWAY, SETUP, FEED];

/// A change of one of these runs everything. A path that ends in `/` is a folder.
const EVERYTHING: [&str; 14] = [
    ".github/actions/range-programs/",
    ".github/workflows/integration.yml",
    "Cargo.lock",
    "checks-library/",
    "crates/helper/",
    "crates/range-test/",
    "crates/xtask/",
    "helper/",
    "range/",
    "rust-toolchain.toml",
    "scripts/check-integration.sh",
    "scripts/lib/",
    "scripts/range-disks.sh",
    "scripts/range-programs.sh",
];

/// The crates that the machines, the helper or every case are built from: the program of the helper, the
/// one that writes the plants, the range test and the build tool. A change of one of them, or of a crate
/// that one of them ships, runs everything.
const EVERY_CASE: [&str; 4] = ["helper", "library-tool", "range-test", "xtask"];

/// The dependencies of `range-test` that only one part uses: the suite of the leg `domain`, and the case
/// `setup`. A build that they break fails in `scripts/check.sh`.
const ONE_PART: [(&str, &str); 2] = [("range-test", "domain"), ("range-test", "setup")];

/// The programs of each part. The part runs for a change of one of them, or of a crate that one ships.
const PROGRAMS: [(&str, &[&str]); 5] = [
    // No case of a leg uses it. The set `runner` of `programs.rs` has it, so every run with a leg of the machine
    // range compiles it.
    (BUILD, &["copy-fetch"]),
    (GATEWAY, &["gateway", "executor", "cli", "record-trace"]),
    (SETUP, &["setup"]),
    // The case installs the static gateway next to the feed program.
    (FEED, &["fetch", "gateway"]),
    (AARCH64, &["helper"]),
];

/// The paths of the `Shipped` row of `range-test` in `READS` that do not run everything, and the parts that
/// read them, beside those of the crate that holds the file.
const RANGE_READS: [(&str, &[&str]); 11] = [
    ("crates/advisories/tests/fixtures/", &[FEED]),
    // Only unit tests of `range-test` read it, and the range runs none.
    ("crates/cli/tests/support/script.rs", &[]),
    // The case takes the commands that it runs from this file.
    ("crates/cli/src/commands/uninstall.rs", &[SETUP]),
    ("crates/gateway/src/health.rs", &[]),
    // The two and the threat model are read by unit tests only.
    ("crates/gateway/tests/support/", &[]),
    ("crates/record-trace/tests/fixtures/", &[]),
    ("docs/threat-model.md", &[]),
    ("docs/install.md", &[FEED]),
    ("packaging/", &[FEED]),
    // `scripts/check-integration.sh` decides on the leg `domain`.
    ("range/domain/", &[]),
    ("scripts/verify_chain.py", &[GATEWAY]),
];

/// The files outside the crates that no part reads. A path above comes first.
const NOTHING: [&str; 8] = [
    ".agents/",
    ".claude/",
    ".githooks/",
    ".gitleaks.toml",
    "deny.toml",
    "docs/",
    "scripts/",
    "web/",
];

/// What a change runs.
#[derive(Debug, PartialEq, Eq)]
enum Plan {
    /// Every part, with the reason.
    Everything(String),
    /// The parts that run, each with the first file that picks it.
    Selected(BTreeMap<&'static str, String>),
}

/// What one changed file reaches.
enum Reach<'a> {
    Everything,
    /// These parts, and the parts of these crates.
    Some(BTreeSet<&'static str>, BTreeSet<&'a str>),
    Unknown,
}

/// The crate and each crate whose programs hold it.
fn holders<'a>(crates: &'a Crates, start: &'a str) -> BTreeSet<&'a str> {
    let mut found = BTreeSet::from([start]);
    loop {
        let more: Vec<&str> = crates
            .iter()
            .filter(|(name, c)| {
                !found.contains(name.as_str())
                    && c.shipped.iter().any(|d| {
                        found.contains(d.as_str())
                            && !ONE_PART.contains(&(name.as_str(), d.as_str()))
                    })
            })
            .map(|(name, _)| name.as_str())
            .collect();
        if more.is_empty() {
            break;
        }
        found.extend(more);
    }
    // The leg `aarch64` runs the tests of the helper, so it also compiles its dev dependencies.
    if let Some(helper) = crates.get(HELPER)
        && helper
            .dependencies
            .iter()
            .any(|d| found.contains(d.as_str()))
    {
        found.insert(HELPER);
    }
    found
}

fn reach<'a>(crates: &'a Crates, file: &'a str) -> Reach<'a> {
    let mut parts = BTreeSet::new();
    let mut changed: BTreeSet<&str> = BTreeSet::new();
    // Nothing reads a Markdown file, unless a rule has the name of the file itself.
    let is_text = file.ends_with(".md");
    let names = |rule: &str| rule == file || (!is_text && covers(rule, file));
    let own = RANGE_READS.iter().find(|(rule, _)| names(rule));
    // The tests of the helper run in the leg `aarch64`.
    let of_the_helper = READS
        .iter()
        .filter(|(name, _, _)| *name == HELPER)
        .any(|(_, _, paths)| paths.iter().any(|rule| names(rule)));
    if is_text && own.is_none() && !of_the_helper {
        return Reach::Some(parts, changed);
    }
    if is_manifest(file) || (own.is_none() && EVERYTHING.iter().any(|rule| covers(rule, file))) {
        return Reach::Everything;
    }
    let mut known = own.is_some() || of_the_helper;
    if let Some((_, some)) = own {
        parts.extend(some.iter().copied());
    }
    if of_the_helper {
        parts.insert(AARCH64);
    }
    // The conformance check of the records, which belongs to the cases that write them.
    if file.starts_with("specs/") {
        parts.insert(GATEWAY);
        known = true;
    }
    let holder = crates.iter().find(|(_, c)| covers(&c.folder, file));
    // No leg but `aarch64` runs the tests of a crate, so a file of them counts only through the rules above.
    let is_test = holder.is_some_and(|(_, c)| file[c.folder.len()..].starts_with("tests/"));
    if let Some((name, _)) = holder {
        known = true;
        if !is_test {
            changed.insert(name);
        }
    }
    if !is_test {
        for (name, kind, paths) in READS {
            // The row of `range-test` has its own table above.
            if *kind == Kind::Shipped
                && *name != "range-test"
                // The build of the changed gateway edits these. The crate that holds the file says what it runs.
                && !(*name == "xtask" && EDITS.iter().any(|edit| edit.file == file))
                && paths.iter().any(|rule| names(rule))
            {
                changed.insert(name);
            }
        }
    }
    if known || NOTHING.iter().any(|rule| covers(rule, file)) {
        Reach::Some(parts, changed)
    } else {
        Reach::Unknown
    }
}

/// Decides which parts a change of the files runs.
fn plan(crates: &Crates, files: &[&str]) -> Plan {
    if files.is_empty() {
        return Plan::Everything("no changed file is known".to_string());
    }
    // A name that the graph no longer has would leave its part out without a word.
    let programs = PROGRAMS.iter().flat_map(|(_, programs)| programs.iter());
    if let Some(name) = programs
        .chain(&EVERY_CASE)
        .find(|name| !crates.contains_key(**name))
    {
        return Plan::Everything(format!("the graph has no crate {name}"));
    }
    let mut picked = BTreeMap::new();
    for &file in files {
        let (mut parts, changed) = match reach(crates, file) {
            Reach::Everything => return Plan::Everything(format!("{file} changed")),
            Reach::Unknown => {
                return Plan::Everything(format!("no rule of xtask range-plan names {file}"));
            }
            Reach::Some(parts, changed) => (parts, changed),
        };
        for name in changed {
            let holders = holders(crates, name);
            if EVERY_CASE.iter().any(|every| holders.contains(every)) {
                return Plan::Everything(format!("{file} changed"));
            }
            for (part, programs) in PROGRAMS {
                if programs.iter().any(|program| holders.contains(program)) {
                    parts.insert(part);
                }
            }
        }
        if NEED_BUILD.iter().any(|part| parts.contains(part)) {
            parts.insert(BUILD);
        }
        for part in parts {
            picked
                .entry(part)
                .or_insert_with(|| format!("{file} changed"));
        }
    }
    Plan::Selected(picked)
}

/// The parts that a change of the one file runs, or `None` for everything. A file that no rule names gives
/// everything.
pub(crate) fn parts_of(crates: &Crates, file: &str) -> Option<BTreeSet<&'static str>> {
    match plan(crates, &[file]) {
        Plan::Everything(_) => None,
        Plan::Selected(picked) => Some(picked.into_keys().collect()),
    }
}

/// The text that `scripts/check-integration.sh` reads.
fn text(plan: &Plan) -> String {
    let mut out = String::new();
    match plan {
        Plan::Everything(reason) => {
            let _ = writeln!(out, "everything: {reason}");
        }
        Plan::Selected(picked) => {
            for part in PARTS {
                let _ = match picked.get(part) {
                    Some(reason) => writeln!(out, "run {part}: {reason}"),
                    None => writeln!(out, "leave {part}: no changed file is one that it reads"),
                };
            }
        }
    }
    out + LAST_LINE + "\n"
}

/// The plan for the two files that `scripts/check-integration.sh` writes: the crates and the changed files.
pub fn range_plan(crates: &Path, files: &Path) -> Result<String, String> {
    let (crates, files) = read_input(crates, files)?;
    let files: Vec<&str> = files.iter().map(String::as_str).collect();
    Ok(text(&plan(&crates, &files)))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::check_plan::parse_crates;
    use crate::check_plan::tests::{named, product, root, strings, tracked};
    use crate::inputs::tests::rust_files;
    use crate::programs::Set;
    use std::fs;
    use std::process::Command;

    /// The crates of this repository, from the query that both scripts use.
    pub(crate) fn crates() -> Crates {
        let out = Command::new("bash")
            .args([
                "-c",
                "set -euo pipefail; . scripts/lib/crates.sh; crate_graph",
            ])
            .current_dir(root())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        parse_crates(&String::from_utf8(out.stdout).unwrap()).unwrap()
    }

    /// The parts of a change, or `everything`.
    fn parts(crates: &Crates, files: &[&str]) -> String {
        match plan(crates, files) {
            Plan::Everything(_) => "everything".to_string(),
            Plan::Selected(picked) => {
                let parts = PARTS.into_iter().filter(|part| picked.contains_key(part));
                parts.collect::<Vec<_>>().join(" ")
            }
        }
    }

    /// Fault: a rule picks too little or too much. Each row has a rule of its own.
    #[test]
    fn a_change_picks_its_parts() {
        let crates = crates();
        let gateway = "build gateway feed-service";
        for (files, want) in [
            // One for each part, and the crates that reach more than one.
            (&["crates/copy-fetch/src/main.rs"][..], "build"),
            (&["crates/web/src/lib.rs"], "build gateway"),
            (&["crates/setup/src/main.rs"], "build setup"),
            (&["crates/fetch/src/main.rs"], "build feed-service"),
            (&["crates/gateway/src/health.rs"], gateway),
            (&["crates/domain/src/lookup.rs"], gateway),
            (&["crates/record-trace/src/main.rs"], "build gateway"),
            (&["specs/Record.tla"], "build gateway"),
            (&["scripts/verify_chain.py"], "build gateway"),
            (&["packaging/config.toml"], "build feed-service"),
            (&["docs/install.md"], "build feed-service"),
            (
                &["crates/advisories/tests/fixtures/debian-tracker.json"],
                "build feed-service",
            ),
            (
                &["crates/cli/src/commands/uninstall.rs"],
                "build gateway setup",
            ),
            // The tests of the helper read these two.
            (&["crates/cli/tests/support/skip.rs"], "aarch64"),
            (&["docs/designs/check_library.md"], "aarch64"),
            // Two files add up.
            (
                &["crates/setup/src/main.rs", "docs/designs/check_library.md"],
                "build setup aarch64",
            ),
            // Nothing: a dev dependency, a crate that no part builds, a test, a text and the page.
            (&["crates/generated-input/src/lib.rs"], ""),
            (&["crates/lookup/src/main.rs"], ""),
            (&["crates/gateway/tests/gateway_tests.rs"], ""),
            (&["crates/range-test/README.md", "range/README.md"], ""),
            (
                &["web/src/app.tsx", "scripts/merge.sh", "docs/runs/x.jsonl"],
                "",
            ),
            (&["range/domain/up.sh"], ""),
            // Everything.
            (&["scripts/check-integration.sh"], "everything"),
            (&["Cargo.lock"], "everything"),
            (&["crates/web/Cargo.toml"], "everything"),
            (&["crates/checks/src/lib.rs"], "everything"),
            (&["crates/advisories/src/lib.rs"], "everything"),
            (&["crates/helper/src/lib.rs"], "everything"),
            (&["crates/library-tool/src/main.rs"], "everything"),
            (&["checks-library/ssh.toml"], "everything"),
            (&["range/up.sh"], "everything"),
            (&["scripts/range-disks.sh"], "everything"),
            (&["scripts/range-programs.sh"], "everything"),
            (
                &[".github/actions/range-programs/looks/action.yml"],
                "everything",
            ),
            (&["web/src/app.tsx", "new-folder/file"], "everything"),
            (&["crates/new/src/lib.rs"], "everything"),
            (&[], "everything"),
        ] {
            assert_eq!(parts(&crates, files), want, "{files:?}");
        }
        let mut fewer = crates.clone();
        fewer.remove("record-trace");
        assert_eq!(parts(&fewer, &["docs/a.txt"]), "everything");
    }

    /// The parts that a module of `range-test` belongs to. The machines suites `copies` and `validation` and the
    /// case `copy-shelf` are in no leg of the workflow. A module that is not here can serve a case of any
    /// part, so what it reads runs at least the cases with a gateway.
    const MODULES: [(&str, &str); 6] = [
        ("setup", SETUP),
        ("feed_service", FEED),
        ("domain", ""),
        ("copies", ""),
        ("shelf", ""),
        ("validation", ""),
    ];

    /// Fault: a part builds or opens a file, and a change of that file leaves the part out.
    #[test]
    fn each_input_of_the_range_has_a_rule() {
        let root = root();
        let read = |path: &str| fs::read_to_string(root.join(path)).unwrap();
        let (crates, tracked) = (crates(), tracked(&root));
        let mut wrong = BTreeSet::new();
        // needs <reader> <part> <file>: a change of the file runs the part.
        let mut needs = |reader: &str, part: &str, file: &str| {
            let got = parts(&crates, &[file]);
            if got != "everything" && !got.split(' ').any(|p| p == part) {
                wrong.insert(format!(
                    "{reader} reads {file}, which picks {got:?} and not {part}"
                ));
            }
        };

        // The programs of the build, by the function that gives the path of one.
        let source = |name: &str| format!("crates/{name}/src/main.rs");
        let tools = read("crates/xtask/src/programs.rs");
        let (tools, _) = product(&tools);
        let mut built = BTreeSet::new();
        for call in tools.split("cargo_build(").skip(1) {
            let Some((_, list)) = call.split_once(")?;").and_then(|(c, _)| c.split_once("&["))
            else {
                continue;
            };
            let list = list.split(']').next().unwrap();
            built.extend(strings(list).into_iter().map(|(_, name)| name));
        }
        assert!(built.contains("copy-fetch"), "{built:?}");
        // The programs that the script itself starts.
        for name in ["range-test", "record-trace"] {
            assert!(built.remove(name), "{name} is in no set");
            needs("the set runner", GATEWAY, &source(name));
        }
        for name in &built {
            needs("the case build", BUILD, &source(name));
        }
        let uses = [
            (".gateway(", "gateway"),
            (".static_gateway()", "gateway"),
            (".executor()", "executor"),
            (".seawall()", "cli"),
            (".setup()", "setup"),
            (".fetch()", "fetch"),
            (".copy_fetch()", "copy-fetch"),
        ];
        let programs: BTreeSet<String> = uses.iter().map(|(_, name)| (*name).to_string()).collect();
        assert_eq!(built, programs, "a program of the build has no use here");

        // The files and the programs that the product code of each module uses.
        let mut files = Vec::new();
        rust_files(&root.join("crates/range-test/src"), &mut files);
        let mut seen = BTreeSet::new();
        for file in files {
            let path = file.strip_prefix(&root).unwrap().to_str().unwrap();
            let inner = path.strip_prefix("crates/range-test/src/").unwrap();
            let module = inner.split(['/', '.']).next().unwrap();
            let part = MODULES.iter().find(|(name, _)| *name == module);
            let part = part.map_or(GATEWAY, |(_, part)| part);
            if part.is_empty() || module == "tools" {
                continue;
            }
            let (text, _) = product(&read(path));
            for (call, name) in uses {
                if text.contains(call) {
                    seen.insert(name);
                    needs(path, part, &source(name));
                }
            }
            let folder = path.rsplit_once('/').unwrap().0;
            for (_, string) in strings(&text) {
                for start in named(&string, &[folder, ""], &tracked) {
                    let mut below = tracked.iter().filter(|f| {
                        **f == start || (start.ends_with('/') && f.starts_with(&start))
                    });
                    if let Some(file) = below.find(|file| !file.ends_with(".md") || **file == start)
                    {
                        needs(path, part, file);
                    }
                }
            }
        }
        assert!(seen.contains("fetch") && seen.contains("setup"), "{seen:?}");
        // The two exceptions of the graph hold only while nothing else uses these crates.
        let main = read("crates/range-test/src/main.rs");
        assert!(!main.contains("domain::lookup") && !main.contains("setup::parts"));

        // The packages that the scripts of the range build.
        for script in ["range/up.sh", "scripts/check-integration.sh"] {
            let text = read(script);
            let lines = text.lines().filter(|l| !l.trim_start().starts_with('#'));
            let words: Vec<&str> = lines.flat_map(str::split_whitespace).collect();
            let names = words.windows(2).filter(|w| w[0] == "-p").map(|w| w[1]);
            let names: BTreeSet<&str> = names.collect();
            assert!(names.contains("xtask"), "{script}: {names:?}");
            for name in names {
                // What builds a machine serves every part.
                let part = match (script, name) {
                    ("range/up.sh", _) => RESTARTS,
                    _ => GATEWAY,
                };
                needs(script, part, &source(name));
            }
        }
        // Fault: no job of a pull request compiles the package shelf for a release any more.
        assert!(Set::Runner.files().contains(&"seawall-copy-fetch"));

        // The rows of `READS`, which its own test keeps right.
        let mut unruled = Vec::new();
        for (name, kind, paths) in READS {
            for path in *paths {
                if *name == HELPER {
                    let mut files = tracked.iter().filter(|file| covers(path, file));
                    let file = files.find(|file| **file == **path || !file.ends_with(".md"));
                    needs("the crate helper", AARCH64, file.unwrap());
                }
                let ruled = RANGE_READS
                    .iter()
                    .map(|(rule, _)| *rule)
                    .chain(EVERYTHING)
                    .any(|rule| covers(rule, path));
                if *name == "range-test" && *kind == Kind::Shipped && !ruled {
                    unruled.push(*path);
                }
            }
        }
        assert!(unruled.is_empty(), "no rule has a part for {unruled:?}");
        assert!(
            wrong.is_empty(),
            "\n{}",
            wrong.into_iter().collect::<Vec<_>>().join("\n")
        );
    }

    /// Faults: the script takes a file for a light one that a part reads, or it does not know a part.
    #[test]
    fn the_script_has_the_same_parts_and_light_files() {
        let script = fs::read_to_string(root().join("scripts/check-integration.sh")).unwrap();
        let between = |mark: &str| {
            let (_, text) = script.split_once(&format!("# {mark}: begin\n")).unwrap();
            text.split_once(&format!("# {mark}: end\n")).unwrap().0
        };
        let table = between("The cases of each part");
        let table = table.split('\'').nth(1).unwrap();
        let names: Vec<&str> = table
            .lines()
            .map(|line| line.split(' ').next().unwrap())
            .collect();
        assert_eq!(names, [&PARTS[..], &["domain"]].concat());

        let list = between("Not light, because the range reads them");
        let list = list.split(')').next().unwrap();
        let light: BTreeSet<&str> = list
            .split(['|', ' ', '\n'])
            .filter(|w| !w.is_empty())
            .collect();
        let crates = crates();
        let helper = READS.iter().filter(|(name, _, _)| *name == HELPER);
        let read: BTreeSet<&str> = RANGE_READS
            .iter()
            .map(|(path, _)| *path)
            .chain(helper.flat_map(|(_, _, paths)| paths.iter().copied()))
            .filter(|path| path.ends_with(".md") || path.starts_with("docs/"))
            .filter(|path| !parts(&crates, &[path]).is_empty())
            .collect();
        assert_eq!(light, read);
    }
}
