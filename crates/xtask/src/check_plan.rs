//! `xtask check-plan`: which steps of `scripts/check.sh` a change can affect, and which test programs.
//!
//! The rules are the tables of this file. A changed file that no rule names gives everything, so a
//! forgotten rule costs time and hides nothing. The test
//! `each_file_that_a_crate_reads_has_a_rule` finds a crate that reads a file outside its folder
//! without a rule in `READS`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

/// The last line of a plan. `scripts/check.sh` runs everything when it is missing.
const LAST_LINE: &str = "plan complete";

/// A change of one of these runs everything. A path that ends in `/` is a folder.
const EVERYTHING: [&str; 7] = [
    ".github/workflows/",
    "Cargo.lock",
    "Cargo.toml",
    // check.sh runs this program in several steps, the plan among them.
    "crates/xtask/",
    "rust-toolchain.toml",
    "scripts/check.sh",
    "scripts/lib/",
];

/// The files that no crate rule has to name, because a step that always runs reads them:
/// `gitleaks` and `docs`, or `shell-tests`, where each test has its own line of paths.
const ALWAYS_READ: [&str; 6] = [
    ".gitleaks.toml",
    "helper/",
    "llms.txt",
    "packaging/",
    "range/",
    "scripts/",
];

/// The file of the program that the step `web` reads: `web/test/serve.mjs` takes a line of it.
const WEB_SERVER: &str = "crates/web/src/server.rs";

/// The crates of the step `test-ranges`, as `hook_crates` of `scripts/check.sh` names them.
const RANGE_CRATES: [&str; 6] = ["cli", "domain", "gateway", "https", "lookup", "range-stubs"];

/// The test programs of these crates that `READS` selects alone and that do not use the feature
/// `test-ranges`, so a change that selects only them leaves the step out. A program that is missing
/// here starts the step, which costs time and hides nothing.
const NO_RANGE_TESTS: [&str; 4] = [
    "domain/ct_tests",
    "domain/generated_tests",
    "domain/policy_use",
    "range-stubs/stub_ct_tests",
];

/// How a crate reads files outside its folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// The product code or the build script. The crate is affected, and each crate that depends on it.
    Shipped,
    /// Only these test programs, or every test of the crate when the list is empty. A crate that
    /// depends on this one never compiles its tests, so it is not affected.
    Tests(&'static [&'static str]),
}
use Kind::{Shipped, Tests};

const SKIP: &str = "crates/cli/tests/support/skip.rs";
const SCRIPT: &str = "crates/cli/tests/support/script.rs";

/// What a crate reads outside its folder: the crate, how, and the paths. A path that ends in `/` is
/// a folder. `CONTRIBUTING.md`, "A file that a crate reads", says how to add a row.
#[rustfmt::skip]
pub(crate) const READS: &[(&str, Kind, &[&str])] = &[
    ("advisories", Tests(&["releases_tests"]), &["docs/designs/check_library_advisories.md"]),
    ("checks", Shipped, &["checks-library/"]),
    ("checks", Tests(&[]), &["crates/protocol/tests/fixtures/"]),
    ("checks", Tests(&["facts_firewall"]), &["helper/install.md"]),
    ("checks", Tests(&["format_tests"]), &["docs/designs/check_library.md", "docs/designs/seawall.md"]),
    ("checks", Tests(&["library_tests"]), &["range/README.md", "range/machines.toml"]),
    ("checks", Tests(&["mapping_tests"]), &["docs/designs/check_library_catalogue.md"]),
    ("checks", Tests(&["nuclei_templates", "outside_library_tests"]), &["docs/designs/domain_assessment.md"]),
    ("checks", Tests(&["osv_tests"]), &["range/machines.toml"]),
    ("checks", Tests(&["plant_tests"]), &["range/machines.toml", "range/plants.toml"]),
    ("cli", Tests(&["cli_tests"]), &[
        "crates/evidence/tests/sample/", "crates/gateway/tests/support/", "crates/model/tests/fixtures/",
        "scripts/verify_chain.py",
    ]),
    ("copy-rules", Tests(&["tree_tests"]), &[SKIP]),
    ("data-tool", Shipped, &["checks-library/nuclei/", "checks-library/providers/"]),
    ("data-tool", Tests(&["nuclei_templates_tests", "providers_tests"]), &[SKIP]),
    ("domain", Shipped, &["checks-library/providers/"]),
    ("domain", Tests(&["domain"]), &["docs/designs/domain_assessment.md"]),
    ("domain", Tests(&["ct_tests", "generated_tests"]), &["range/domain/fixtures/"]),
    ("domain", Tests(&["dns_tests"]), &["crates/gateway/tests/support/clock.rs"]),
    // It reads the source of every crate.
    ("domain", Tests(&["policy_use"]), &["crates/"]),
    ("domain", Tests(&["state_tests"]), &["crates/evidence/tests/sample/"]),
    ("evidence", Tests(&["audit_tests"]), &[SKIP]),
    ("evidence", Tests(&["chain_tests"]), &["docs/evidence-schema.md"]),
    ("executor", Tests(&["executor_tests"]), &[
        "crates/gateway/tests/support/backlog.rs", "crates/helper/", "helper/SHA256SUMS.previous",
    ]),
    ("fetch", Tests(&["fetch", "seawall_fetch"]), &["packaging/config.toml"]),
    ("fetch", Tests(&["fetch_tests"]), &[SKIP, "crates/gateway/tests/support/closed_port.rs"]),
    ("fetch", Tests(&[]), &["crates/advisories/tests/fixtures/"]),
    // The sums of helper/SHA256SUMS, which Git ignores, come from the sources of the helper.
    ("gateway", Shipped, &["crates/helper/", "helper/SHA256SUMS.previous"]),
    ("gateway", Tests(&["gateway", "seawall_gatewayd"]), &[
        SKIP, "checks-library/ssh.toml", "crates/domain/tests/fixtures/", "crates/protocol/tests/fixtures/",
        "packaging/approvers", "packaging/approvers-revoked", "packaging/config.toml",
    ]),
    ("gateway", Tests(&["domain_tests"]), &["checks-library/"]),
    ("gateway", Tests(&["gateway_tests"]), &[SKIP, "range/plants.toml"]),
    ("gateway", Tests(&[]), &["scripts/verify_chain.py"]),
    ("helper", Tests(&["helper", "seawall_helper"]), &[
        SKIP, "crates/protocol/tests/", "helper/seawall-fix-ssh@.service",
    ]),
    ("helper", Tests(&["binary"]), &[SKIP]),
    ("helper", Tests(&["refused_input"]), &["docs/designs/check_library.md"]),
    ("helper", Tests(&["runner_only", "units"]), &["helper/"]),
    ("https", Tests(&["client_tests"]), &["crates/fetch/tests/support/server.rs"]),
    ("library-tool", Shipped, &["range/machines.toml", "range/plants.toml"]),
    ("lookup", Tests(&["source_tests"]), &["crates/fetch/tests/support/server.rs"]),
    ("modeld", Tests(&["modeld_tests"]), &["crates/gateway/tests/support/closed_port.rs"]),
    ("protocol", Tests(&["protocol"]), &["helper/seawall-firewall.service"]),
    // It reads the source of every crate.
    ("protocol", Tests(&["names_tests"]), &["crates/"]),
    ("protocol", Tests(&["pam_tests", "tables_tests"]), &["docs/designs/check_library_catalogue.md"]),
    ("protocol", Tests(&["tables_tests"]), &["crates/checks/tests/fixtures/range/", "helper/install.md"]),
    ("range-stubs", Tests(&["range_files_tests"]), &["range/domain/config/", "range/domain/zones/"]),
    ("range-stubs", Tests(&["stub_ct_tests"]), &["checks-library/outside/labels.txt", "range/domain/fixtures/"]),
    // No crate depends on this one, so its rule needs no names of tests.
    ("range-test", Shipped, &[
        SCRIPT, "checks-library/", "crates/advisories/tests/fixtures/", "crates/cli/src/commands/uninstall.rs",
        "crates/gateway/src/health.rs", "crates/gateway/tests/support/", "crates/helper/",
        "crates/record-trace/tests/fixtures/", "docs/install.md", "docs/threat-model.md", "helper/", "packaging/",
        "range/domain/", "range/machines.toml", "range/plants.toml", "scripts/verify_chain.py",
    ]),
    ("range-test", Tests(&["seawall_range_test"]), &["scripts/check-integration.sh"]),
    ("record-trace", Tests(&["seawall_record_trace"]), &[
        "docs/runs/fixes/", "specs/Record.conform.cfg", "specs/SignedPlans.conform.cfg",
    ]),
    ("setup", Shipped, &["helper/"]),
    ("web", Tests(&["web"]), &["crates/evidence/tests/sample/", "docs/evidence-schema.md", "web/test/answers/"]),
    ("web", Tests(&["fold_tests"]), &["docs/runs/signed-plans/"]),
    // The digest of the helper's sources, which the build script of the gateway takes, and the edits of the changed
    // gateway in programs.rs.
    ("xtask", Shipped, &[
        "checks-library/packages.toml", "crates/gateway/src/health.rs", "crates/helper/", "crates/protocol/",
        "helper/SHA256SUMS.release",
    ]),
    ("xtask", Tests(&["cc_wrapper"]), &[SCRIPT]),
    // The tests of programs.rs apply its edits. The tests of inputs.rs, of range_plan.rs and of this file read the source of every crate, and those of
    // range_digest.rs the scripts of the range.
    ("xtask", Tests(&["xtask"]), &["checks-library/packages.toml", "crates/", "range/", "scripts/"]),
];

/// A crate of the workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Crate {
    /// Relative to the root of the repository, with `/` at its end.
    pub(crate) folder: String,
    /// The crates of the workspace that it depends on, of every kind.
    pub(crate) dependencies: Vec<String>,
    /// Those of them that are no dev dependency, so that its programs hold them.
    pub(crate) shipped: Vec<String>,
}

pub(crate) type Crates = BTreeMap<String, Crate>;

/// Reads the lines of `crate_graph` in `scripts/lib/crates.sh`: the name, the folder, the
/// dependencies of every kind and those that are no dev dependency.
pub(crate) fn parse_crates(text: &str) -> Result<Crates, String> {
    let mut crates = Crates::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        let [name, folder, dependencies, shipped] = fields[..] else {
            return Err(format!("a crate line without 4 fields: {line}"));
        };
        if name.is_empty() || folder.is_empty() || folder.starts_with('/') {
            return Err(format!("a crate line without a name or a folder: {line}"));
        }
        let names = |field: &str| {
            let names = field.split(' ').filter(|d| !d.is_empty());
            names.map(str::to_string).collect()
        };
        let found = Crate {
            folder: format!("{folder}/"),
            dependencies: names(dependencies),
            shipped: names(shipped),
        };
        if crates.insert(name.to_string(), found).is_some() {
            return Err(format!("two crates have the name {name}"));
        }
    }
    let unknown = crates
        .values()
        .flat_map(|c| c.dependencies.iter().chain(&c.shipped))
        .find(|d| !crates.contains_key(*d));
    match unknown {
        _ if crates.is_empty() => Err("no crates".to_string()),
        Some(name) => Err(format!("a crate depends on {name}, which has no line")),
        None => Ok(crates),
    }
}

/// Whether a path of a rule, a file or a folder with `/` at its end, covers a file.
pub(crate) fn covers(rule: &str, file: &str) -> bool {
    file == rule || (rule.ends_with('/') && file.starts_with(rule))
}

/// Whether the file is a manifest. A change of one changes the graph of the crates.
pub(crate) fn is_manifest(file: &str) -> bool {
    file.rsplit('/').next() == Some("Cargo.toml")
}

/// Whether a change of the file runs everything by a rule.
fn gives_everything(file: &str) -> bool {
    is_manifest(file) || EVERYTHING.iter().any(|rule| covers(rule, file))
}

/// What a change runs.
#[derive(Debug, PartialEq, Eq)]
enum Plan {
    /// Every step and every test, with the reason.
    Everything(String),
    Selected {
        /// Each step with the reason why it runs, or `Err` with the reason why not.
        steps: Vec<(&'static str, Result<String, String>)>,
        /// The test programs: `<crate>` for all of a crate, or `<crate>/<program>`.
        programs: BTreeSet<String>,
    },
}

/// Decides what a change of the files runs.
fn plan(crates: &Crates, reads: &[(&str, Kind, &[&str])], files: &[&str]) -> Plan {
    if files.is_empty() {
        return Plan::Everything("no file differs from the merge base".to_string());
    }
    // The first changed file that a step without a crate reads.
    let (mut deny, mut shellcheck, mut specs, mut web) = (None, None, None, None);
    let mut affected: BTreeSet<&str> = BTreeSet::new();
    let mut programs: BTreeSet<String> = BTreeSet::new();
    for &file in files {
        // No code reads the Markdown of a crate, so only a rule with the name of the file counts for it.
        let is_text = file.starts_with("crates/") && file.ends_with(".md");
        if gives_everything(file) && !is_text {
            return Plan::Everything(format!("{file} changed"));
        }
        let mut known = file.ends_with(".md") || ALWAYS_READ.iter().any(|rule| covers(rule, file));
        if let Some((name, _)) = crates.iter().find(|(_, c)| covers(&c.folder, file)) {
            if !is_text {
                affected.insert(name);
            }
            known = true;
        }
        for (name, kind, paths) in reads {
            if !paths
                .iter()
                .any(|rule| covers(rule, file) && (!is_text || *rule == file))
            {
                continue;
            }
            // A rule for all of crates/ says nothing about a folder that is no crate.
            known |= !file.starts_with("crates/");
            match kind {
                Shipped => {
                    affected.insert(name);
                }
                Tests([]) => {
                    programs.insert((*name).to_string());
                }
                Tests(some) => programs.extend(some.iter().map(|p| format!("{name}/{p}"))),
            }
        }
        for (reader, reads) in [
            (&mut deny, file == "deny.toml"),
            (&mut specs, file.starts_with("specs/")),
            (&mut web, file.starts_with("web/") || file == WEB_SERVER),
        ] {
            if reads {
                known = true;
                reader.get_or_insert(file);
            }
        }
        if file.ends_with(".sh") {
            shellcheck.get_or_insert(file);
        }
        if !known {
            return Plan::Everything(format!("no rule of xtask check-plan names {file}"));
        }
    }
    // Every crate that depends on an affected crate is affected.
    loop {
        let more: Vec<&str> = crates
            .iter()
            .filter(|(name, c)| {
                !affected.contains(name.as_str())
                    && c.dependencies.iter().any(|d| affected.contains(d.as_str()))
            })
            .map(|(name, _)| name.as_str())
            .collect();
        if more.is_empty() {
            break;
        }
        affected.extend(more);
    }
    // All tests of a crate take in its single programs.
    programs.extend(affected.iter().map(|name| (*name).to_string()));
    let whole = programs.clone();
    programs.retain(|p| {
        p.split_once('/')
            .is_none_or(|(name, _)| !whole.contains(name))
    });

    let has_tests = |name: &str| programs.iter().any(|p| p.split('/').next() == Some(name));
    let when = |runs: bool, yes: &str, no: &str| {
        if runs {
            Ok(yes.to_string())
        } else {
            Err(no.to_string())
        }
    };
    let changed = |file: Option<&str>, no: &str| {
        file.map(|file| format!("{file} changed"))
            .ok_or_else(|| no.to_string())
    };
    let rust = when(
        !programs.is_empty(),
        "a Rust test can change",
        "no Rust test can change",
    );
    let steps = vec![
        ("helper-build", rust.clone()),
        ("clippy", rust.clone()),
        ("test", rust),
        (
            "deny",
            changed(deny, "deny.toml and the manifests did not change"),
        ),
        ("shellcheck", changed(shellcheck, "no shell script changed")),
        ("specs", changed(specs, "nothing in specs/ changed")),
        (
            "test-faults",
            when(
                has_tests("gateway"),
                "a test of gateway can change",
                "no test of gateway can change",
            ),
        ),
        (
            "cli-check",
            when(
                affected.contains("cli"),
                "the crate cli can change",
                "the crate cli cannot change",
            ),
        ),
        (
            "test-ranges",
            when(
                programs.iter().any(|p| {
                    RANGE_CRATES.contains(&p.split('/').next().unwrap_or(p))
                        && !NO_RANGE_TESTS.contains(&p.as_str())
                }),
                "a test of a crate with test-ranges can change",
                "no test of a crate with test-ranges can change",
            ),
        ),
        ("feature-leak", Err("no manifest changed".to_string())),
        ("web", changed(web, "nothing that the page reads changed")),
    ];
    Plan::Selected { steps, programs }
}

/// The text that `scripts/check.sh` reads.
fn text(plan: &Plan) -> String {
    let mut out = String::new();
    match plan {
        Plan::Everything(reason) => {
            let _ = writeln!(out, "everything: {reason}");
        }
        Plan::Selected { steps, programs } => {
            for (step, verdict) in steps {
                let _ = match verdict {
                    Ok(reason) => writeln!(out, "run {step}: {reason}"),
                    Err(reason) => writeln!(out, "skip {step}: {reason}"),
                };
            }
            for program in programs {
                let _ = writeln!(out, "program {program}");
            }
        }
    }
    out + LAST_LINE + "\n"
}

/// The two files that a script writes for a plan: the crates and the changed files.
pub(crate) fn read_input(crates: &Path, files: &Path) -> Result<(Crates, Vec<String>), String> {
    let read = |path: &Path| {
        fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
    };
    let crates = parse_crates(&read(crates)?)?;
    let files = read(files)?;
    let files = files.lines().filter(|file| !file.is_empty());
    Ok((crates, files.map(str::to_string).collect()))
}

/// The plan for the two files that `scripts/check.sh` writes.
pub fn check_plan(crates: &Path, files: &Path) -> Result<String, String> {
    let (crates, files) = read_input(crates, files)?;
    let files: Vec<&str> = files.iter().map(String::as_str).collect();
    Ok(text(&plan(&crates, READS, &files)))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::inputs::tests::{rust_files, shipped};
    use std::path::PathBuf;
    use std::process::Command;

    pub(crate) fn root() -> PathBuf {
        fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap()
    }

    /// The string literals of Rust source, each with the text of its line before it. Comments and
    /// character literals are left out.
    pub(crate) fn strings(text: &str) -> Vec<(String, String)> {
        let bytes = text.as_bytes();
        let (mut found, mut i, mut line) = (Vec::new(), 0, 0);
        while i < bytes.len() {
            match bytes[i] {
                b'\n' => line = i + 1,
                b'/' if bytes.get(i + 1) == Some(&b'/') => {
                    i += text[i..].find('\n').unwrap_or(text.len() - i);
                    continue;
                }
                b'/' if bytes.get(i + 1) == Some(&b'*') => {
                    i += text[i..].find("*/").unwrap_or(text.len() - i - 2) + 2;
                    continue;
                }
                b'\'' if bytes.get(i + 1) == Some(&b'\\') => {
                    i += 3 + text[i + 3..].find('\'').unwrap() + 1;
                    continue;
                }
                b'\'' if bytes.get(i + 2) == Some(&b'\'') => {
                    i += 3;
                    continue;
                }
                b'"' => {
                    let before = text[line.min(i)..i].to_string();
                    let hashes = before.bytes().rev().take_while(|b| *b == b'#').count();
                    let raw = before[..before.len() - hashes].ends_with('r');
                    let start = i + 1;
                    if raw {
                        let end = format!("\"{}", "#".repeat(hashes));
                        i = start + text[start..].find(&end).unwrap();
                    } else {
                        i = start;
                        while bytes[i] != b'"' {
                            i += if bytes[i] == b'\\' { 2 } else { 1 };
                        }
                    }
                    found.push((before, text[start..i].to_string()));
                }
                _ => {}
            }
            i += 1;
        }
        found
    }

    /// The text without its tests, as `shipped` gives it, also for `#[cfg(all(test, ...))]` and for a
    /// module with a visibility.
    pub(crate) fn product(text: &str) -> (String, Vec<String>) {
        let lines = text.lines().map(|line| {
            let item = line.trim_start();
            let indent = &line[..line.len() - item.len()];
            if item.starts_with("#[cfg(all(test,") {
                format!("{indent}#[cfg(test)]\n")
            } else if let Some((_, module)) = item
                .split_once(") mod ")
                .filter(|_| item.starts_with("pub("))
            {
                format!("{indent}mod {module}\n")
            } else {
                format!("{line}\n")
            }
        });
        shipped(&lines.collect::<String>())
    }

    /// Strings of a test that look like the path of a file and are none: the crate and the string.
    const NO_READ: [(&str, &str); 3] = [
        ("protocol", "../web"),
        ("xtask", ".gitignore"),
        ("xtask", "README.md"),
    ];

    /// Files that sort paths and read none of them.
    const SORT_PATHS: [&str; 4] = [
        "crates/xtask/src/check_plan.rs",
        "crates/xtask/src/range_digest.rs",
        "crates/xtask/src/range_plan.rs",
        "crates/xtask/src/test_lines.rs",
    ];

    /// The path from the root, with its `.` and `..` parts taken out. `None` when it leaves the root.
    fn resolve(folder: &str, path: &str) -> Option<String> {
        let mut parts: Vec<&str> = folder.split('/').filter(|p| !p.is_empty()).collect();
        for part in path.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    parts.pop()?;
                }
                _ => parts.push(part),
            }
        }
        Some(parts.join("/"))
    }

    /// What a string names, seen from one of the folders: a file of Git, or the start of the paths of
    /// some, such as a folder or a name that the code puts together.
    pub(crate) fn named(text: &str, folders: &[&str], tracked: &BTreeSet<String>) -> Vec<String> {
        let some_start_with = |start: &str| {
            let next = tracked.range(start.to_string()..).next();
            next.is_some_and(|file| file.starts_with(start))
        };
        // The start of a format! or a concat! with CARGO_MANIFEST_DIR.
        let text = match text.strip_prefix('{').and_then(|t| t.split_once('}')) {
            Some((_, rest)) => rest,
            None => text,
        };
        let (text, is_cut) = match text.split_once('{') {
            Some((text, _)) => (text, true),
            None => (text, text.ends_with(|c: char| !c.is_alphanumeric())),
        };
        // The way to the root, or to a folder above, names no file.
        if text.split('/').all(|part| matches!(part, "" | "." | "..")) {
            return Vec::new();
        }
        let top = text.split('/').next().unwrap();
        let from_root = !top.is_empty()
            && (text.contains('/') || top.contains('.'))
            && (tracked.contains(top) || some_start_with(&format!("{top}/")));
        if !text.starts_with("../") && !text.starts_with("/../") && !from_root {
            return Vec::new();
        }
        let mut found = Vec::new();
        for folder in folders {
            let Some(mut path) = resolve(folder, text) else {
                continue;
            };
            // Git ignores the sums, which come from the sources of the helper.
            if path.starts_with("helper/SHA256SUMS") && !tracked.contains(&path) {
                path = "crates/helper".to_string();
            }
            if !path.is_empty() && !tracked.contains(&path) && (!is_cut || text.ends_with('/')) {
                path.push('/');
            }
            if !path.is_empty() && some_start_with(&path) {
                found.push(path);
            }
        }
        found
    }

    /// The files of Git.
    pub(crate) fn tracked(root: &Path) -> BTreeSet<String> {
        let mut git = Command::new("git");
        git.args(["ls-files", "-z"]).current_dir(root);
        // Inside the pre-push hook, these variables point at another place.
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("GIT_") {
                git.env_remove(name);
            }
        }
        let out = git.output().unwrap();
        assert!(out.status.success());
        let files = String::from_utf8(out.stdout).unwrap();
        let files = files.split('\0').filter(|f| !f.is_empty());
        files.map(str::to_string).collect()
    }

    /// Fault: a crate reads a file outside its folder that no rule names, so a change of that file
    /// leaves a test out. A path that code puts together from parts is not seen, such as a loop over
    /// the folders of all crates. The merge queue runs everything and covers that.
    #[test]
    fn each_file_that_a_crate_reads_has_a_rule() {
        let root = root();
        let tracked = tracked(&root);
        let mut wrong = BTreeSet::new();
        for (name, _, paths) in READS {
            for path in *paths {
                if !tracked.iter().any(|file| covers(path, file)) {
                    wrong.insert(format!("{name}: no file is at the path {path} of its rule"));
                }
            }
        }
        for entry in fs::read_dir(root.join("crates")).unwrap() {
            let dir = entry.unwrap().path();
            if !dir.join("Cargo.toml").is_file() {
                continue;
            }
            let name = dir.file_name().unwrap().to_str().unwrap().to_string();
            check_crate(&root, &name, &tracked, &mut wrong);
        }
        assert!(
            wrong.is_empty(),
            "\n{}",
            wrong.into_iter().collect::<Vec<_>>().join("\n")
        );
    }

    fn check_crate(
        root: &Path,
        name: &str,
        tracked: &BTreeSet<String>,
        wrong: &mut BTreeSet<String>,
    ) {
        let own = format!("crates/{name}/");
        let dir = root.join(&own);
        let relative = |path: &Path| {
            path.strip_prefix(root)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string()
        };
        // The programs that hold the tests in src/: the library, and each program or the only one.
        let manifest = fs::read_to_string(dir.join("Cargo.toml")).unwrap();
        let programs = manifest.split("[[bin]]").skip(1);
        let mut in_src: Vec<String> = programs
            .map(|t| t.split("name = \"").nth(1).unwrap())
            .map(|t| t.split('"').next().unwrap().replace('-', "_"))
            .collect();
        if in_src.is_empty() || dir.join("src/lib.rs").is_file() {
            in_src.push(name.replace('-', "_"));
        }

        let mut all = Vec::new();
        rust_files(&dir, &mut all);
        // Each file, the file of this crate that takes it in, and whether that is a test.
        let mut files: Vec<(String, String)> =
            all.iter().map(|f| (relative(f), relative(f))).collect();
        let texts: BTreeMap<String, (String, Vec<String>)> = files
            .iter()
            .map(|(f, _)| {
                (
                    f.clone(),
                    product(&fs::read_to_string(root.join(f)).unwrap()),
                )
            })
            .collect();
        let test_modules: BTreeSet<&str> = texts
            .values()
            .flat_map(|t| &t.1)
            .map(String::as_str)
            .collect();
        let programs: BTreeSet<String> = files
            .iter()
            .filter_map(|(f, _)| f.strip_prefix(&format!("{own}tests/"))?.strip_suffix(".rs"))
            .filter(|f| !f.contains('/'))
            .map(str::to_string)
            .chain(in_src.iter().cloned())
            .collect();
        for (_, kind, _) in READS.iter().filter(|r| r.0 == name) {
            if let Tests(some) = kind {
                for program in some.iter().filter(|p| !programs.contains(**p)) {
                    wrong.insert(format!("{name}: no test program {program} of its rule"));
                }
            }
        }

        let mut next = 0;
        while let Some((file, from)) = files.get(next).cloned() {
            next += 1;
            if SORT_PATHS.contains(&file.as_str()) {
                continue;
            }
            let text = fs::read_to_string(root.join(&file)).unwrap();
            let product = match texts.get(&from) {
                _ if from != file => String::new(),
                Some((text, _)) => text.clone(),
                None => String::new(),
            };
            let inner = from.strip_prefix(&own).unwrap();
            let is_test_file = !(inner == "build.rs" || inner.starts_with("src/"))
                || Path::new(inner)
                    .with_extension("")
                    .iter()
                    .any(|p| test_modules.contains(p.to_str().unwrap()));
            let in_product: BTreeSet<String> = strings(&product).into_iter().map(|s| s.1).collect();
            let folder = file.rsplit_once('/').unwrap().0;
            for (before, string) in strings(&text) {
                let includes = ["include_str!(", "include_bytes!(", "include!(", "#[path = "]
                    .iter()
                    .any(|start| before.contains(start));
                if NO_READ.contains(&(name, &string)) {
                    continue;
                }
                let folders = [folder, own.as_str(), ""];
                let mut reads = named(&string, &folders, tracked);
                if includes && string.starts_with("../") && reads.is_empty() {
                    wrong.insert(format!("{file}: {string} is no file of the repository"));
                }
                reads.retain(|read| !read.starts_with(&own));
                if before.contains("#[path = ") {
                    // A mod.rs brings the files of its folder.
                    for read in &mut reads {
                        if let Some(folder) = read.strip_suffix("mod.rs") {
                            *read = folder.to_string();
                        }
                        for file in tracked.iter().filter(|f| f.starts_with(read.as_str())) {
                            if file.ends_with(".rs") && !files.iter().any(|(f, _)| f == file) {
                                files.push((file.clone(), from.clone()));
                            }
                        }
                    }
                }
                let is_shipped = !is_test_file && in_product.contains(&string);
                let has_rule = |file: &str| {
                    gives_everything(file)
                        || READS.iter().any(|(krate, kind, paths)| {
                            *krate == name
                                && paths.iter().any(|path| covers(path, file))
                                && match kind {
                                    Shipped => true,
                                    _ if is_shipped => false,
                                    Tests([]) => true,
                                    Tests(some) => match inner.strip_prefix("tests/") {
                                        Some(test) => some
                                            .iter()
                                            .any(|p| Some(*p) == test.strip_suffix(".rs")),
                                        None => in_src.iter().all(|p| some.contains(&p.as_str())),
                                    },
                                }
                        })
                };
                for read in reads {
                    let mut files = tracked.iter().filter(|file| match tracked.contains(&read) {
                        true => **file == read,
                        false => file.starts_with(&read) && !file.starts_with(&own),
                    });
                    if let Some(file) = files.find(|file| !has_rule(file)) {
                        let kind = if is_shipped { "Shipped" } else { "Tests" };
                        wrong.insert(format!(
                            "{name}: {from} reads {read}, and no rule of the kind {kind} names {file}"
                        ));
                    }
                }
            }
        }
    }

    /// Faults: a dependent through a build or dev dependency is missed, a read of a test reaches a
    /// dependent, a named program is missed, or a file without a rule does not give everything.
    #[test]
    fn a_change_reaches_the_crates_that_can_see_it() {
        let crates = parse_crates(
            "low\tcrates/low\t\t\nmid\tcrates/mid\tlow\t\ngateway\tcrates/gateway\tmid\tmid\n\
             cli\tcrates/cli\tgateway\tgateway\nalone\tcrates/alone\t\t\ndomain\tcrates/domain\t\t\n",
        )
        .unwrap();
        let reads: &[(&str, Kind, &[&str])] = &[
            ("mid", Shipped, &["data/"]),
            ("mid", Tests(&["one", "two"]), &["docs/a.md", "crates/"]),
            ("mid", Tests(&[]), &["docs/b.md", "crates/alone/named.md"]),
            ("domain", Tests(&["policy_use"]), &["docs/c.md"]),
            ("domain", Tests(&["dns_tests"]), &["docs/d.md"]),
        ];
        // The changed files, then the steps that run with the programs, or the reason for everything.
        type Row<'a> = (&'a [&'a str], Result<(&'a str, &'a str), &'a str>);
        let rust = "helper-build clippy test";
        let gate = "helper-build clippy test test-faults cli-check test-ranges";
        let rows: &[Row] = &[
            (&["crates/low/src/a.rs"], Ok((gate, "cli gateway low mid"))),
            (
                &["data/x", "deny.toml"],
                Ok((
                    "helper-build clippy test deny test-faults cli-check test-ranges",
                    "cli gateway mid",
                )),
            ),
            (&["crates/alone/a"], Ok((rust, "alone mid/one mid/two"))),
            (&["docs/a.md"], Ok((rust, "mid/one mid/two"))),
            (&["docs/a.md", "docs/b.md"], Ok((rust, "mid"))),
            (&["README.md"], Ok(("", ""))),
            // The Markdown of a crate, which only a rule with its name reads.
            (
                &["crates/low/README.md", "crates/xtask/README.md"],
                Ok(("", "")),
            ),
            (&["crates/alone/named.md"], Ok((rust, "mid"))),
            // A single program of a crate with test-ranges, without the feature and with it.
            (&["docs/c.md"], Ok((rust, "domain/policy_use"))),
            (
                &["docs/d.md"],
                Ok(("helper-build clippy test test-ranges", "domain/dns_tests")),
            ),
            (&["range/a.sh", "specs/b"], Ok(("shellcheck specs", ""))),
            (&["web/src/a.ts"], Ok(("web", ""))),
            (
                &["README.md", "new/file"],
                Err("no rule of xtask check-plan names new/file"),
            ),
            (
                &["crates/new/src/a.rs"],
                Err("no rule of xtask check-plan names crates/new/src/a.rs"),
            ),
            (
                &["crates/low/Cargo.toml"],
                Err("crates/low/Cargo.toml changed"),
            ),
            // Without their rows in EVERYTHING, the rules for scripts/ and crates/ select a part.
            (&["scripts/check.sh"], Err("scripts/check.sh changed")),
            (&["scripts/lib/a.sh"], Err("scripts/lib/a.sh changed")),
            (
                &["crates/xtask/src/a.rs"],
                Err("crates/xtask/src/a.rs changed"),
            ),
            (&[], Err("no file differs from the merge base")),
        ];
        for (files, want) in rows {
            let got = match plan(&crates, reads, files) {
                Plan::Everything(reason) => Err(reason),
                Plan::Selected { steps, programs } => {
                    let runs = steps
                        .iter()
                        .filter(|(_, v)| v.is_ok())
                        .map(|(step, _)| *step);
                    let programs: Vec<&str> = programs.iter().map(String::as_str).collect();
                    Ok((runs.collect::<Vec<_>>().join(" "), programs.join(" ")))
                }
            };
            let want = want
                .map(|(steps, programs)| (steps.to_string(), programs.to_string()))
                .map_err(str::to_string);
            assert_eq!(got, want, "{files:?}");
        }
        // A graph that is cut off gives no plan.
        assert!(parse_crates("").is_err());
        assert!(parse_crates("mid\tcrates/mid\tlow\t\n").is_err());
    }

    /// Fault: a program of `NO_RANGE_TESTS` starts to use the feature, so a change that selects only
    /// that program leaves its tests with the feature out.
    #[test]
    fn the_programs_without_range_tests_do_not_name_the_feature() {
        for program in NO_RANGE_TESTS {
            let (krate, name) = program.split_once('/').unwrap();
            let mut files = vec![root().join(format!("crates/{krate}/tests/{name}.rs"))];
            let mut next = 0;
            while let Some(file) = files.get(next).cloned() {
                next += 1;
                let text = fs::read_to_string(&file).unwrap();
                assert!(!text.contains("test-ranges"), "{program}: {file:?}");
                let folder = file.parent().unwrap();
                let mut path = None;
                for line in text.lines().map(str::trim) {
                    if let Some(at) = line.strip_prefix("#[path = \"") {
                        path = at.strip_suffix("\"]").map(|at| folder.join(at));
                    } else if let Some(module) = line
                        .strip_prefix("mod ")
                        .and_then(|line| line.strip_suffix(';'))
                    {
                        let one = folder.join(format!("{module}.rs"));
                        let named = path.take().unwrap_or_else(|| match one.is_file() {
                            true => one,
                            false => folder.join(module).join("mod.rs"),
                        });
                        files.push(named);
                    }
                }
            }
        }
    }

    /// Fault: a crate joins the step `test-ranges` and not `RANGE_CRATES`, so a change that selects
    /// only the tests of that crate leaves the step out.
    #[test]
    fn the_range_crates_are_those_of_check_sh() {
        let script = fs::read_to_string(root().join("scripts/check.sh")).unwrap();
        let (_, list) = script.split_once("hook_crates=(").unwrap();
        let (list, _) = list.split_once(')').unwrap();
        let words: Vec<&str> = list.split_whitespace().collect();
        let mut packages: Vec<&str> = words
            .windows(2)
            .filter(|pair| pair[0] == "-p")
            .map(|pair| pair[1])
            .collect();
        packages.sort_unstable();
        assert_eq!(packages, RANGE_CRATES);
    }
}
