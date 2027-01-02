//! `xtask range-digest`: the digest of everything that one leg of the workflow `integration` uses, for
//! `scripts/range-record.sh`. It is for a record only, and nothing decides with it whether a leg runs.
//!
//! Two legs with the same digest ran the same cases with the same inputs. The rules are the other way
//! round than in `range_plan.rs`: every file of the commit counts, unless a rule says that the leg cannot
//! read it. So a file that nobody thought of changes the digest of every leg.
//!
//! The helper counts by its bytes, because its build is reproducible: the job `helper-compare` of
//! `ci.yml` compares the bytes of two systems. Nothing proves that for the other programs of a leg, so
//! they count by the sources of the crates that they are built from.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::check_plan::{Crate, Crates, Kind, READS, covers, is_manifest, parse_crates};
use crate::inputs::{self, Verdict};
use crate::range_plan::{AARCH64, HELPER, parts_of};
use crate::sha256_hex;

/// The script with the table of the parts.
const SCRIPT: &str = "scripts/check-integration.sh";

/// The files that no leg starts or reads, although `range-plan` runs everything for them or has only a
/// rule for their whole folder. A new script and a new workflow are not here, so they count.
const NEVER: [&str; 18] = [
    ".github/workflows/advisory-feeds.yml",
    ".github/workflows/ci.yml",
    ".github/workflows/copies.yml",
    ".github/workflows/drift.yml",
    ".github/workflows/release.yml",
    "scripts/advisory-feeds.sh",
    "scripts/check-comment.sh",
    "scripts/check-parts.sh",
    "scripts/check.sh",
    "scripts/check_docs.py",
    "scripts/drift.sh",
    "scripts/fetch-pinned.sh",
    "scripts/helper-sums.sh",
    "scripts/merge.sh",
    "scripts/range_records.py",
    "scripts/rebase-clean.sh",
    "scripts/setup-hooks.sh",
    "scripts/tests/",
];

/// The sources that the bytes of the helper stand for in a leg with machines.
const HELPER_SOURCES: &str = "crates/helper/src/";

/// The files of the helper that `helper-build` writes, relative to the workspace root.
const HELPER_FILES: [&str; 2] = [
    "target/helper/seawall-helper-x86_64",
    "target/helper/seawall-helper-aarch64",
];

/// The folders without a crate that run everything and that no test of the helper reads.
const NOT_AARCH64: [&str; 2] = ["checks-library/", "range/"];

/// What a leg runs.
enum Leg<'a> {
    /// The parts of its cases.
    Machines(BTreeSet<&'a str>),
    Aarch64,
    /// `scripts/range-record.sh` leaves out what the domain range cannot read, by the rule of
    /// `scripts/check-integration.sh`.
    Domain,
}

/// The parts of the table `range_parts` in the script, each with its cases.
fn parts_table(script: &str) -> Option<Vec<(&str, Vec<&str>)>> {
    let (_, text) = script.split_once("# The cases of each part: begin\n")?;
    let (text, _) = text.split_once("# The cases of each part: end\n")?;
    let rows = text.split('\'').nth(1)?.lines().map(|line| {
        let mut words = line.split(' ');
        (words.next().unwrap_or(""), words.collect())
    });
    Some(rows.collect())
}

/// The parts of a comma-separated list of cases. An empty list stands for every case.
fn parts_of_cases<'a>(script: &'a str, cases: &str) -> Result<BTreeSet<&'a str>, String> {
    let table = parts_table(script).ok_or(format!("{SCRIPT} has no table of the parts"))?;
    if cases.is_empty() {
        let with_cases = table.into_iter().filter(|(_, cases)| !cases.is_empty());
        return Ok(with_cases.map(|(part, _)| part).collect());
    }
    let find = |case: &str| {
        let row = table.iter().find(|(_, cases)| cases.contains(&case));
        row.map(|(part, _)| *part)
            .ok_or(format!("{SCRIPT} has no case {case:?}"))
    };
    cases.split(',').map(find).collect()
}

/// The crates of `start` and all that they depend on, by the dependencies that `next` picks.
fn closure<'a>(
    crates: &'a Crates,
    start: &[&'a str],
    next: fn(&Crate) -> &Vec<String>,
) -> BTreeSet<&'a str> {
    let mut found: BTreeSet<&str> = start.iter().copied().collect();
    loop {
        let more: Vec<&str> = found
            .iter()
            .filter_map(|name| crates.get(*name))
            .flat_map(|c| next(c).iter().map(String::as_str))
            .filter(|name| !found.contains(name))
            .collect();
        if more.is_empty() {
            return found;
        }
        found.extend(more);
    }
}

/// The crates that the build and the tests of the helper compile, with the build tool.
fn helper_crates(crates: &Crates) -> BTreeSet<&str> {
    closure(crates, &[HELPER, "xtask"], |c| &c.dependencies)
}

/// Whether the build of the range test can read the file. Each leg with machines starts that program, and it
/// holds the code of every case, so a file counts there also when `range-plan` gives it to one part. The files
/// outside the crates are those of `READS`, without the ones that `range-plan` gives to no part: only unit
/// tests or the leg `domain` read them.
fn in_range_test(crates: &Crates, file: &str) -> bool {
    let built = closure(crates, &["range-test"], |c| &c.shipped);
    let own = |name: &&str| {
        let path = crates
            .get(*name)
            .and_then(|c| file.strip_prefix(&*c.folder));
        path.is_some_and(|path| !path.starts_with("tests/"))
    };
    built.iter().any(own)
        || (READS.iter())
            .filter(|(name, kind, _)| built.contains(name) && *kind == Kind::Shipped)
            .any(|(_, _, paths)| paths.iter().any(|path| covers(path, file)))
            && parts_of(crates, file).is_none_or(|parts| !parts.is_empty())
}

/// Whether the leg can read the file. Only a rule makes the answer no.
fn reads(crates: &Crates, leg: &Leg, file: &str) -> bool {
    if NEVER.iter().any(|rule| covers(rule, file)) {
        return false;
    }
    let parts = match leg {
        Leg::Domain => return true,
        Leg::Machines(_) if file.starts_with(HELPER_SOURCES) => return false,
        Leg::Machines(_) if in_range_test(crates, file) => return true,
        Leg::Machines(parts) => parts,
        Leg::Aarch64 => &BTreeSet::from([AARCH64]),
    };
    match parts_of(crates, file) {
        // range-plan has one rule for all of scripts/. A script that is not in NEVER counts here.
        Some(picked) if picked.is_empty() => file.starts_with("scripts/") && !file.ends_with(".md"),
        Some(picked) => picked.iter().any(|part| parts.contains(part)),
        None if matches!(leg, Leg::Machines(_)) || is_manifest(file) => true,
        None => match crates.iter().find(|(_, c)| covers(&c.folder, file)) {
            Some((name, _)) => helper_crates(crates).contains(name.as_str()),
            None => !NOT_AARCH64.iter().any(|rule| covers(rule, file)),
        },
    }
}

/// The group of a file in the output: the crate, the folder at the root, or the file itself.
fn group(file: &str) -> &str {
    let depth = if file.starts_with("crates/") { 2 } else { 1 };
    match file.match_indices('/').nth(depth - 1) {
        Some((end, _)) => &file[..end],
        None => file,
    }
}

/// The lines of the digest: what the leg is, the facts, and one line for each group of files. `tree` is
/// the output of `git ls-tree -r`, whose lines have the mode, the object and the path of a file.
fn lines(crates: &Crates, leg: &Leg, head: &str, tree: &str) -> Result<String, String> {
    let mut groups: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for line in tree.lines() {
        let (_, file) = line
            .split_once('\t')
            .ok_or(format!("a line of the tree without a path: {line}"))?;
        if reads(crates, leg, file) {
            groups.entry(group(file)).or_default().push(line);
        }
    }
    if groups.is_empty() {
        return Err("the leg reads no file of the tree".to_string());
    }
    let mut out = head.to_string();
    for (name, mut files) in groups {
        files.sort_unstable();
        let sum = sha256_hex(files.join("\n").as_bytes());
        let _ = writeln!(out, "files {name} {} {sum}", files.len());
    }
    Ok(out)
}

/// One line for each file of the helper, by its bytes. Bytes of other sources are an error.
fn helper_lines(root: &Path) -> Result<String, String> {
    match inputs::verdict(root)? {
        Verdict::Fresh => {}
        other => return Err(other.reason().unwrap_or_default()),
    }
    let mut out = String::new();
    for file in HELPER_FILES {
        let bytes = fs::read(root.join(file)).map_err(|e| format!("cannot read {file}: {e}"))?;
        let _ = writeln!(out, "helper {file} {}", sha256_hex(&bytes));
    }
    Ok(out)
}

/// The inputs of a leg, one on each line, and last `digest <SHA-256 of the lines before>`. `part` is
/// `machines`, `aarch64` or `domain`, and `cases` the list of a leg with machines, empty for every case.
/// The file `facts` has what is not in the commit, such as the version of the runner image.
pub fn range_digest(
    root: &Path,
    part: &str,
    cases: &str,
    crates: &Path,
    tree: &Path,
    facts: &Path,
) -> Result<String, String> {
    let read = |path: &Path| {
        fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
    };
    let crates = parse_crates(&read(crates)?)?;
    let script = read(&root.join(SCRIPT))?;
    let leg = match part {
        "machines" => Leg::Machines(parts_of_cases(&script, cases)?),
        AARCH64 => Leg::Aarch64,
        "domain" => Leg::Domain,
        _ => return Err(format!("no part of the workflow: {part:?}")),
    };
    let facts = read(facts)?;
    if facts.trim().is_empty() || !facts.ends_with('\n') {
        return Err("the file of the facts is empty or cut off".to_string());
    }
    let mut head = format!("form 1\npart {part}\ncases {cases}\n{facts}");
    if matches!(leg, Leg::Machines(_)) {
        head += &helper_lines(root)?;
    }
    let out = lines(&crates, &leg, &head, &read(tree)?)?;
    let digest = sha256_hex(out.as_bytes());
    Ok(format!("{out}digest {digest}\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check_plan::tests::{named, product, root, strings, tracked};
    use crate::range_plan::tests::crates;

    const GATEWAY_LEG: &str = "build,full-check,verify-chain";
    const SERVICES_LEG: &str = "build,guard-reverse,setup,feed-service";
    const RESTARTS_LEG: &str = "firewall-persist,by-hand";

    fn script() -> String {
        fs::read_to_string(root().join(SCRIPT)).unwrap()
    }

    /// A tree in the form of `git ls-tree -r` with these files.
    fn tree(files: &[&str]) -> String {
        let line = |file: &&str| format!("100644 blob {}\t{file}\n", "0".repeat(40));
        files.iter().map(line).collect()
    }

    /// The legs of the tests: the three kinds of cases, then aarch64 and domain.
    fn legs(script: &str) -> [(&'static str, Leg<'_>); 5] {
        let machines = |cases| Leg::Machines(parts_of_cases(script, cases).unwrap());
        [
            ("gateway", machines(GATEWAY_LEG)),
            ("services", machines(SERVICES_LEG)),
            ("restarts", machines(RESTARTS_LEG)),
            ("aarch64", Leg::Aarch64),
            ("domain", Leg::Domain),
        ]
    }

    /// The names of the legs whose digest differs between the two trees.
    fn changed(crates: &Crates, script: &str, before: &str, after: &str) -> String {
        let legs = legs(script).into_iter().filter(|(_, leg)| {
            let digest = |tree| lines(crates, leg, "head\n", tree).unwrap();
            digest(before) != digest(after)
        });
        legs.map(|(name, _)| name).collect::<Vec<_>>().join(" ")
    }

    const ALL: &str = "gateway services restarts aarch64 domain";
    const MACHINES: &str = "gateway services restarts domain";

    /// Fault: a changed input leaves the digest of a leg that reads it as it was. The leg domain gets
    /// each file here, because the script has its rule.
    #[test]
    fn a_change_of_each_input_changes_the_digest() {
        let (crates, script) = (crates(), script());
        for (file, want) in [
            // The workflow, the scripts that run the leg, and the pinned tools in both.
            (".github/workflows/integration.yml", ALL),
            (".github/workflows/daily.yml", ALL),
            ("scripts/check-integration.sh", ALL),
            ("scripts/lib/git-env.sh", ALL),
            ("rust-toolchain.toml", ALL),
            ("Cargo.lock", ALL),
            ("Cargo.toml", ALL),
            ("crates/xtask/src/main.rs", ALL),
            // Every manifest, because the graph of the crates comes from them.
            ("crates/web/Cargo.toml", ALL),
            // The machines, their images with the checksums, and what is planted on them.
            ("range/machines.toml", MACHINES),
            ("range/plants.toml", MACHINES),
            ("range/provision.sh", MACHINES),
            ("range/up.sh", MACHINES),
            ("crates/library-tool/src/main.rs", MACHINES),
            ("checks-library/ssh.toml", MACHINES),
            ("helper/seawall-firewall.service", ALL),
            // The range test, which every leg with machines builds whole: also a module, a crate or a
            // file that serves the cases of another leg.
            ("crates/range-test/src/fixes.rs", MACHINES),
            ("crates/range-test/src/setup.rs", MACHINES),
            ("crates/range-test/src/domain/mod.rs", MACHINES),
            ("crates/setup/src/main.rs", MACHINES),
            ("crates/domain/src/lib.rs", MACHINES),
            ("crates/cli/src/commands/uninstall.rs", MACHINES),
            ("docs/install.md", MACHINES),
            ("packaging/seawall-fetch.service", MACHINES),
            // The programs that the cases start, by their sources.
            ("crates/gateway/src/main.rs", "gateway services domain"),
            ("crates/fetch/src/main.rs", "gateway services domain"),
            ("crates/record-trace/src/main.rs", "gateway services domain"),
            ("crates/protocol/src/lib.rs", ALL),
            ("specs/Record.tla", "gateway services domain"),
            // The bytes stand for the sources of the helper, but not where its tests run.
            ("crates/helper/src/lib.rs", "aarch64 domain"),
            ("crates/helper/tests/common/mod.rs", ALL),
            // Files that a rule keeps from every leg with machines.
            ("crates/gateway/tests/gateway_tests.rs", "domain"),
            ("crates/setup/tests/setup.rs", "domain"),
            ("range/domain/up.sh", "domain"),
            ("docs/threat-model.md", "domain"),
            ("deny.toml", "domain"),
            ("web/package.json", "domain"),
            // Files that no leg starts.
            (".github/workflows/ci.yml", ""),
            ("scripts/check.sh", ""),
            ("scripts/tests/test_check_docs.sh", ""),
        ] {
            // Every leg reads the license, because no rule names it.
            let with = tree(&["LICENSE", file]);
            for after in [
                with.replacen(&format!("0\t{file}"), &format!("1\t{file}"), 1),
                with.replace(
                    &format!("100644 blob {}\t{file}", "0".repeat(40)),
                    &format!("100755 blob {}\t{file}", "0".repeat(40)),
                ),
                tree(&["LICENSE"]),
            ] {
                assert_ne!(after, with);
                assert_eq!(changed(&crates, &script, &with, &after), want, "{file}");
            }
        }
    }

    /// Fault: a file that nobody thought of leaves a digest as it was.
    #[test]
    fn an_unknown_new_file_changes_every_digest() {
        let (crates, script, tree) = (crates(), script(), tree(&["Cargo.lock"]));
        for file in [
            "new-file",
            "new-folder/new.txt",
            ".cargo/config.toml",
            ".github/actions/new/action.yml",
            ".github/workflows/new.yml",
            "crates/new/src/lib.rs",
            "helper/new.service",
            "scripts/new.sh",
            "scripts/lib/new.sh",
        ] {
            let after = format!("{tree}100644 blob {}\t{file}\n", "1".repeat(40));
            assert_eq!(changed(&crates, &script, &tree, &after), ALL, "{file}");
        }
        for file in ["range/new.sh", "crates/range-test/src/new.rs"] {
            let after = format!("{tree}100644 blob {}\t{file}\n", "1".repeat(40));
            assert_eq!(changed(&crates, &script, &tree, &after), MACHINES, "{file}");
        }
    }

    /// Fault: a file that a leg starts is on the list of those that no leg starts.
    #[test]
    fn no_leg_uses_what_the_rules_leave_out() {
        let root = root();
        let read = |path: &str| fs::read_to_string(root.join(path)).unwrap();
        for rule in NEVER {
            assert!(root.join(rule).exists(), "{rule} is gone");
        }
        let mut runners = vec![
            ".github/workflows/integration.yml".to_string(),
            SCRIPT.to_string(),
            "scripts/range-programs.sh".to_string(),
            "scripts/range-record.sh".to_string(),
            ".github/actions/range-programs/action.yml".to_string(),
            ".github/actions/range-programs/looks/action.yml".to_string(),
        ];
        for folder in ["range", "range/domain", "scripts/lib"] {
            let files = fs::read_dir(root.join(folder)).unwrap();
            let names = files.map(|f| f.unwrap().file_name().into_string().unwrap());
            let scripts = names.filter(|name| name.ends_with(".sh"));
            runners.extend(scripts.map(|name| format!("{folder}/{name}")));
        }
        assert!(runners.iter().any(|f| f == "range/up.sh"), "{runners:?}");
        for runner in runners {
            let text = read(&runner);
            let code = text.lines().filter(|l| !l.trim_start().starts_with('#'));
            let code: Vec<&str> = code.collect();
            for rule in NEVER {
                // The script asks GitHub for the runs of this workflow. It does not read the file.
                if (runner.as_str(), rule) == (SCRIPT, ".github/workflows/ci.yml") {
                    continue;
                }
                let name = rule.strip_prefix(".github/workflows/").unwrap_or(rule);
                let found = code.iter().find(|line| line.contains(name));
                assert_eq!(found, None, "{runner} names {rule}");
            }
        }
    }

    /// Fault: a file that is compiled into the range test leaves the digest of a leg with machines as it was.
    /// The files come from the sources, not from a rule.
    #[test]
    fn every_file_of_the_range_test_counts() {
        let (root, crates, script) = (root(), crates(), script());
        let tracked = tracked(&root);
        let mut files = BTreeSet::new();
        for name in closure(&crates, &["range-test"], |c| &c.shipped) {
            let source = format!("{}src/", crates[name].folder);
            let own = tracked.iter().filter(|file| file.starts_with(&source));
            let own: Vec<&String> = own.collect();
            let texts = own.iter().filter(|file| file.ends_with(".rs"));
            let texts = texts.map(|file| {
                (
                    *file,
                    product(&fs::read_to_string(root.join(file)).unwrap()),
                )
            });
            let texts: Vec<(&String, (String, Vec<String>))> = texts.collect();
            let tests: Vec<String> = (texts.iter())
                .flat_map(|(file, (_, modules))| {
                    let folder = file.rsplit_once('/').unwrap().0;
                    modules
                        .iter()
                        .map(move |module| format!("{folder}/{module}.rs"))
                })
                .collect();
            for (file, (text, _)) in &texts {
                if tests.contains(file) {
                    continue;
                }
                let folder = file.rsplit_once('/').unwrap().0;
                for start in ["include_str!(", "include_bytes!(", "include!(", "#[path = "] {
                    for (at, _) in text.match_indices(start) {
                        let (_, path) = strings(&text[at..]).swap_remove(0);
                        for path in named(&path, &[folder], &tracked) {
                            let some = tracked.iter().filter(|file| file.starts_with(&path));
                            files.extend(some.cloned());
                        }
                    }
                }
            }
            files.extend(own.into_iter().cloned());
        }
        for file in [
            "crates/domain/src/lib.rs",
            "crates/range-test/src/domain/mod.rs",
            "crates/setup/src/parts.rs",
            "docs/install.md",
            "helper/seawall-firewall.service",
            "packaging/seawall-fetch.service",
        ] {
            assert!(files.contains(file), "{file} is not found");
        }
        for (name, leg) in legs(&script) {
            if matches!(leg, Leg::Machines(_)) {
                let missing: Vec<&String> = files
                    .iter()
                    .filter(|file| !reads(&crates, &leg, file))
                    .collect();
                assert!(missing.is_empty(), "{name} leaves out {missing:?}");
            }
        }
    }

    #[test]
    fn the_cases_give_the_parts() {
        let script = script();
        let parts = |cases| {
            let parts = parts_of_cases(&script, cases)?;
            Ok(parts.into_iter().collect::<Vec<_>>().join(" "))
        };
        assert_eq!(parts("build,setup"), Ok("build setup".to_string()));
        assert_eq!(parts("by-hand"), Ok("restarts".to_string()));
        let every = "build feed-service gateway helper restarts setup";
        assert_eq!(parts(""), Ok(every.to_string()));
        let error = format!("{SCRIPT} has no case \"new-case\"");
        assert_eq!(parts("build,new-case"), Err(error));
        assert!(parts_of_cases("no table", "build").is_err());
    }

    /// Faults: the digest misses the bytes of the helper, a fact, the cases or the part, or it takes
    /// bytes that are not those of the sources.
    #[test]
    fn the_digest_has_the_helper_the_facts_and_the_cases() {
        let dir = std::env::temp_dir().join(format!("xtask-range-digest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let put = |path: &str, text: &str| {
            let path = dir.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        for file in inputs::FILES {
            put(file, "x");
        }
        for folder in inputs::FOLDERS {
            put(&format!("{folder}/src/lib.rs"), "x");
        }
        put(SCRIPT, &script());
        put(inputs::SUMS_PATH, "sums");
        for file in HELPER_FILES {
            put(file, "bytes");
        }
        let graph = crates();
        let graph = graph.iter().map(|(name, c)| {
            let folder = c.folder.trim_end_matches('/');
            let (all, shipped) = (c.dependencies.join(" "), c.shipped.join(" "));
            format!("{name}\t{folder}\t{all}\t{shipped}\n")
        });
        put("in/crates", &graph.collect::<String>());
        put("in/tree", &tree(&["Cargo.lock"]));
        put("in/facts", "image ubuntu26 1\n");
        let digest = |part: &str, cases: &str| {
            let file = |name: &str| dir.join("in").join(name);
            let text = range_digest(
                &dir,
                part,
                cases,
                &file("crates"),
                &file("tree"),
                &file("facts"),
            )?;
            let last = text.lines().last().unwrap().strip_prefix("digest ");
            Ok::<String, String>(last.unwrap().to_string())
        };

        let error = digest("machines", RESTARTS_LEG).unwrap_err();
        assert!(error.contains("stale"), "{error}");
        put(
            inputs::INPUTS_PATH,
            &inputs::inputs_text(&inputs::digest(&dir).unwrap()),
        );
        let first = digest("machines", RESTARTS_LEG).unwrap();
        assert_eq!(first.len(), 64);
        assert_eq!(digest("machines", RESTARTS_LEG).unwrap(), first);
        let domain = digest("domain", "").unwrap();
        let others = [
            digest("machines", "firewall-persist").unwrap(),
            digest("machines", "").unwrap(),
            digest("aarch64", "").unwrap(),
            domain.clone(),
        ];
        assert_eq!(BTreeSet::from(others.clone()).len(), others.len());
        assert!(!others.contains(&first));
        for file in HELPER_FILES {
            put(file, "other bytes");
            assert_ne!(digest("machines", RESTARTS_LEG).unwrap(), first, "{file}");
            assert_eq!(digest("domain", "").unwrap(), domain, "{file}");
            put(file, "bytes");
            assert_eq!(digest("machines", RESTARTS_LEG).unwrap(), first, "{file}");
        }
        put("in/facts", "image ubuntu26 2\n");
        assert_ne!(digest("machines", RESTARTS_LEG).unwrap(), first);
        assert_ne!(digest("domain", "").unwrap(), domain);
        for facts in ["", "\n", "image ubuntu26 1"] {
            put("in/facts", facts);
            assert!(digest("domain", "").is_err(), "{facts:?}");
        }
        put("in/facts", "image ubuntu26 1\n");
        assert!(digest("all", "").is_err());
        put("in/tree", "");
        assert!(digest("domain", "").is_err());
        put("in/tree", "100644 blob 1\n");
        assert!(digest("domain", "").is_err());
        fs::remove_file(dir.join(HELPER_FILES[1])).unwrap();
        assert!(digest("machines", RESTARTS_LEG).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
