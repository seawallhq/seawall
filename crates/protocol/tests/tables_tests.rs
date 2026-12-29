//! The tables of the step types against the Fix column of
//! docs/designs/check_library_catalogue.md: every table entry has a row, and the key of every row
//! has an entry. The paths and patterns behind the names, against the same catalogue and against
//! the range captures of crates/checks.
//! Then the tables of the facts against the reads of the catalogue.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use protocol::args::{valid_audit_ruleset, valid_table_id};
use protocol::release::Family;
use protocol::steps::{STEP_TYPES, StepType};
use protocol::tables::{
    APT_KEYS, AUDIT_FOLDERS, AUDIT_RULES, AUDIT_RULESETS, BANNERS, CMDLINE_PARAMS, CONFIG_FILES,
    CONFIG_KEYS, GLOB_PATTERNS, GLOBS, MOUNT_POINTS, MOUNTS, PAM_SERVICES, PATH_FILES, PATHS,
    path_of, patterns_of,
};

fn catalogue() -> String {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/designs/check_library_catalogue.md");
    fs::read_to_string(path).unwrap()
}

/// The cells of a table line. No row of the catalogue has an escaped `|`.
fn cells(line: &str) -> Vec<&str> {
    let line = line.trim();
    let line = line.strip_prefix('|').unwrap_or(line);
    let line = line.strip_suffix('|').unwrap_or(line);
    line.split('|').map(str::trim).collect()
}

/// A row of an area table: the check id and its Fix cell.
struct Row<'a> {
    id: &'a str,
    fix: &'a str,
}

/// The rows of every area table, each table found by its header with the columns Id and Fix.
/// A table with a CIS column is refused: the catalogue holds no CIS recommendation number until CIS
/// has answered.
fn rows(text: &str) -> Result<Vec<Row<'_>>, String> {
    let mut rows = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if !line.starts_with("| Id |") {
            continue;
        }
        let header = cells(line);
        if header
            .iter()
            .any(|c| c.split_whitespace().any(|w| w.eq_ignore_ascii_case("cis")))
        {
            return Err(format!("a CIS column in {line}"));
        }
        let fix = header
            .iter()
            .position(|c| *c == "Fix")
            .ok_or_else(|| format!("no Fix column in {line}"))?;
        // The line of dashes under the header.
        lines.next();
        for line in lines.by_ref().take_while(|l| l.starts_with('|')) {
            let row = cells(line);
            if row.len() != header.len() {
                return Err(format!("{} has {} cells", row[0], row.len()));
            }
            rows.push(Row {
                id: row[0],
                fix: row[fix],
            });
        }
    }
    Ok(rows)
}

/// The step type of a Fix cell and the words of each entry that it names, or `None` for
/// "Advice only". The cell starts with the back-quoted step type and its words. A back-quoted text
/// that follows at once after " and " or " or " names one more entry, which has that text in place
/// of the last word. Every other back-quoted text of the cell is prose.
fn fix(cell: &str) -> Result<Option<(&str, Vec<String>)>, String> {
    if cell.starts_with("Advice only") {
        return Ok(None);
    }
    let mut parts = cell.split('`');
    if parts.next() != Some("") {
        return Err(format!("the fix does not start with a step type: {cell}"));
    }
    let first = parts.next().unwrap_or_default();
    let (step, words) = first.split_once(' ').unwrap_or((first, ""));
    let mut entries = vec![words.to_string()];
    while let (Some(" and " | " or "), Some(last)) = (parts.next(), parts.next()) {
        entries.push(match words.rsplit_once(' ') {
            Some((start, _)) => format!("{start} {last}"),
            None => last.to_string(),
        });
    }
    Ok(Some((step, entries)))
}

/// The numbers of checks and of checks with a fix in the "Total" row of "Summary".
fn totals(text: &str) -> Result<(usize, usize), String> {
    let line = text
        .lines()
        .find(|l| l.starts_with("| Total |"))
        .ok_or("no Total row")?;
    let number = |i: usize| {
        cells(line)
            .get(i)
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| format!("no number in {line}"))
    };
    Ok((number(1)?, number(2)?))
}

/// Compares the Fix column of the catalogue with the tables, both ways.
fn compare(text: &str) -> Result<(), String> {
    let rows = rows(text)?;
    let mut with_fix = 0;
    let mut steps = BTreeSet::new();
    let mut named = BTreeSet::new();
    for Row { id, fix: cell } in &rows {
        let Some((name, entries)) = fix(cell).map_err(|e| format!("{id}: {e}"))? else {
            continue;
        };
        with_fix += 1;
        let step = StepType::from_name(name)
            .ok_or_else(|| format!("{id}: {name:?} is not a step type"))?;
        steps.insert(step.name());
        for entry in entries {
            let Some(table) = step.table() else {
                if entry.is_empty() {
                    continue;
                }
                return Err(format!(
                    "{id}: {name} has no table, and the row names {entry:?}"
                ));
            };
            if entry.is_empty() {
                return Err(format!("{id}: the row names no entry of {name}"));
            }
            if !table.contains(&entry.as_str()) {
                return Err(format!("{id}: {name} has no entry {entry:?}"));
            }
            let words: Vec<&str> = entry.split(' ').collect();
            step.check_words(&words)
                .map_err(|e| format!("{id}: {name} {entry}: {e}"))?;
            named.insert((step.name(), entry));
        }
    }
    let counted = (rows.len(), with_fix);
    let total = totals(text)?;
    if counted != total {
        return Err(format!(
            "{counted:?} rows and fixes, and the Total row says {total:?}"
        ));
    }
    for step in StepType::ALL {
        if !steps.contains(step.name()) {
            return Err(format!("no row has the step type {}", step.name()));
        }
        for entry in step.table().unwrap_or_default() {
            if !named.contains(&(step.name(), entry.to_string())) {
                return Err(format!(
                    "no row names the entry {entry:?} of {}",
                    step.name()
                ));
            }
        }
    }
    Ok(())
}

#[test]
fn the_tables_are_the_fix_column() {
    assert_eq!(compare(&catalogue()), Ok(()));
}

#[test]
fn each_table_is_sorted_with_no_entry_twice() {
    let mut entries = 0;
    for step in StepType::ALL {
        let table = step.table().unwrap_or_default();
        entries += table.len();
        for pair in table.windows(2) {
            assert!(pair[0] < pair[1], "{step:?}: {pair:?}");
        }
    }
    assert_eq!(entries, 220);
}

/// The words that follow `fact` in the catalogue, such as `passwd` in `file_meta passwd`.
fn arguments_of<'a>(text: &'a str, fact: &str) -> BTreeSet<&'a str> {
    text.split(&format!("`{fact} "))
        .skip(1)
        .map(|rest| rest.split(['`', ' ']).next().unwrap())
        .collect()
}

/// The keys of the two tables of the facts are the entries of the step tables and the ids that the
/// catalogue reads. The three path ids with no fix are only in the table of the fact.
#[test]
fn the_fact_tables_have_the_ids_of_the_catalogue() {
    let no_fix = [
        "aide_db",
        "at_allow",
        "hosts_equiv",
        "sendmail",
        "shosts_equiv",
    ];
    let paths: Vec<&str> = PATH_FILES.iter().map(|(id, _)| *id).collect();
    let globs: Vec<&str> = GLOB_PATTERNS.iter().map(|(id, _)| *id).collect();
    for ids in [&paths, &globs] {
        assert!(ids.windows(2).all(|w| w[0] < w[1]), "{ids:?}");
        // An id of another form refuses the whole batch of a helper that does not know it.
        assert!(ids.iter().all(|id| valid_table_id(id)), "{ids:?}");
    }
    let with_fix: Vec<&str> = paths
        .iter()
        .copied()
        .filter(|id| !no_fix.contains(id))
        .collect();
    assert_eq!(with_fix, PATHS);
    assert_eq!(paths.len(), PATHS.len() + no_fix.len());
    assert_eq!(globs, GLOBS);

    let text = catalogue();
    let set = |ids: &[&'static str]| ids.iter().copied().collect::<BTreeSet<&str>>();
    assert_eq!(arguments_of(&text, "file_meta"), set(&paths));
    assert_eq!(arguments_of(&text, "glob_meta"), set(&globs));

    let debian = Some(Family::Debian);
    for (id, path) in PATH_FILES {
        assert_eq!(path_of(id, debian), Some(path.debian));
    }
    for (id, patterns) in GLOB_PATTERNS {
        assert_eq!(patterns_of(id, debian), Some(patterns.debian));
    }
    assert_eq!(path_of("bin_dirs", debian), None);
    assert_eq!(patterns_of("passwd", debian), None);
}

/// The mount ids are those that the catalogue reads and that a step changes.
#[test]
fn the_mount_points_are_those_of_the_catalogue() {
    let ids: Vec<&str> = MOUNT_POINTS.iter().map(|(id, _)| *id).collect();
    assert!(ids.windows(2).all(|w| w[0] < w[1]), "{ids:?}");
    // An id of another form refuses the whole batch of a helper that does not know it.
    assert!(ids.iter().all(|id| valid_table_id(id)), "{ids:?}");
    let ids = BTreeSet::from_iter(ids);
    let text = catalogue();
    for fact in ["mount", "mount_persisted"] {
        assert_eq!(arguments_of(&text, fact), ids, "{fact}");
    }
    let changed: BTreeSet<&str> = MOUNTS
        .iter()
        .map(|m| m.split(' ').next().unwrap())
        .collect();
    assert_eq!(changed, ids);
    for (id, path) in MOUNT_POINTS {
        assert_eq!(path.trim_start_matches('/').replace('/', "_"), *id);
    }
}

/// Each audit ruleset that the catalogue reads has its rules. The argument `privileged` is no entry:
/// its rules depend on the server.
#[test]
fn each_audit_ruleset_has_rules() {
    let names: Vec<&str> = AUDIT_RULES.iter().map(|(name, _)| *name).collect();
    assert_eq!(names, AUDIT_RULESETS);
    assert!(names.iter().all(|name| valid_audit_ruleset(name)));
    let text = catalogue();
    let mut names = BTreeSet::from_iter(names);
    assert_eq!(arguments_of(&text, "audit_ruleset"), names);
    names.insert("privileged");
    assert_eq!(arguments_of(&text, "audit_ruleset_persisted"), names);
    for (name, rules) in AUDIT_RULES {
        let distinct: BTreeSet<&&str> = rules.iter().collect();
        assert!(!rules.is_empty() && distinct.len() == rules.len(), "{name}");
    }
    for folder in AUDIT_FOLDERS {
        let watch = format!("-w {folder} -p wa");
        let mut rules = AUDIT_RULES.iter().flat_map(|(_, rules)| *rules);
        assert!(rules.any(|rule| *rule == watch), "{folder}");
    }
}

fn capture(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../checks/tests/fixtures/range")
        .join(name);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The patterns of a journal that is kept in memory only. The machines of the captures keep the
/// journal on disk, and the captures do not name these patterns.
const NOT_CAPTURED: [(&str, &str); 2] = [
    ("journal_dirs", "/run/log/journal/*"),
    ("journal_files", "/run/log/journal/*/*"),
];

/// The paths that the commands of the captures do not name.
const PATHS_NOT_CAPTURED: [&str; 3] = [
    "/etc/ssh/shosts.equiv",
    "/usr/lib/sendmail",
    "/var/lib/aide/aide.db",
];

/// The sets whose patterns in the table are not those of the captures: the id, the patterns of the
/// captures and those of the table.
const CHANGED: [(&str, &[&str], &[&str]); 3] = [
    // The table adds the folders, the settings of the plugins and the rules that augenrules writes.
    (
        "audit_conf",
        &["/etc/audit/*.conf", "/etc/audit/rules.d/*"],
        &[
            "/etc/audit",
            "/etc/audit/*",
            "/etc/audit/plugins.d/*",
            "/etc/audit/rules.d/*",
        ],
    ),
    // The table adds the plugins, which auditd starts as root.
    (
        "audit_tools",
        &[
            "/sbin/auditctl",
            "/sbin/aureport",
            "/sbin/ausearch",
            "/sbin/autrace",
            "/sbin/auditd",
            "/sbin/augenrules",
        ],
        &[
            "/sbin/auditctl",
            "/sbin/aureport",
            "/sbin/ausearch",
            "/sbin/autrace",
            "/sbin/auditd",
            "/sbin/augenrules",
            "/sbin/audisp-af_unix",
            "/sbin/audisp-filter",
            "/sbin/audisp-remote",
            "/sbin/audisp-syslog",
            "/sbin/audispd-zos-remote",
        ],
    ),
    // The captures list every file of the folder. The table takes only the names that the
    // `Include` line of the stock `sshd_config` reads.
    (
        "sshd_dropins",
        &["/etc/ssh/sshd_config.d/*"],
        &["/etc/ssh/sshd_config.d/*.conf"],
    ),
];

/// The range captures name each path and pattern of the two tables, and no other, except
/// [`PATHS_NOT_CAPTURED`], the patterns of [`NOT_CAPTURED`] and the sets of [`CHANGED`].
#[test]
fn the_fact_tables_are_the_paths_of_the_captures() {
    for distribution in ["debian-13", "ubuntu-24.04"] {
        // A line of `stat` ends in the path. An absent path is in quotes in its error.
        let out = capture(&format!("stat-paths.clean.{distribution}"));
        let err = capture(&format!("stat-paths.clean.{distribution}.stderr"));
        let mut named: BTreeSet<&str> = out
            .lines()
            .map(|l| l.rsplit(' ').next().unwrap())
            .chain(err.lines().map(|l| l.split('\'').nth(1).unwrap()))
            .collect();
        for path in PATHS_NOT_CAPTURED {
            assert!(named.insert(path), "{distribution}: {path}");
        }
        let paths: BTreeSet<&str> = PATH_FILES.iter().map(|(_, path)| path.debian).collect();
        assert_eq!(paths.len(), PATH_FILES.len());
        assert_eq!(named, paths, "{distribution}");

        let globs = capture(&format!("stat-globs.clean.{distribution}"));
        let mut named: Vec<(&str, Vec<&str>)> = globs
            .lines()
            .filter_map(|l| l.strip_prefix("# ")?.split_once(": "))
            .map(|(id, patterns)| (id, patterns.split(' ').collect()))
            .collect();
        for (id, pattern) in NOT_CAPTURED {
            let (_, patterns) = named.iter_mut().find(|(key, _)| *key == id).unwrap();
            assert!(!patterns.contains(&pattern), "{distribution}: {pattern}");
            patterns.push(pattern);
        }
        for (id, captured, table) in CHANGED {
            let (_, patterns) = named.iter_mut().find(|(key, _)| *key == id).unwrap();
            assert_eq!(*patterns, captured, "{distribution}: {id}");
            *patterns = table.to_vec();
        }
        named.sort();
        let table: Vec<(&str, Vec<&str>)> = GLOB_PATTERNS
            .iter()
            .map(|(id, patterns)| (*id, patterns.debian.to_vec()))
            .collect();
        assert_eq!(named, table, "{distribution}");
    }
}

/// The catalogue with one text replaced, which it must hold once.
fn with(from: &str, to: &str) -> String {
    let text = catalogue();
    assert_eq!(text.matches(from).count(), 1, "{from:?}");
    text.replacen(from, to, 1)
}

/// Each difference fails the comparison, so an equal result means something.
#[test]
fn a_difference_fails() {
    let fails = |text: &str, reason: &str| {
        let error = compare(text).unwrap_err();
        assert!(error.contains(reason), "{reason:?} not in {error:?}");
    };
    // A renamed key has no entry.
    let text = with("`sudo_default_set use_pty`", "`sudo_default_set use_tty`");
    fails(&text, "no entry \"use_tty\"");
    // A removed row changes the count.
    let all = catalogue();
    let row = all
        .lines()
        .find(|l| l.contains("`kmod_disable cramfs`"))
        .unwrap();
    let removed = all.replacen(&format!("{row}\n"), "", 1);
    fails(&removed, "the Total row says");
    // With the count changed too, its entry has no row.
    let (checks, fixes) = totals(&all).unwrap();
    let recounted = removed.replacen(
        &format!("| Total | {checks} | {fixes} |"),
        &format!("| Total | {} | {} |", checks - 1, fixes - 1),
        1,
    );
    assert_ne!(recounted, removed);
    fails(&recounted, "no row names the entry \"cramfs\"");
    // A Fix cell without its key.
    let text = with("`sudo_default_set use_pty`", "`sudo_default_set`");
    fails(&text, "names no entry of sudo_default_set");
    // A step type that does not exist, and words for a step type that has no table.
    let text = with("`sudo_default_set use_pty`", "`sudo_set use_pty`");
    fails(&text, "\"sudo_set\" is not a step type");
    let text = with("`account_lock_empty`", "`account_lock_empty guest`");
    fails(&text, "account_lock_empty has no table");
    // A second key of a cell is read too.
    let text = with("and `ProcessSizeMax-0`", "and `ProcessSizeMax-1`");
    fails(&text, "no entry \"coredump ProcessSizeMax-1\"");
    assert_eq!(STEP_TYPES.len(), 18);
}

/// An area table that comes back whole, with a CIS header and a CIS cell in every row, is refused.
#[test]
fn a_cis_column_fails() {
    let text = catalogue();
    let (before, table) = text.split_once("| Id |").unwrap();
    let (table, after) = table.split_once("\n\n").unwrap();
    for header in ["CIS", "cis", "CIS Debian"] {
        let wide: Vec<String> = format!("| Id |{table}")
            .lines()
            .enumerate()
            .map(|(i, line)| match i {
                0 => format!("{line} {header} |"),
                1 => format!("{line} --- |"),
                _ => format!("{line} x |"),
            })
            .collect();
        let error = compare(&format!("{before}{}\n\n{after}", wide.join("\n"))).unwrap_err();
        assert!(error.starts_with("a CIS column in "), "{error}");
    }
}

/// The argument words of each read of a fact that the catalogue names, such as `` `pam_stack su` ``.
fn reads<'a>(text: &'a str, fact: &str) -> BTreeSet<&'a str> {
    text.split('`')
        .filter_map(|word| word.strip_prefix(fact)?.strip_prefix(' '))
        .collect()
}

/// `config_keys` holds the pairs that the catalogue reads, and no other pair.
#[test]
fn the_configuration_keys_are_those_that_the_catalogue_reads() {
    let text = catalogue();
    let mut named: BTreeSet<(&str, &str)> = reads(&text, "config_value")
        .into_iter()
        .map(|pair| pair.split_once(' ').unwrap())
        .collect();
    // This row reads four more keys by their short names.
    let row = text
        .lines()
        .find(|l| l.starts_with("| `pam-pwquality-classes`"))
        .unwrap();
    let short = ["dcredit", "ucredit", "lcredit", "ocredit"];
    for key in short {
        assert!(row.contains(&format!("`{key}`")), "{key}");
        named.insert(("pwquality", key));
    }
    assert_eq!(named, BTreeSet::from(CONFIG_KEYS));
    let ids: BTreeSet<&str> = CONFIG_FILES.iter().map(|f| f.id).collect();
    assert_eq!(ids.len(), CONFIG_FILES.len());
    assert!(CONFIG_KEYS.iter().all(|(id, _)| ids.contains(id)));
}

/// The table of helper/install.md lists the same files and keys.
#[test]
fn the_install_guide_lists_the_configuration_keys() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../helper/install.md");
    let text = std::fs::read_to_string(path).unwrap();
    let words = |cell: &str| -> Vec<String> {
        cell.split('`')
            .skip(1)
            .step_by(2)
            .map(str::to_string)
            .collect()
    };
    let mut listed = Vec::new();
    for row in text
        .lines()
        .skip_while(|l| !l.starts_with("| File id |"))
        .skip(2)
        .take_while(|l| l.starts_with('|'))
    {
        let cells: Vec<Vec<String>> = row.split('|').skip(1).take(3).map(words).collect();
        let [id, main, keys] = cells.as_slice() else {
            panic!("{row}");
        };
        let file = CONFIG_FILES.iter().find(|f| f.id == id[0]).unwrap();
        assert_eq!(main[0], file.main.debian[0], "{row}");
        listed.extend(keys.iter().map(|key| (file.id, key.clone())));
    }
    let table: Vec<(&str, String)> = CONFIG_KEYS.map(|(id, key)| (id, key.to_string())).into();
    assert_eq!(listed, table);
}

#[test]
fn the_small_tables_are_those_that_the_catalogue_reads() {
    let text = catalogue();
    for (fact, table) in [
        ("pam_stack", PAM_SERVICES.map(|(id, _)| id).to_vec()),
        ("kernel_cmdline", CMDLINE_PARAMS.to_vec()),
        ("banner", BANNERS.map(|(id, _)| id).to_vec()),
        ("apt_setting", APT_KEYS.map(|(key, _)| key).to_vec()),
    ] {
        let named = reads(&text, fact);
        assert_eq!(named.len(), table.len(), "{fact}");
        assert_eq!(named, table.into_iter().collect(), "{fact}");
    }
}
