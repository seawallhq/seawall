//! The names that differ between the families of distributions stand in `src/names.rs` only.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use protocol::names::UNITS;

/// The crates that work on the range machines, which are Debian and Ubuntu, and the one that builds.
const LEFT_OUT: [&str; 3] = ["range-stubs", "range-test", "xtask"];

/// The one constant outside the table: an order against the units of every system.
const EXCEPTION: (&str, &str) = ("protocol/src/by_hand.rs", "const UNIT_ORDER: &str = ");

fn rust_files(folder: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, files);
        } else if path.extension().is_some_and(|e| e == "rs") {
            files.push(path);
        }
    }
}

/// The lines without the comments and without the items under `#[cfg(test)]`, and the names of the test
/// modules that have a file beside this one. A module with a `#[path]` has its file in a folder of tests.
/// `cargo fmt` gives the layout: an item that does not end on its first line ends at the bracket with the
/// indent of the attribute.
fn product_lines(text: &str) -> (Vec<&str>, Vec<String>) {
    let (mut kept, mut modules) = (Vec::new(), Vec::new());
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let item = line.trim_start();
        if item.starts_with("//") {
            continue;
        }
        if !item.starts_with("#[cfg(test)]") && !item.starts_with("#[cfg(all(test,") {
            kept.push(line);
            continue;
        }
        let indent = &line[..line.len() - item.len()];
        let mut elsewhere = false;
        let first = lines.by_ref().find(|l| {
            elsewhere |= l.trim_start().starts_with("#[path");
            !l.trim_start().starts_with("#[")
        });
        let first = first.unwrap_or_default().trim();
        if let Some((_, module)) = first.rsplit_once("mod ").filter(|_| !elsewhere) {
            modules.extend(module.strip_suffix(';').map(str::to_string));
        }
        if !first.ends_with([';', ',', '}']) {
            let closes = |l: &str| {
                l.strip_prefix(indent)
                    .is_some_and(|l| l.starts_with(['}', ']']))
            };
            lines.by_ref().find(|l| closes(l));
        }
    }
    (kept, modules)
}

/// The two files that can hold a module of the file at `path`.
fn module_files(path: &Path, module: &str) -> [PathBuf; 2] {
    let folder = match path.file_stem().and_then(|stem| stem.to_str()) {
        Some("lib" | "main" | "mod") => path.parent().unwrap().to_path_buf(),
        _ => path.with_extension(""),
    };
    [
        folder.join(format!("{module}.rs")),
        folder.join(module).join("mod.rs"),
    ]
}

/// Whether the text has the unit as a whole name: `ssh.service` is not in `seawall-ssh.service`.
fn names_unit(text: &str, unit: &str) -> bool {
    let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | ':');
    text.match_indices(unit)
        .any(|(at, _)| !text[..at].ends_with(part) && !text[at + unit.len()..].starts_with(part))
}

/// The fault: product code has the unit name of one family in it. On the other family, systemd then says
/// `not-found`, which looks like a unit that is off.
#[test]
fn a_unit_name_of_one_family_stands_only_in_the_table() {
    let units: BTreeSet<&str> = UNITS
        .iter()
        .filter(|unit| unit.red_hat != Some(unit.debian))
        .flat_map(|unit| [Some(unit.debian), unit.red_hat])
        .flatten()
        .collect();
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut sources = Vec::new();
    for entry in fs::read_dir(crates).unwrap() {
        let folder = entry.unwrap().path();
        let left_out = LEFT_OUT.iter().any(|name| folder.ends_with(name));
        if !left_out && folder.join("src").is_dir() {
            rust_files(&folder.join("src"), &mut sources);
        }
    }
    let read: Vec<(PathBuf, String)> = sources
        .into_iter()
        .map(|path| {
            let text = fs::read_to_string(&path).unwrap();
            (path.strip_prefix(crates).unwrap().to_path_buf(), text)
        })
        .collect();
    let read: Vec<_> = read
        .iter()
        .map(|(p, text)| (p, product_lines(text)))
        .collect();
    let test_files: BTreeSet<PathBuf> = read
        .iter()
        .flat_map(|(path, (_, modules))| modules.iter().flat_map(|name| module_files(path, name)))
        .collect();
    let (mut found, mut exceptions) = (Vec::new(), 0);
    for (path, (lines, _)) in &read {
        if path.ends_with("protocol/src/names.rs") || test_files.contains(*path) {
            continue;
        }
        let mut text = lines.join("\n");
        if path.ends_with(EXCEPTION.0) {
            let start = text.find(EXCEPTION.1).expect("the constant");
            let end = start + text[start..].find(';').unwrap();
            exceptions += 1;
            text.replace_range(start..end, "");
        }
        let named = units.iter().filter(|unit| names_unit(&text, unit));
        found.extend(named.map(|unit| format!("{}: {unit}", path.display())));
    }
    assert_eq!(exceptions, 1);
    assert!(read.len() > 100, "{} files", read.len());
    assert!(
        found.is_empty(),
        "take them from names.rs:\n{}",
        found.join("\n")
    );
}
