//! Says how many tests of the helper do not run on this system, because they run on Linux only. The
//! counts come from the source, so they are always those of the tests that exist.
#![cfg(not(target_os = "linux"))]

use std::io::Write;
use std::path::{Path, PathBuf};

const ON_LINUX: &str = "#[cfg(target_os = \"linux\")]";

/// Every `.rs` file under the folder, with its text.
fn sources(folder: &Path, found: &mut Vec<(PathBuf, String)>) {
    for entry in std::fs::read_dir(folder).expect("a folder") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let text = std::fs::read_to_string(&path).expect("a source file");
            found.push((path, text));
        }
    }
}

/// The paths without `.rs` of the modules that a file declares for Linux only: a line
/// `mod <name>;` directly after the condition.
fn linux_modules(path: &Path, text: &str) -> Vec<PathBuf> {
    let stem = path.file_stem().expect("a name");
    let folder = if ["lib", "main", "mod"].iter().any(|name| stem == *name) {
        path.with_file_name("")
    } else {
        path.with_extension("")
    };
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let pairs = lines.windows(2).filter(|pair| pair[0] == ON_LINUX);
    pairs
        .filter_map(|pair| {
            let name = pair[1].strip_suffix(';')?;
            let name = name.strip_prefix("pub ").unwrap_or(name);
            Some(folder.join(name.strip_prefix("mod ")?))
        })
        .collect()
}

#[test]
fn says_how_many_tests_run_on_linux_only() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    sources(&root.join("src"), &mut files);
    sources(&root.join("tests"), &mut files);
    let modules: Vec<PathBuf> = files
        .iter()
        .flat_map(|(path, text)| linux_modules(path, text))
        .collect();
    let (mut linux, mut all) = (0, 0);
    for (path, text) in &files {
        let tests = text.lines().filter(|line| line.trim() == "#[test]").count();
        all += tests;
        let whole_file = text
            .lines()
            .any(|line| line == "#![cfg(target_os = \"linux\")]");
        // The file of a module, or a file in the folder of one.
        let module = path.with_extension("");
        if whole_file || modules.iter().any(|linux| module.starts_with(linux)) {
            linux += tests;
        }
    }
    assert!(linux > 0 && linux < all, "{linux} of {all}");
    // The test harness captures `println!` and not this write.
    let line = format!("{linux} of {all} tests of the helper run on Linux only\n");
    std::io::stderr()
        .write_all(line.as_bytes())
        .expect("standard error");
}
