//! No program of the workspace allows loopback addresses.

use std::fs;
use std::path::{Path, PathBuf};

/// The Rust files under a folder, or none when the folder is missing.
fn rust_files(folder: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(folder) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    for entry in entries {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            files.extend(rust_files(&path));
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
    files
}

#[test]
fn no_program_names_the_loopback_policy() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the crates folder");
    let mut mains = 0;
    for entry in fs::read_dir(crates).expect("the crates folder") {
        let src = entry.expect("entry").path().join("src");
        let mut files = rust_files(&src.join("bin"));
        let main = src.join("main.rs");
        if main.is_file() {
            files.push(main);
            mains += 1;
        }
        for file in files {
            let text = fs::read_to_string(&file).expect("a source file");
            assert!(!text.contains("loopback_for_tests"), "{}", file.display());
        }
    }
    assert!(mains > 0, "no main.rs found, so nothing was checked");
}
