//! Embeds the area files and the mapping files of checks-library/ into the crate.
//!
//! An area file is `checks-library/<area>.toml`, for an area name of src/areas.txt. The script
//! writes `$OUT_DIR/areas.rs`: one `(name, include_str!(<absolute path>))` entry for each area
//! file that exists, sorted by name.
//!
//! A mapping file is `checks-library/mapping/<name>.toml`. The script writes `$OUT_DIR/mappings.rs`
//! in the same form, with the file name in place of the area. Without the folder, the list is empty.
//!
//! The other files of both folders, such as README.md, are not embedded.

use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

fn main() {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let library = manifest.join("../../checks-library");
    // An absolute path, so the build does not depend on the working directory.
    let library = library.canonicalize().unwrap_or(library);
    let names = manifest.join("src/areas.txt");

    // Cargo scans a folder for changes, so a new, removed or edited area file reruns the
    // script. It treats a missing path as always stale, so an area path is named only when the
    // file exists.
    println!("cargo:rerun-if-changed={}", library.display());
    println!("cargo:rerun-if-changed={}", names.display());

    let names = fs::read_to_string(&names).expect("src/areas.txt");
    let mut areas = Vec::new();
    for name in names.lines().filter(|l| !l.is_empty()) {
        let path = library.join(format!("{name}.toml"));
        if path.is_file() {
            println!("cargo:rerun-if-changed={}", path.display());
            areas.push((name.to_string(), path.display().to_string()));
        }
    }
    write_list(&out.join("areas.rs"), areas);
    write_list(&out.join("mappings.rs"), mappings(&library.join("mapping")));
}

/// The name and the path of each `.toml` file of the folder. A missing folder has none: Git keeps no
/// empty folder. Any other error stops the build, so no file is left out in silence.
fn mappings(folder: &Path) -> Vec<(String, String)> {
    let entries = match fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Vec::new(),
        Err(e) => panic!("{}: {e}", folder.display()),
    };
    let mut files = Vec::new();
    for entry in entries {
        let path = entry
            .unwrap_or_else(|e| panic!("{}: {e}", folder.display()))
            .path();
        if path.extension().is_none_or(|e| e != "toml") {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_else(|| panic!("{}: the name is not UTF-8", path.display()));
        println!("cargo:rerun-if-changed={}", path.display());
        files.push((name.to_string(), path.display().to_string()));
    }
    files
}

/// Writes one `(name, include_str!(<absolute path>))` entry for each file, sorted by name.
fn write_list(to: &Path, mut files: Vec<(String, String)>) {
    files.sort();
    let mut text = String::from("&[\n");
    for (name, path) in &files {
        text.push_str(&format!("    ({name:?}, include_str!({path:?})),\n"));
    }
    text.push_str("]\n");
    fs::write(to, text).unwrap_or_else(|e| panic!("{}: {e}", to.display()));
}
