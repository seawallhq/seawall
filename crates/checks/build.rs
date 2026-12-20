//! Embeds the area files of checks-library/ into the crate.
//!
//! An area file is `checks-library/<area>.toml`, for an area name of src/areas.txt. The script
//! writes `$OUT_DIR/areas.rs`: one `(name, include_str!(<absolute path>))` entry for each area
//! file that exists, sorted by name. The other files of the folder, such as the check files of
//! the base design and README.md, are not embedded.

use std::env;
use std::fs;
use std::path::PathBuf;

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
    areas.sort();

    let mut text = String::from("&[\n");
    for (name, path) in &areas {
        text.push_str(&format!("    ({name:?}, include_str!({path:?})),\n"));
    }
    text.push_str("]\n");
    fs::write(out.join("areas.rs"), text).expect("write areas.rs");
}
