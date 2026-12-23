//! Refuses to build the gateway with checksums that do not belong to the helper of this tree.
//!
//! `src/scope.rs` embeds `helper/SHA256SUMS`, which `xtask helper-build` generates and Git ignores.
//! Missing sums are an error in every build. Old sums are an error in a release build and a warning
//! in a debug build, so that work on the helper needs no helper build after each edit.

use std::path::Path;

use xtask::inputs;

fn main() {
    let crate_dir = std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR");
    let root = Path::new(&crate_dir).join("../..");
    let sums = [inputs::SUMS_PATH, inputs::INPUTS_PATH];
    for path in inputs::FILES.iter().chain(&inputs::FOLDERS).chain(&sums) {
        println!("cargo::rerun-if-changed={}", root.join(path).display());
    }
    let release = std::env::var("PROFILE").is_ok_and(|profile| profile == "release");
    match inputs::verdict(&root) {
        Err(reason) => println!("cargo::error={reason}"),
        Ok(verdict) => {
            if let Some(reason) = verdict.reason() {
                let stale = verdict == inputs::Verdict::Stale;
                let level = if stale && !release {
                    "warning"
                } else {
                    "error"
                };
                println!("cargo::{level}={reason}");
            }
        }
    }
}
