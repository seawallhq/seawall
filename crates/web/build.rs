//! Takes the built page of `web/dist/` into the library, or no page when there is none.
//!
//! It copies the files that it checked and includes the copies, so a page that changes during the
//! build cannot get in unchecked.

use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::process::exit;

#[path = "src/page_list.rs"]
mod page_list;

fn main() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/dist");
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    println!(
        "cargo::rerun-if-changed={}",
        folder.join(page_list::LIST).display()
    );
    let files = page_list::read(&folder).unwrap_or_else(|reason| {
        println!("cargo::error=the page in web/dist cannot be used: {reason}");
        exit(1);
    });
    let mut code = String::new();
    match files {
        None => code.push_str("None"),
        Some(files) => {
            code.push_str("Some(&[\n");
            for (n, file) in files.iter().enumerate() {
                println!(
                    "cargo::rerun-if-changed={}",
                    folder.join(&file.name).display()
                );
                std::fs::write(out.join(format!("page-{n}")), &file.bytes)
                    .expect("the file of the page can be written to OUT_DIR");
                writeln!(
                    code,
                    "File {{ name: {:?}, content_type: {:?}, \
                     bytes: include_bytes!(concat!(env!(\"OUT_DIR\"), \"/page-{n}\")) }},",
                    file.name, file.content_type
                )
                .expect("a string takes every text");
            }
            code.push_str("])");
        }
    }
    std::fs::write(out.join("page.rs"), code).expect("page.rs can be written to OUT_DIR");
}
