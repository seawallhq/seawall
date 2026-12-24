//! Starts the real xtask through a link named `xtask-cc`, as a build script starts its C compiler.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Command, Output};

#[path = "../../cli/tests/support/script.rs"]
mod script;

#[test]
fn runs_zig_through_the_link() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("cc {}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("elsewhere")).unwrap();
    let link = dir.join("xtask-cc");
    symlink(env!("CARGO_BIN_EXE_xtask"), &link).unwrap();
    let zig = dir.join("zig");
    script::write_script(
        &zig,
        "#!/bin/sh\nfor arg; do printf '[%s]' \"$arg\"; done\nexit 7\n",
    );
    let run = |args: &[&str], zig: Option<&Path>| -> Output {
        let mut cmd = Command::new(&link);
        cmd.args(args)
            .current_dir(dir.join("elsewhere"))
            // The build script has the variable of the rustc wrapper too.
            .env("XTASK_INNER_RUSTC_WRAPPER", "")
            .env("XTASK_CC_TARGET", "aarch64-apple-darwin")
            .env_remove("XTASK_ZIG");
        if let Some(zig) = zig {
            cmd.env("XTASK_ZIG", zig);
        }
        cmd.output().unwrap()
    };

    let output = run(
        &["-O3", "--target=arm64-apple-macosx", "-c", "a b.c"],
        Some(&zig),
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "[cc][-target][aarch64-macos.11.0][-O3][-c][a b.c]"
    );
    assert_eq!(output.status.code(), Some(7));

    let refused = |output: Output, reason: &str| {
        assert_eq!(output.status.code(), Some(1));
        let text = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(text.starts_with(&format!("xtask: {reason}")), "{text}");
        assert!(output.stdout.is_empty());
    };
    refused(
        run(&["--target=x86_64-apple-macosx"], Some(&zig)),
        "the C compiler wrapper builds for aarch64-apple-darwin and got \
         --target=x86_64-apple-macosx",
    );
    refused(run(&["-c"], None), "the C compiler wrapper needs XTASK_ZIG");
    refused(run(&["-c"], Some(&dir.join("missing"))), "cannot start ");
    fs::remove_dir_all(&dir).unwrap();
}
