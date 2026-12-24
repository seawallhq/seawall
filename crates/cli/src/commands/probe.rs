//! The probe commands of `seawall`: `probe key`, which makes the SSH key pair for the gateway's
//! connection to the probe. No program reads the key yet. The design is
//! docs/designs/domain_assessment.md, "Reuse", "The probe key writer".
//!
//! It runs as root on an installation that `init` made, and uses neither the gateway nor the
//! record, so it ends with `fingerprint: unknown`. It refuses an installation that `init` has not
//! finished, and a user that does not own the folder of the gateway's keys. It never replaces a
//! key: when either file exists, it refuses. A run that fails removes the files that it made and no other.
//!
//! Exit codes: 0 when the command wrote the key pair. 1 otherwise.

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use serde_json::Value;

use crate::commands::init::{at, lookup_user, roll_back, sync_dir, write_key_pair};
use crate::output::Outcome;

/// `probe key [--etc <dir>] [--keys <dir>] [--gateway-user <name>]`.
pub(crate) fn key(etc: &Path, keys: &Path, gateway_user: &str) -> Outcome {
    // Only "not found" means missing. Any other failed look, such as one without root, stops the
    // run before it writes.
    //
    // `init` writes this file last. Before that it can still fail, and its rollback cannot remove
    // a key folder that holds a probe key.
    let installation = etc.join("installation");
    if let Err(e) = fs::symlink_metadata(&installation) {
        if e.kind() != io::ErrorKind::NotFound {
            return Outcome::failure("io_error", at(&installation)(e), None);
        }
        return Outcome::failure(
            "not_initialised",
            format!(
                "{} is missing: seawall init has not finished, or it got another --etc",
                installation.display()
            ),
            None,
        );
    }
    let folder = keys.join("gw");
    let folder_uid = match fs::symlink_metadata(&folder) {
        Ok(meta) if meta.is_dir() => meta.uid(),
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            return Outcome::failure("io_error", at(&folder)(e), None);
        }
        _ => {
            return Outcome::failure(
                "not_initialised",
                format!("{} is no folder: run seawall init first", folder.display()),
                None,
            );
        }
    };
    let private = folder.join("probe");
    let public = keys.join("probe.pub");
    for path in [&private, &public] {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Outcome::failure("io_error", at(path)(e), None),
            Ok(_) => {
                return Outcome::failure(
                    "already_exists",
                    format!("{} exists: Seawall never replaces a key", path.display()),
                    None,
                );
            }
        }
    }
    let owner = match lookup_user(gateway_user) {
        Ok(owner) => owner,
        Err(outcome) => return outcome,
    };
    // Only the owner of the folder can read a key in it.
    if owner.uid.as_raw() != folder_uid {
        return Outcome::failure(
            "wrong_user",
            format!(
                "{} does not belong to {gateway_user}: give --gateway-user the name that seawall init got",
                folder.display()
            ),
            None,
        );
    }
    let mut created = Vec::new();
    let written = write_key_pair(&mut created, keys, "gw", owner, "probe", "seawall-probe")
        .and_then(|_| sync_dir(keys).map_err(at(keys)));
    if let Err(e) = written {
        roll_back(&created);
        return Outcome::failure("io_error", e, None);
    }
    let (private, public) = (private.display().to_string(), public.display().to_string());
    let lines = vec![
        format!("probe_key: {private}"),
        format!("public_key: {public}"),
    ];
    Outcome::success(
        vec![
            ("probe_key", Value::from(private)),
            ("public_key", Value::from(public)),
        ],
        lines,
        None,
    )
}
