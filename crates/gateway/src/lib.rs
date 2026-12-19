//! The library of the gateway crate: the modules that the gateway and the executor share.
//!
//! `scope` reads the scope file and holds the host-key pin and the checksum of the helper that
//! ships with the tool. `read` connects to a target over SSH with the pinned host key and runs
//! the helper. The gateway's binary `seawall-gatewayd` uses both, and so does the executor's
//! binary `seawall-executord`, so the two services check a target the same way. The command
//! line's `seawall uninstall` uses `scope` to list the target names. `approvers` reads the
//! tool-side approver files and checks an approver's signature over a plan block for the
//! gateway's `fix_approve`.

pub mod approvers;
pub mod read;
pub mod scope;
