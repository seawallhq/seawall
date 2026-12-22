//! The library of the gateway crate: the modules of the gateway crate that more than one binary or
//! the integration tests use.
//!
//! `scope` reads the scope file and holds the host-key pin and the checksum of the helper that
//! ships with the tool. `read` connects to a target over SSH with the pinned host key and runs
//! the helper. The gateway's binary `seawall-gatewayd` uses both, and so does the executor's
//! binary `seawall-executord`, so the two services check a target the same way. The command
//! line's `seawall uninstall` uses `scope` to list the target names. `approvers` reads the
//! tool-side approver files and checks an approver's signature over a plan block for the
//! gateway's `fix_approve`. `config` reads the configuration file. It lives in the library so
//! that the integration tests reach it, as `scope` and `approvers` do. `lookup_client` asks the
//! lookup service `seawall-lookupd` over its socket. No operation of the gateway uses it yet.
//! `limits` holds the bounds of the answers to `status` and `fix_plan`, which the command line
//! uses.

pub mod approvers;
pub mod config;
pub mod limits;
pub mod lookup_client;
pub mod read;
pub mod scope;
