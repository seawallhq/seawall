//! The library of the gateway crate: the modules of the gateway crate that more than one binary or
//! the integration tests use.
//!
//! `scope` reads the scope file and holds the host-key pin and the checksum of the helper that
//! ships with the tool. `ssh` is the one SSH client: it pins the host key, runs commands and can
//! hand over output line by line. `read` connects to a target with it and runs the helper. The
//! gateway's binary `seawall-gatewayd` uses `scope` and `read`, and so does the executor's
//! binary `seawall-executord`, so the two services check a target the same way. The command
//! line's `seawall uninstall` uses `scope` to list the target names. `approvers` reads the
//! tool-side approver files and checks an approver's signature over a plan block for the
//! gateway's `fix_approve`. `config` reads the configuration file. It lives in the library so
//! that the integration tests reach it, as `scope` and `approvers` do. `lookup_client` asks the
//! lookup service `seawall-lookupd` over its socket, for the proof of a domain. `limits` holds the
//! bounds of the answers to `status` and `fix_plan` and the times of a `fix_approve`, which the
//! command line uses. It also holds the form of the reason of a `fix_decline`, which the gateway and
//! the command line both check, the limits of the connections of `ports_unchanged`, and the limit of
//! a request to the executor, which the gateway uses, and the tests of the executor and of the
//! command line. `report` holds the rule for the current state of a target, and `run_line` the
//! lines of a run that it reads. The operation `report` and the library `web` use both, so they give
//! the same states. `role` holds the rule for the role of a user, which the gateway and the page of
//! `seawall web` share.

pub mod approvers;
pub mod config;
pub mod limits;
pub mod lookup_client;
pub mod read;
pub mod report;
pub mod role;
pub mod run_line;
pub mod scope;
pub mod ssh;
