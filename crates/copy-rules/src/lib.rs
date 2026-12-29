//! The rules and the classes of a copy of a server.
//!
//! [`rules::Rules`] reads `copy.toml` for one server and gives the lines of its card.
//! [`rules::ServerRules`] are the same rules with the folders below `/home` that root has opened,
//! and only they can read a folder with the files of a server. [`tree::Listing`] is the result:
//! each path has one class and the reason. [`look::Look`] counts what stays and names what leaves.
//!
//! The crate reads files and changes none, opens no network connection and starts no program.
//! docs/designs/copies.md, "What is copied", gives the classes and their order.

#![forbid(unsafe_code)]

mod accounts;
pub mod card;
pub mod class;
pub mod forms;
pub mod look;
pub mod path;
mod places;
pub mod rules;
pub mod system;
pub mod tree;
