//! The lab for the locks of services: an inventory of what a service can reach from inside its
//! lock, compared with a reviewed list, and a machine that runs a service free and with a lock.
//!
//! It never ships. It runs in containers on a test machine only.

#![deny(unsafe_code)]

pub mod inventory;
pub mod lab;
pub mod machine;
#[cfg(target_os = "linux")]
pub mod plant;
pub mod run;
pub mod services;
pub mod transcript;
