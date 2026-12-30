//! The cases of `inspect` with the name of a fact, one file for each fact or group of facts. A file
//! states how many cases each of its facts has, so a dropped case fails, and a new fact changes no
//! number of another one.

use protocol::facts::Fact;

use super::{METAS, Refused, owned, with_meta};

mod accounts;
mod apparmor;
mod approver_keys;
mod apt_setting;
mod apt_sources;
mod audit;
mod banner;
mod config_value;
mod file_meta;
mod firewall;
mod grub_password;
mod helper_checksum;
mod kernel_cmdline;
mod kernel_release;
mod kernel_version;
mod kmod;
mod limits;
mod listening;
mod listening_ports;
mod login_files;
mod mount;
mod nonce;
mod os_release;
mod packages;
mod pam_stack;
mod parts;
mod pending;
mod scan;
mod sshd;
mod sudo;
mod sysctl;
mod time_sync;
mod units;

/// How many cases a fact has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    /// The refused calls.
    pub refused: usize,
    /// The accepted calls.
    pub accepted: usize,
    /// The refused calls that can be a line of a batch, and that the batch is refused for.
    pub refused_in_batch: usize,
    /// The refused calls that are an entry of their own in a batch, because only the table of the
    /// fact does not hold the id.
    pub unknown_ids: usize,
}

/// The cases of one fact.
pub struct FactCases {
    pub fact: Fact,
    pub counts: Counts,
    pub refused: Vec<Refused>,
    pub accepted: Vec<Vec<String>>,
}

impl FactCases {
    fn new(fact: Fact, counts: Counts) -> Self {
        Self {
            fact,
            counts,
            refused: Vec::new(),
            accepted: Vec::new(),
        }
    }

    /// A fact that is only declared is refused alone and with a word that it will take, or with
    /// `x` when it will take none.
    fn declared(fact: Fact, word: &str) -> Self {
        let counts = Counts {
            refused: 2,
            accepted: 0,
            refused_in_batch: 0,
            unknown_ids: 0,
        };
        let mut cases = Self::new(fact, counts);
        cases.refuse(&[], "unknown fact");
        cases.refuse(&[word], "unknown fact");
        cases
    }

    fn call(&self, arguments: &[&str]) -> Vec<String> {
        owned(&[&["inspect", self.fact.name()], arguments].concat())
    }

    /// Adds a call with these argument words that is refused with the reason.
    fn refuse(&mut self, arguments: &[&str], reason: &str) {
        self.refused.push(Refused {
            words: self.call(arguments),
            reason: reason.to_string(),
        });
    }

    /// Adds a refused call for each of [`METAS`], put on the word at the index.
    fn refuse_metas(&mut self, arguments: &[&str], index: usize, reason: &str) {
        for meta in METAS {
            let word = with_meta(arguments[index], meta);
            let mut arguments = arguments.to_vec();
            arguments[index] = &word;
            self.refuse(&arguments, reason);
        }
    }

    /// Adds a call with these argument words that is accepted.
    fn accept(&mut self, arguments: &[&str]) {
        self.accepted.push(self.call(arguments));
    }
}

/// The cases of every fact, those that are only declared included.
pub fn all() -> Vec<FactCases> {
    [
        accounts::cases(),
        apparmor::cases(),
        approver_keys::cases(),
        apt_setting::cases(),
        apt_sources::cases(),
        audit::cases(),
        banner::cases(),
        config_value::cases(),
        file_meta::cases(),
        firewall::cases(),
        grub_password::cases(),
        helper_checksum::cases(),
        kernel_cmdline::cases(),
        kernel_release::cases(),
        kernel_version::cases(),
        kmod::cases(),
        limits::cases(),
        listening::cases(),
        listening_ports::cases(),
        login_files::cases(),
        mount::cases(),
        nonce::cases(),
        os_release::cases(),
        packages::cases(),
        pam_stack::cases(),
        parts::cases(),
        pending::cases(),
        scan::cases(),
        sshd::cases(),
        sudo::cases(),
        sysctl::cases(),
        time_sync::cases(),
        units::cases(),
    ]
    .into_iter()
    .flatten()
    .collect()
}
