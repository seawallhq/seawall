//! The shared library of domain assessment: what the programs that look at a domain from the
//! outside must agree on.
//!
//! [`net`] holds the reserved address blocks and the policy that every connection passes first.
//! [`dns`] is the resolver, which asks the authoritative servers itself, from the root servers of
//! [`data`]. [`servers`] finds every authoritative server of a name, asks them all for a record and
//! compares their answers. [`lookup`] holds the messages of the lookup socket, and [`line`] reads
//! and writes them, one line each, within a byte limit. [`proof`] proves the control of a domain by
//! a DNS record and judges the content of a proof file, and [`state`] folds the results from the
//! lines of the record. [`decision`] holds the other state of a domain, the one that an approver
//! signs: it makes the next state from a decision, writes and parses it, and checks the signature.
//! [`allowlist`] renders the signed states as the file that the operator installs on the probe, reads
//! that file, and finds the decisions that an installed section lacks. [`protocol`] holds the
//! messages between the gateway and the probe. [`runs`] makes run ids, and [`reasons`] names why
//! something did not happen. [`classify`] gives an address of a host its class, from the provider
//! list of [`data`], and [`hosts`] holds the hosts of a domain as the lines of the record give them.
//! [`mail`] judges the mail and DNS settings of a domain from the answers of the
//! resolver. [`ct`] reads the names under a domain from the answers of the certificate log searches,
//! and [`rdap`] the owner of an address from the answer of its registry.
//!
//! The crate opens no file and writes no record line. Only [`dns`] opens a network connection. An
//! input from the network never panics: every failure is a value.
//!
//! The Cargo feature `test-ranges` is the one switch of the test hooks. Without it, no caller can
//! reach a private, documentation or loopback address through this crate, or give the resolver
//! another port. docs/designs/domain_assessment.md, "Test hooks", lists the hooks.

#![forbid(unsafe_code)]

pub mod allowlist;
pub mod classify;
pub mod ct;
pub mod data;
pub mod decision;
pub mod dns;
pub mod hosts;
pub mod line;
pub mod lookup;
pub mod mail;
pub mod net;
pub mod proof;
pub mod protocol;
pub mod rdap;
pub mod reasons;
pub mod runs;
pub mod servers;
pub mod state;
