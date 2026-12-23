//! What each distribution says it fixed, and in which version.
//!
//! The crate reads no file and opens no connection. A caller hands it bytes, and it gives back a
//! checked value or an error with its reason. Data that is missing, too old, too large or of an
//! unknown form is an error, never an empty answer, because an empty answer reads as "no fix is
//! missing".
//!
//! The way through the crate: [`debian::convert`] and [`ubuntu::convert`] turn a feed into one
//! [`form::ReleaseFile`] per release. [`form::ReleaseFile::parse`] and [`form::Meta::parse`] check the
//! bytes, [`index::AdvisoryIndex::build`] pairs them, [`index::AdvisoryIndex::fresh`] checks the
//! age, and [`index::FreshIndex::fixes_above`] answers for one package.
//! docs/designs/check_library_advisories.md gives the rules.

#![forbid(unsafe_code)]

pub mod aliases;
pub mod config;
pub mod convert;
pub mod debian;
pub mod form;
pub mod index;
pub mod releases;
pub mod ubuntu;
