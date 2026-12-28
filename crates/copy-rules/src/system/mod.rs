//! What differs between the families of systems: the package lists, and the form of an archive and
//! of its key. The rest of the crate uses only [`System`].

mod debian;

use std::collections::HashMap;

use protocol::release::Family;

use crate::path::CleanPath;
use crate::tree::{Files, TreeError};

/// An archive of packages that the rules name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Archive {
    Debian {
        url: String,
        suite: String,
        components: Vec<String>,
        /// The OpenPGP fingerprint, in upper case.
        key: String,
    },
}

/// What the package lists say about one file. It stays inside the crate, because it holds
/// checksums.
#[derive(Default)]
pub(crate) struct PackageFile {
    /// The MD5 that each package recorded for the file.
    pub recorded: Vec<[u8; 16]>,
    /// The package says that a person changes this file.
    pub conffile: bool,
}

pub(crate) type Packages = HashMap<CleanPath, PackageFile>;

pub(crate) trait System: Sync {
    /// The state of the package tool. An error while it works.
    fn state(&self, files: &Files) -> Result<Vec<u8>, TreeError>;
    /// Every file of an installed package.
    fn packages(&self, state: &[u8], files: &Files) -> Result<Packages, TreeError>;
    /// Reads an `archive` of the rules. The error says what is wrong, without a value.
    fn archive(&self, raw: toml::Table) -> Result<Archive, &'static str>;
}

/// The system of a family.
pub(crate) fn system(family: Family) -> Result<&'static dyn System, &'static str> {
    match family {
        Family::Debian => Ok(&debian::Debian),
        Family::RedHat => Err("copies of the Red Hat family are not built yet"),
    }
}
