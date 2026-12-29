//! The classes, the words and the reasons.

use std::fmt;

/// What a path is for a copy: docs/designs/copies.md, "What is copied".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// A file of an installed package. Only a [`Word`] leaves.
    A,
    /// Known settings. The text leaves with its secrets replaced.
    B,
    /// A secret store. The content never leaves.
    C,
    /// A file of an own program that the rules let out.
    D,
    /// Data. Only numbers leave.
    E,
    /// Everything else, which stays.
    F,
}

/// What a copy learns about a file of a package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Word {
    /// The file is as its package installed it.
    Same,
    /// The file differs from its package, or the package recorded nothing about it.
    Changed,
    /// The file has a place for a secret, so nobody learns whether it was changed.
    Judged,
}

/// Why a path has its class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The name in the tree breaks the rules of a path.
    BadName,
    /// A socket, a pipe or a device.
    SpecialFile,
    NeverCopied,
    SecretPlace,
    SecretName,
    PrivateKey,
    /// A list of names and password hashes.
    PasswordHash,
    /// The same file, under another name, as one of a secret store.
    LinkedSecret,
    Database,
    /// The same file, under another name, as one of a raw database folder.
    LinkedDatabase,
    /// A line `files` names it.
    NamedFile,
    /// A folder of a framework for uploads, caches, sessions, logs or versions.
    FrameworkData,
    Settings,
    /// A line `folders` names its folder, and its kind leaves.
    NamedFolder,
    /// A line `also` names its kind.
    NamedKind,
    DataKind,
    /// A named folder holds it, and its kind is on no list that leaves.
    OtherKind,
    /// A compiled program that no line `files` names.
    Compiled,
    TooLarge,
    Package,
    DataPlace,
    Unknown,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::BadName => "the name is no clean path",
            Reason::SpecialFile => "a socket, a pipe or a device",
            Reason::NeverCopied => "a place that is never copied",
            Reason::SecretPlace => "a secret store by its place",
            Reason::SecretName => "a secret store by its name",
            Reason::PrivateKey => "private key",
            Reason::PasswordHash => "a list of password hashes",
            Reason::LinkedSecret => "a second name of a file of a secret store",
            Reason::Database => "a raw database folder",
            Reason::LinkedDatabase => "a second name of a file of a raw database folder",
            Reason::NamedFile => "the rules name the file",
            Reason::FrameworkData => "uploads, caches, sessions, logs or versions of a program",
            Reason::Settings => "known settings",
            Reason::NamedFolder => "the rules name the folder",
            Reason::NamedKind => "the rules name the kind of file in this folder",
            Reason::DataKind => "data or text in a named folder",
            Reason::OtherKind => "a kind of file that no list names",
            Reason::Compiled => "a compiled program",
            Reason::TooLarge => "larger than 32 MiB",
            Reason::Package => "a file of a package",
            Reason::DataPlace => "a place for data",
            Reason::Unknown => "nothing names this path",
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
