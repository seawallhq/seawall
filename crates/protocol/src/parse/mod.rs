//! The parsers of the helper's facts: each turns the raw output of a program, or the text or bytes of
//! a file, into the value of a fact. The parsers of the first 7 facts port one awk program or shell
//! function of `helper/seawall-helper` each, rule for rule, so the values stay the same.
//! The other parsers read facts that the shell helper did not have. [`config`], [`limits`],
//! [`pam`], [`apt_sources`] and `package_versions` of [`dpkg_status`] read a file as the program that
//! owns it does. No fact uses [`rpmdb`] yet.
//!
//! Every parser is a pure function over text or bytes. It runs no program, reads no file and asks no
//! clock, so `cargo test --workspace` runs it on every host. The Rust helper runs the programs, reads
//! the files and passes what they hold in (docs/designs/check_library.md, "The Rust helper").
//!
//! The input model of a command's output is the one that the shell's `$(...)` and
//! `printf '%s\n'` give the awk programs: trailing newlines are cut, then the text is split on
//! `\n`, and an empty text is one empty line. A field is a run of characters other than blanks and
//! tabs, as awk's default field splitting reads it.
//!
//! A [`ParseError`] holds a fixed reason, never a piece of the input, so the one stderr line of the
//! helper can never echo a value of the target.

use std::fmt;

use crate::facts::escape;

pub mod apparmor;
pub mod approvers;
pub mod apt_config;
pub mod apt_lists;
pub mod apt_sources;
pub mod audit_rules;
pub mod banner;
pub mod cgroup;
pub mod cmdline;
pub mod config;
pub mod dpkg_info;
pub mod dpkg_status;
pub mod findmnt;
pub mod fstab;
pub mod grub;
pub mod kernel_version;
pub mod limits;
pub mod login_shell;
pub mod modprobe_d;
pub mod mountinfo;
pub mod nft;
pub mod nft_clear;
pub mod nft_input;
mod nft_rules;
pub mod nsswitch;
pub mod os_release;
pub mod pam;
pub mod passwd_shadow;
pub mod rpmdb;
pub mod shell_settings;
pub mod ss;
pub mod sshd;
pub mod sudoers;
pub mod sysctl_d;
pub mod systemd_cat;
pub mod systemd_show;
pub mod timedatectl;

/// The input cannot be read as the fact needs it. The reason is a fixed text: the same as the
/// `cannot` line of the shell helper for that case, when the shell helper had the fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseError(pub &'static str);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ParseError {}

/// The lines of a command's output, as `printf '%s\n' "$(cmd)"` hands them to awk: trailing
/// newlines cut, then split on `\n`. An empty text is one empty line.
pub(crate) fn lines(text: &str) -> impl Iterator<Item = &str> + Clone {
    text.trim_end_matches('\n').split('\n')
}

/// The fields of a line, as awk's default field splitting gives them: runs of characters other
/// than blanks and tabs.
pub(crate) fn fields(line: &str) -> Vec<&str> {
    line.split([' ', '\t']).filter(|f| !f.is_empty()).collect()
}

/// The kind, mode and owner of a path after links, as the helper's `stat` gives them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMeta {
    /// A word of [`FILE_TYPES`](crate::facts::FILE_TYPES).
    pub kind: &'static str,
    /// The permission bits, at most `0o7777`.
    pub mode: u32,
    /// The owner.
    pub uid: u32,
    /// The group.
    pub gid: u32,
}

/// Whether C's `isspace` takes the character for a blank.
pub(crate) fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{b}' | '\u{c}')
}

/// The text as one field of a line, with no space and no line feed: [`escape`].
pub(crate) fn word(text: &str) -> String {
    escape(text.as_bytes())
}

/// A number from 0 to 4294967295, the range of a UID and a GID, in ASCII digits. Leading zeros
/// count for nothing.
pub(crate) fn id(text: &str) -> Option<u32> {
    if !all_digits(text) {
        return None;
    }
    u32::try_from(decimal(text)).ok()
}

/// Whether the text is one or more ASCII digits.
pub(crate) fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())
}

/// The number that a digit string stands for, as awk's `s + 0` compares it, saturated at
/// `u64::MAX`: leading zeros count for nothing, so `000022` is 22, and a value too large for
/// `u64` stays larger than any port. The text must be [`all_digits`].
pub(crate) fn decimal(s: &str) -> u64 {
    let s = s.trim_start_matches('0');
    match s.len() {
        0 => 0,
        1..=19 => s.parse().unwrap_or(u64::MAX),
        _ => u64::MAX,
    }
}
