//! The way to a path through its links, one name at a time, with the path guard before each look.

use std::ffi::OsStr;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use super::mounts::Mounts;
use crate::fsops::{self, Kind};

/// The most links on the way to a path, the limit of the kernel.
const MAX_LINKS: usize = 40;

/// Where the way to a path ends.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum End {
    /// At this path, which has no link on it. The last name exists.
    At(Vec<u8>),
    /// Nothing has the path.
    Missing,
    /// At a mount that the guard stops, before any look at it.
    Stopped,
    /// The way cannot be followed: too many links, or a look that failed.
    Failed,
}

/// The files of the target below the folder `root`, which is `/` outside the tests.
pub(super) struct Files<'a> {
    pub(super) root: &'a Path,
    pub(super) mounts: &'a Mounts,
}

impl Files<'_> {
    /// The path on this machine.
    pub(super) fn real(&self, path: &[u8]) -> PathBuf {
        let below = path.strip_prefix(b"/").unwrap_or(path);
        self.root.join(OsStr::from_bytes(below))
    }

    /// Follows the absolute path to its end, a link as the last name too.
    pub(super) fn follow(&self, path: &[u8]) -> End {
        let parts = |path: &[u8]| -> Vec<Vec<u8>> {
            let parts = path.split(|&c| c == b'/').filter(|part| !part.is_empty());
            parts.rev().map(<[u8]>::to_vec).collect()
        };
        // The next name is the last one.
        let mut waiting = parts(path);
        let mut at: Vec<u8> = Vec::new();
        let mut links = 0;
        while let Some(name) = waiting.pop() {
            match &name[..] {
                b"." => continue,
                b".." => {
                    at.truncate(at.iter().rposition(|&c| c == b'/').unwrap_or(0));
                    continue;
                }
                _ => {}
            }
            let next = [&at[..], b"/", &name].concat();
            if !self.mounts.passes(&next) {
                return End::Stopped;
            }
            let (meta, link) = match fsops::look_no_links(&self.real(&next)) {
                Ok(Some(found)) => found,
                Ok(None) => return End::Missing,
                Err(_) => return End::Failed,
            };
            if let Some(target) = link {
                links += 1;
                if links > MAX_LINKS {
                    return End::Failed;
                }
                let target = target.into_os_string().into_vec();
                if target.starts_with(b"/") {
                    at.clear();
                }
                waiting.extend(parts(&target));
                continue;
            }
            if !waiting.is_empty() && meta.known_kind() != Some(Kind::Folder) {
                return End::Missing;
            }
            at = next;
        }
        if at.is_empty() {
            at.push(b'/');
        }
        End::At(at)
    }
}
