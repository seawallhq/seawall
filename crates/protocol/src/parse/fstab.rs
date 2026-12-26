//! `mount_persisted`: the lines of `/etc/fstab`. The value of `dev_shm` comes from its line. For any
//! other folder, only whether there is a line counts.
//!
//! systemd mounts `/dev/shm` itself at each boot and makes no mount unit for it.
//! `systemd-remount-fs` then remounts it with the options of its line, which replace those of the
//! first mount.

use super::findmnt::print_options;
use super::{ParseError, fields, lines};

const TWO_LINES: ParseError = ParseError("/etc/fstab has more than one line for /dev/shm");
const NO_OPTIONS: ParseError = ParseError("the line of /etc/fstab for /dev/shm has no options");

/// The options with which systemd mounts `/dev/shm`.
const OF_SYSTEMD: &str = "nosuid,nodev";

/// The fields of each line for the folder `path`.
fn lines_for<'a>(fstab: &'a str, path: &str) -> impl Iterator<Item = Vec<&'a str>> {
    // The names of a path, as systemd reads it: a slash more or a `.` changes nothing.
    fn names(path: &str) -> impl Iterator<Item = &str> {
        path.split('/').filter(|name| !["", "."].contains(name))
    }
    lines(fstab).map(fields).filter(move |fields| {
        fields.first().is_some_and(|first| !first.starts_with('#'))
            && fields
                .get(1)
                .is_some_and(|target| target.starts_with('/') && names(target).eq(names(path)))
    })
}

/// Whether `/etc/fstab` has a line for the folder `path`, of which systemd makes a mount unit.
pub fn has_line(fstab: &str, path: &str) -> bool {
    lines_for(fstab, path).next().is_some()
}

/// The options of `/dev/shm` after the next boot, from the text of `/etc/fstab`, empty for no file.
pub fn dev_shm(fstab: &str) -> Result<String, ParseError> {
    let mut found = None;
    for fields in lines_for(fstab, "/dev/shm") {
        let options = fields.get(3).ok_or(NO_OPTIONS)?;
        if found.replace(print_options(options)).is_some() {
            return Err(TWO_LINES);
        }
    }
    Ok(found.unwrap_or(OF_SYSTEMD.to_string()))
}
