//! The family of the system that the helper runs on. It decides the names that `protocol::names`
//! gives for units, programs, files and folders.

use std::path::Path;

use protocol::names;
use protocol::release::Family;

use crate::fsops;

/// The file that names the distribution. In some distributions, it is a link.
pub(crate) const OS_RELEASE: &str = "/etc/os-release";

/// The file of the distribution's own package, where the link [`OS_RELEASE`] leads. The services of the
/// firewall fix and of its undo have the whole `/usr`, and in `/etc` only the files that their units name.
/// Those of the SSH fix read the same file, so that every service with limits has one way.
const PACKAGED: &str = "/usr/lib/os-release";

/// The family of this system, from the `ID` line of [`OS_RELEASE`]. `None` when the file is missing or
/// unreadable, or has no such line that counts. Then only the names that both families have are known.
/// Each call reads the file, so a caller keeps the answer.
pub(crate) fn of_this_system() -> Option<Family> {
    of_file(OS_RELEASE)
}

/// [`of_this_system`] in a fix service with limits, in the service of its undo and in its guard, from
/// [`PACKAGED`].
pub(crate) fn of_the_limited_service() -> Option<Family> {
    of_file(PACKAGED)
}

fn of_file(path: &str) -> Option<Family> {
    names::family_of_file(&fsops::read_config(Path::new(path)).ok()?)
}
