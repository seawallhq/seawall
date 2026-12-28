//! The family of the system that the helper runs on. It decides the names that `protocol::names`
//! gives for units, programs, files and folders.

use std::path::Path;

use protocol::names;
use protocol::release::Family;

use crate::fsops;

/// The file that names the distribution. In some distributions, it is a link.
pub(crate) const OS_RELEASE: &str = "/etc/os-release";

/// The family of this system, from the `ID` line of [`OS_RELEASE`]. `None` when the file is missing or
/// unreadable, or has no such line that counts. Then only the names that both families have are known.
/// Each call reads the file, so a caller keeps the answer.
pub(crate) fn of_this_system() -> Option<Family> {
    names::family_of_file(&fsops::read_config(Path::new(OS_RELEASE)).ok()?)
}
