//! The feed's name of a signed kernel source.
//!
//! A server gets its kernel from a source such as `linux-signed-amd64`, while the feeds list the
//! fixes under the source that it was built from, such as `linux`.

use crate::releases::{Feed, Release};

/// The architectures that Debian signs kernels for, as the end of the source's name.
const DEBIAN_ARCHITECTURES: [&str; 3] = ["-amd64", "-arm64", "-i386"];

/// The source under which the feed lists the fixes of a signed kernel source, or `None` for any
/// other source.
///
/// * Debian: `linux-signed-amd64` gives `linux`, and `linux-signed-6.1-amd64` gives `linux-6.1`.
/// * Ubuntu: `linux-signed` gives `linux`, and `linux-signed-hwe-6.8` gives `linux-hwe-6.8`.
///
/// For a source with an alias, compare the version of the **binary** package. The version of the
/// signed source can sort above the feed's version of the same kernel: Debian's `5.10.262+1` is
/// the kernel `5.10.262-1`.
pub fn signed_kernel(release: &Release, source: &str) -> Option<String> {
    let rest = source.strip_prefix("linux-signed")?;
    let line = match release.feed {
        Feed::DebianTracker { .. } => DEBIAN_ARCHITECTURES
            .iter()
            .find_map(|architecture| rest.strip_suffix(architecture))?,
        Feed::UbuntuOsv { .. } => rest,
        // The entries are by binary package, so a kernel has its own name there.
        Feed::Rpm => return None,
    };
    let named = line.strip_prefix('-').is_some_and(|name| !name.is_empty());
    (line.is_empty() || named).then(|| format!("linux{line}"))
}
