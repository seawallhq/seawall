//! The fixes of one release, by source package or by binary RPM package.

use protocol::debver::{compare_debian_versions, valid_debian_version};

use crate::aliases::signed_kernel;
use crate::form::{
    AdvisoryFile, Channel, DataError, Entry, FORM_VERSION, Meta, check_form_version,
};
use crate::releases::{Feed, Release};
use crate::rpm::{Module, RpmEntry, check_names, check_version, compare_versions};

/// How far the data time can be ahead of the caller's clock, in seconds. Two clocks can differ a
/// little. Data dated further ahead can stay "fresh" for years, so it is refused.
const MAX_AHEAD: u64 = 3600;
const DAY: u64 = 86_400;
/// The sources, by release, whose fixes are only in an ecosystem that [`crate::releases`] leaves
/// out. The data has no entry for them, so an empty answer would read as "no fix is missing".
const NOT_COVERED: [(&str, &str); 2] = [
    ("ubuntu-22.04", "linux-bluefield"),
    ("ubuntu-24.04", "linux-bluefield"),
];
/// The kernel sources, by release, that the archive has and for which the feed listed no fix on
/// 2026-12-23. Each counts only while the data has no entry for it, so a fix that the feed adds
/// later is used at once. A signed kernel source needs no row here: with no entry, it is missing
/// on every Ubuntu release.
const KERNELS_WITHOUT_A_FIX: [(&str, &str); 24] = [
    ("ubuntu-22.04", "linux-allwinner-5.17"),
    ("ubuntu-22.04", "linux-azure-fde-5.19"),
    ("ubuntu-22.04", "linux-mtk"),
    ("ubuntu-22.04", "linux-nvidia-5.19"),
    ("ubuntu-22.04", "linux-oracle-5.19"),
    ("ubuntu-22.04", "linux-oracle-6.2"),
    ("ubuntu-22.04", "linux-starfive-5.17"),
    ("ubuntu-22.04", "linux-vmware-6.8"),
    ("ubuntu-24.04", "linux-aws-6.11"),
    ("ubuntu-24.04", "linux-azure-fde-6.14"),
    ("ubuntu-24.04", "linux-azure-nvidia-6.17"),
    ("ubuntu-24.04", "linux-nvidia-6.14"),
    ("ubuntu-24.04", "linux-nvidia-bos-7.0"),
    ("ubuntu-24.04", "linux-qcom"),
    ("ubuntu-24.04", "linux-realtime-6.11"),
    ("ubuntu-24.04", "linux-renesas"),
    ("ubuntu-24.04", "linux-vmware-6.17"),
    ("ubuntu-26.04", "linux-aws-7.3"),
    ("ubuntu-26.04", "linux-aws-nvidia"),
    ("ubuntu-26.04", "linux-azure-7.3"),
    ("ubuntu-26.04", "linux-gcp-nvidia"),
    ("ubuntu-26.04", "linux-hwe-7.3"),
    ("ubuntu-26.04", "linux-nvidia-7.3"),
    ("ubuntu-26.04", "linux-nvidia-tegra"),
];
/// The sources of kernel modules on Ubuntu 26.04. Each stands for itself and for every name that
/// goes on with `-`, such as `linux-main-modules-aws`. The feed listed none of them on 2026-12-23.
/// Like the kernels above, a source counts only while the data has no entry for it.
const MODULE_SOURCES: [&str; 4] = [
    "linux-main-modules",
    "linux-main-signed",
    "linux-restricted-modules",
    "linux-restricted-signatures",
];

/// The checked fixes of one release. Only [`AdvisoryIndex::fresh`] gives access to them.
#[derive(Debug, Clone)]
pub struct AdvisoryIndex {
    release: &'static Release,
    data_time: u64,
    /// Its entries are sorted by package, and the highest version of a package comes first. In a
    /// file by RPM package, that holds for each module stream of a package.
    file: AdvisoryFile,
}

impl AdvisoryIndex {
    /// Builds the index of a release file and the `meta.json` of its generation. The fields of
    /// both are public, so every rule that the index relies on is checked again. That covers the
    /// whole release file, and the form version and the release's own part of `meta.json`.
    pub fn build(file: impl Into<AdvisoryFile>, meta: &Meta) -> Result<Self, DataError> {
        let mut file = file.into();
        let release = file.check()?;
        check_form_version(meta.form_version.into(), &[FORM_VERSION])?;
        let release_meta = meta.releases.get(release.id).ok_or_else(|| {
            DataError::missing(format_args!("meta.json does not list {}", release.id))
        })?;
        release_meta.check(release.id)?;
        if release_meta.entries as usize != file.entries() {
            return Err(DataError::invalid(format_args!(
                "the file of {} has {} entries, and meta.json says {}",
                release.id,
                file.entries(),
                release_meta.entries
            )));
        }
        let data_time = release_meta.data_time(release.id)?;
        match &mut file {
            AdvisoryFile::Source(file) => file.entries.sort_by(|a, b| {
                a.source
                    .cmp(&b.source)
                    .then_with(|| compare_debian_versions(&b.version, &a.version))
            }),
            AdvisoryFile::Rpm(file) => file.entries.sort_by(RpmEntry::order),
        }
        Ok(Self {
            release,
            data_time,
            file,
        })
    }

    pub fn release(&self) -> &'static Release {
        self.release
    }

    /// The form version of the release file.
    pub fn form_version(&self) -> u32 {
        match &self.file {
            AdvisoryFile::Source(file) => file.form_version,
            AdvisoryFile::Rpm(file) => file.form_version,
        }
    }

    /// The time of the data in Unix seconds.
    pub fn data_time(&self) -> u64 {
        self.data_time
    }

    /// The index for questions, when its data is at most `max_age_days` old at `now`, in Unix
    /// seconds. Older data, and data dated more than one hour after `now`, is
    /// [`DataError::Stale`].
    pub fn fresh(&self, now: u64, max_age_days: u32) -> Result<FreshIndex<'_>, DataError> {
        if self.data_time > now.saturating_add(MAX_AHEAD) {
            return Err(DataError::stale(format_args!(
                "the data of {} is dated in the future",
                self.release.id
            )));
        }
        if now.saturating_sub(self.data_time) > u64::from(max_age_days) * DAY {
            return Err(DataError::stale(format_args!(
                "the data of {} is older than {max_age_days} days",
                self.release.id
            )));
        }
        Ok(FreshIndex { index: self })
    }
}

/// The entries of a package. `entries` is sorted by the name that `name` gives.
fn of_package<'a, T>(entries: &'a [T], name: impl Fn(&T) -> &str, package: &str) -> &'a [T] {
    let start = entries.partition_point(|e| name(e) < package);
    let rest = &entries[start..];
    &rest[..rest.partition_point(|e| name(e) == package)]
}

/// An index whose data is not too old.
#[derive(Debug, Clone, Copy)]
pub struct FreshIndex<'a> {
    index: &'a AdvisoryIndex,
}

/// The fixes above an installed version, the highest version first in each list. Both lists empty
/// means that the data lists no fix above the version. A kernel or a source of kernel modules for
/// which the data has no entry to compare with can be an error instead, as
/// [`FreshIndex::fixes_above`] says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fixes<'a> {
    /// The fixes in the free archive.
    pub free: Vec<&'a Entry>,
    /// The fixes above every fix of the free archive. The server gets them only with a
    /// subscription.
    pub subscription: Vec<&'a Entry>,
}

impl<'a> FreshIndex<'a> {
    /// The fixes of `source` above the version `installed`.
    ///
    /// For a signed kernel source, one with a [`signed_kernel`] alias, `installed` is the version
    /// of the binary package, not of the source.
    ///
    /// Data by RPM package is [`DataError::Invalid`]: [`Self::rpm_fixes_above`] reads it.
    ///
    /// Each of these is an error of this one package:
    ///
    /// * An installed version that is not a Debian version is [`DataError::Invalid`].
    /// * A source that the data does not cover on this release, such as `linux-bluefield` on
    ///   Ubuntu 22.04, is [`DataError::Missing`].
    /// * On Ubuntu, an installed FIPS version with no entry to compare it with is
    ///   [`DataError::Missing`]. So is any version of a `-fips` source with no entry.
    /// * On Ubuntu, a signed kernel source with no entry to compare it with is
    ///   [`DataError::Missing`]. So is a kernel source such as `linux-hwe-7.3` on Ubuntu 26.04,
    ///   for which the feed listed no fix, while it has no entry.
    /// * On Ubuntu 26.04, a source of kernel modules, such as `linux-main-modules-aws`, with no
    ///   entry to compare it with is [`DataError::Missing`].
    pub fn fixes_above(&self, source: &str, installed: &str) -> Result<Fixes<'a>, DataError> {
        let AdvisoryFile::Source(file) = &self.index.file else {
            return Err(DataError::invalid(format_args!(
                "the data of {} is by RPM package, not by source package",
                self.index.release.id
            )));
        };
        if !valid_debian_version(installed) {
            return Err(DataError::invalid(format_args!(
                "bad installed version of {source}: {installed}"
            )));
        }
        let index = self.index;
        let alias = signed_kernel(index.release, source);
        let source = alias.as_deref().unwrap_or(source);
        if NOT_COVERED.contains(&(index.release.id, source)) {
            return Err(DataError::missing(format_args!(
                "the data of {} does not cover {source}",
                index.release.id
            )));
        }
        let mut entries: Vec<&Entry> = of_package(&file.entries, |e| &e.source, source)
            .iter()
            .collect();
        if matches!(index.release.feed, Feed::UbuntuOsv { .. }) {
            let fips = is_fips(installed);
            let fips_source = source.ends_with("-fips");
            // A source named `-fips` exists only in the FIPS archives, and some of its versions
            // have no marker. Any other source has a normal and a FIPS line of versions, and the
            // order between the two lines means nothing.
            if !fips_source {
                entries.retain(|e| is_fips(&e.version) == fips);
            }
            if (fips || fips_source) && entries.is_empty() {
                return Err(DataError::missing(format_args!(
                    "no entry to compare the FIPS version of {source} with"
                )));
            }
            let not_listed = alias.is_some()
                || KERNELS_WITHOUT_A_FIX.contains(&(index.release.id, source))
                || (index.release.id == "ubuntu-26.04" && is_module_source(source));
            if not_listed && entries.is_empty() {
                return Err(DataError::missing(format_args!(
                    "the data of {} has no entry to compare with the installed version of {source}",
                    index.release.id
                )));
            }
        }
        let above =
            |e: &&Entry, version: &str| compare_debian_versions(&e.version, version).is_gt();
        let highest_free = entries.iter().find(|e| e.channel == Channel::Free).copied();
        let (free, mut subscription): (Vec<&Entry>, Vec<&Entry>) = entries
            .into_iter()
            .filter(|e| above(e, installed))
            .partition(|e| e.channel == Channel::Free);
        if let Some(highest) = highest_free {
            subscription.retain(|e| above(e, &highest.version));
        }
        Ok(Fixes { free, subscription })
    }

    /// The fixes of a binary RPM package above the version `installed`, the highest version first.
    /// `module` is the module and the stream of the installed package, or `None` for a normal
    /// build. An empty list means that the data is complete and lists no fix above the version.
    ///
    /// `installed` is `<epoch>:<version>-<release>`. The caller writes `0:` for a package without
    /// an epoch.
    ///
    /// Data by source package is [`DataError::Invalid`]. Each of these is an error of this one
    /// package:
    ///
    /// * A package, a module or a stream with a name that no entry can have is
    ///   [`DataError::Invalid`].
    /// * An installed version of another form, and the build of a module without a `module`, is
    ///   [`DataError::Invalid`].
    /// * A package whose entries are all of other streams is [`DataError::Missing`], because the
    ///   order between two streams means nothing. A normal build counts as a stream of its own.
    /// * A package with no fix above `installed` in data that is not complete is
    ///   [`DataError::Missing`].
    pub fn rpm_fixes_above(
        &self,
        package: &str,
        module: Option<&Module>,
        installed: &str,
    ) -> Result<Vec<&'a RpmEntry>, DataError> {
        let id = self.index.release.id;
        let AdvisoryFile::Rpm(file) = &self.index.file else {
            return Err(DataError::invalid(format_args!(
                "the data of {id} is by source package, not by RPM package"
            )));
        };
        check_names(package, module)?;
        check_version(package, installed, module)?;
        let entries = of_package(&file.entries, |e| &e.package, package);
        let same_stream = || entries.iter().filter(|e| e.module.as_ref() == module);
        if !entries.is_empty() && same_stream().next().is_none() {
            return Err(DataError::missing(format_args!(
                "the data of {id} has no entry of the installed stream of {package}"
            )));
        }
        let fixes: Vec<&RpmEntry> = same_stream()
            .filter(|e| compare_versions(&e.version, installed).is_gt())
            .collect();
        if fixes.is_empty() && !file.complete {
            return Err(DataError::missing(format_args!(
                "the data of {id} is not complete and lists no fix of {package} above {installed}"
            )));
        }
        Ok(fixes)
    }
}

/// Whether a source is one of [`MODULE_SOURCES`].
fn is_module_source(source: &str) -> bool {
    MODULE_SOURCES.iter().any(|name| {
        source
            .strip_prefix(name)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('-'))
    })
}

/// Whether a version of an Ubuntu package is from a FIPS archive, such as
/// `1.1.1f-1ubuntu2.fips.7` or `3.0.2-0ubuntu1.25+Fips1`.
fn is_fips(version: &str) -> bool {
    version.to_ascii_lowercase().contains("fips")
}
