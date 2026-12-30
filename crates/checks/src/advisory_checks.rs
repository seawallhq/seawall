//! The evaluators that compare the installed packages with the security data of their distribution,
//! and the installed kernels with the running one.
//!
//! "The index and the evaluators" and "The checks" of docs/designs/check_library_advisories.md give
//! the rules. An evaluator never answers for what it could not compare: a failed read, and a package
//! that is not in the lists of the distribution, that is half-installed or that the data has no answer
//! for, goes into its [`Outcome`], and the check is then not `clean`.

use std::collections::{HashMap, HashSet};

use advisories::aliases::signed_kernel;
use advisories::form::{DataError, Entry};
use advisories::index::{Fixes, FreshIndex};
use advisories::releases::{Feed, Release};
use protocol::debver::{compare_debian_versions, valid_debian_version};
use protocol::facts::Fact;
use protocol::parse::apt_lists::DISTRIBUTION;
use protocol::parse::kernel_version::UNKNOWN;

use crate::evaluators::Outcome;
use crate::library::{Context, FindingItem, ReadKey, ReadOutcome, Unanswered};

/// The most items, and the most packages without an answer, that an evaluator keeps.
const MAX_KEPT: usize = 500;
/// The most advisory ids of one item. One kernel fix can have thousands, and many packages share it.
const MAX_IDS: usize = 32;

const NO_ADVISORY_DATA: &str = "no_advisory_data";
const UNEXPECTED_VALUE: &str = "unexpected_value";
/// The mark of the running kernel, the last field of its item.
const RUNNING: &str = "running";

/// The states in which the files of the version in the line are on the disk. Every other state is one
/// without an answer.
const ON_THE_DISK: [&str; 5] = [
    "installed",
    "unpacked",
    "half-configured",
    "triggers-awaited",
    "triggers-pending",
];

/// A package with files on the disk: a line of `package_versions`.
struct Package<'a> {
    name: &'a str,
    architecture: &'a str,
    version: &'a str,
    source: &'a str,
    source_version: &'a str,
    state: &'a str,
}

impl Package<'_> {
    /// Whether the version says which files are on the disk. In a half-installed package, they can be
    /// those of another version, or only a part.
    fn has_its_files(&self) -> bool {
        ON_THE_DISK.contains(&self.state)
    }

    /// The key of an item: an exception for one architecture never covers another one.
    fn key(&self) -> String {
        format!("{}:{}", self.name, self.architecture)
    }
}

/// The part of a read that can be compared.
struct Value<'a> {
    /// The whole value, the complete lines of a cut one, or `None`.
    text: Option<&'a str>,
    /// Why the value is not complete.
    failed: Option<&'a str>,
}

/// The value of a fact without an argument. Of a cut value, only the lines before the last line
/// feed count, because the last line can be cut. A value that the fact cannot print is a failed
/// read, and no line of it counts.
fn value<'a>(context: &Context<'a>, fact: Fact) -> Value<'a> {
    let key = ReadKey {
        fact,
        words: Vec::new(),
    };
    let (text, failed) = match context.reads.get(&key) {
        None => (None, Some("read_failed")),
        Some(ReadOutcome::Failed { reason, .. }) => (None, Some(reason.as_str())),
        Some(ReadOutcome::Complete(value)) => (Some(value.as_str()), None),
        Some(ReadOutcome::Partial { value, reason }) => (
            value.rsplit_once('\n').map(|(lines, _)| lines),
            Some(reason.as_str()),
        ),
    };
    if text.is_some_and(|text| !fact.can_print(text)) {
        return Value {
            text: None,
            failed: Some(UNEXPECTED_VALUE),
        };
    }
    Value { text, failed }
}

/// The packages of a value of `package_versions`. It has no package without files on the disk, or with
/// its configuration files only.
fn listed(value: &str) -> impl Iterator<Item = Package<'_>> {
    value.split('\n').filter_map(|line| {
        let mut fields = line.split(' ');
        Some(Package {
            name: fields.next()?,
            architecture: fields.next()?,
            version: fields.next()?,
            source: fields.next()?,
            source_version: fields.next()?,
            state: fields.next()?,
        })
    })
}

/// Two fields of a line.
type Pair<'a> = (&'a str, &'a str);

/// Which packages the lists of the distribution have, by the value of `package_origins`.
struct Origins<'a> {
    /// The version and the origin of each package, by name and architecture. `None` without a value.
    lines: Option<HashMap<Pair<'a>, Pair<'a>>>,
    /// Whether the value is whole, so that a package without a line is a changed one.
    whole: bool,
}

impl<'a> Origins<'a> {
    fn new(value: &Value<'a>) -> Self {
        let line = |line: &'a str| {
            let mut fields = line.split(' ');
            let package = (fields.next()?, fields.next()?);
            Some((package, (fields.next()?, fields.next()?)))
        };
        Self {
            lines: value
                .text
                .map(|text| text.split('\n').filter_map(line).collect()),
            whole: value.failed.is_none(),
        }
    }

    /// Whether "no fix above it" says nothing about the package, because the lists do not have its
    /// version. In a cut or missing value, a package without a line is not named: the failed read
    /// already keeps the check from `clean`.
    fn is_uncovered(&self, package: &Package<'_>) -> bool {
        let Some(lines) = &self.lines else {
            return false;
        };
        match lines.get(&(package.name, package.architecture)) {
            Some(line) => *line != (package.version, DISTRIBUTION),
            None => self.whole,
        }
    }
}

/// `advisories_below_fixed`: the installed packages below a fix of the free archive.
pub(crate) fn advisories_below_fixed(distribution: &str, context: &Context<'_>) -> Outcome {
    let kernel = value(context, Fact::KernelRelease);
    compare(distribution, context, |fixes| fixes.free, Some(&kernel))
}

/// `ubuntu_pro_only`: the installed packages below a fix that only a subscription gives.
pub(crate) fn ubuntu_pro_only(distribution: &str, context: &Context<'_>) -> Outcome {
    compare(distribution, context, |fixes| fixes.subscription, None)
}

/// The index of the target's release when its data is not too old, or the reason why there is none.
/// An index of another release counts as no data, because it could read as clean.
fn usable_index<'a>(
    distribution: &str,
    context: &Context<'a>,
) -> Result<(FreshIndex<'a>, &'static Release), &'static str> {
    let view = context
        .advisories
        .filter(|view| view.index.release().os_release == distribution)
        .ok_or(NO_ADVISORY_DATA)?;
    let index = view
        .index
        .fresh(view.now, view.max_age_days)
        .map_err(|error| error.reason())?;
    Ok((index, view.index.release()))
}

/// Compares each package on the disk with the fixes that `list` takes. With the value of
/// `kernel_release`, each item says whether it is the running kernel, and that item comes first, so
/// that the limit never drops it.
fn compare(
    distribution: &str,
    context: &Context<'_>,
    list: impl for<'a> Fn(Fixes<'a>) -> Vec<&'a Entry>,
    kernel: Option<&Value<'_>>,
) -> Outcome {
    let mut outcome = Outcome::default();
    let (index, release) = match usable_index(distribution, context) {
        Ok(usable) => usable,
        // Nothing is compared then, so this is the only reason.
        Err(reason) => {
            outcome.failed.push(reason.to_string());
            return outcome;
        }
    };
    let packages = value(context, Fact::PackageVersions);
    let origins = value(context, Fact::PackageOrigins);
    let failed = [
        packages.failed,
        origins.failed,
        kernel.and_then(|kernel| kernel.failed),
    ];
    outcome
        .failed
        .extend(failed.into_iter().flatten().map(str::to_string));
    let origins = Origins::new(&origins);
    let mut others = Vec::new();
    for package in packages.text.into_iter().flat_map(listed) {
        let fixes = match fixes_of(&package, index, release, &list) {
            _ if !package.has_its_files() => Err(NO_ADVISORY_DATA),
            Ok(fixes) if fixes.is_empty() && origins.is_uncovered(&package) => {
                Err(NO_ADVISORY_DATA)
            }
            fixes => fixes,
        };
        let fixes = match fixes {
            Ok(fixes) => fixes,
            Err(reason) => {
                outcome.unanswered_count += 1;
                if outcome.unanswered.len() < MAX_KEPT {
                    outcome.unanswered.push(Unanswered {
                        key: package.key(),
                        reason: reason.to_string(),
                    });
                }
                continue;
            }
        };
        let Some(highest) = fixes.first() else {
            continue;
        };
        outcome.item_count += 1;
        let mark = kernel.map(|kernel| match kernel.text {
            None => "unknown",
            Some(running) if image_release(package.name) == Some(running) => RUNNING,
            Some(_) => "-",
        });
        let kept = if mark == Some(RUNNING) {
            &mut outcome.items
        } else {
            &mut others
        };
        if kept.len() == MAX_KEPT {
            continue;
        }
        let ids = joined_ids(&fixes);
        let fields = [
            package.architecture,
            package.version,
            package.source,
            package.source_version,
            highest.version.as_str(),
            ids.as_str(),
        ];
        kept.push(FindingItem {
            key: package.key(),
            fields: fields.into_iter().chain(mark).map(str::to_string).collect(),
        });
    }
    outcome.items.extend(others);
    outcome.items.truncate(MAX_KEPT);
    outcome
}

/// The fixes of the list above an installed package, the highest version first, or the reason why
/// the data has no answer for the package. This is the one place that knows how a package of the
/// target's family is looked up.
fn fixes_of<'a>(
    package: &Package<'_>,
    index: FreshIndex<'a>,
    release: &Release,
    list: impl Fn(Fixes<'a>) -> Vec<&'a Entry>,
) -> Result<Vec<&'a Entry>, &'static str> {
    // The version of a signed source can sort above the version of the kernel that it signs.
    let version = if signed_kernel(release, package.source).is_some() {
        package.version
    } else {
        package.source_version
    };
    let fixes = index
        .fixes_above(package.source, version)
        .map_err(|error: DataError| error.reason())?;
    let fixes = list(fixes);
    if fixes.is_empty()
        && (is_backport(release, version) || is_other_signed_source(release, package.source))
    {
        return Err(NO_ADVISORY_DATA);
    }
    Ok(fixes)
}

/// Whether a version comes from the backports of the release. The data holds the fixes of the
/// stable line only, and a backport sorts above them, so "no fix above it" says nothing.
///
/// On Ubuntu, the marker has the number of the release, such as `~bpo24.04.`: `~bpo` alone is also in
/// security updates that the data covers, such as `1.75.0+dfsg0ubuntu1~bpo0-0ubuntu0.22.04.1`.
fn is_backport(release: &Release, version: &str) -> bool {
    match release.feed {
        Feed::DebianTracker { .. } => version.contains("~bpo"),
        Feed::UbuntuOsv { .. } => release
            .os_release
            .split_once(' ')
            .is_some_and(|(_, number)| version.contains(&format!("~bpo{number}."))),
        Feed::Rpm => false,
    }
}

/// Whether a source of Debian holds signed programs and no kernel, such as `grub-efi-amd64-signed`.
/// Debian lists the fixes under the source that they were built from, such as `grub2`, whose
/// versions have another form: `1+2.06+13+deb12u2` is the signed `2.06-13+deb12u2`. So "no fix above
/// it" says nothing. A signed kernel has an alias and does not end in `-signed`.
fn is_other_signed_source(release: &Release, source: &str) -> bool {
    matches!(release.feed, Feed::DebianTracker { .. }) && source.ends_with("-signed")
}

/// The ids of the fixes joined by commas, those of the highest version first and no id twice. After
/// [`MAX_IDS`] ids, `+<n>` gives the number of the others.
fn joined_ids(fixes: &[&Entry]) -> String {
    let mut seen = HashSet::new();
    let mut kept: Vec<&str> = Vec::new();
    for id in fixes.iter().flat_map(|entry| &entry.ids) {
        if seen.insert(id.as_str()) && kept.len() < MAX_IDS {
            kept.push(id);
        }
    }
    let mut text = kept.join(",");
    if seen.len() > kept.len() {
        text.push_str(&format!(",+{}", seen.len() - kept.len()));
    }
    text
}

/// The release in the name of a `linux-image-*` package, without either spelling of `unsigned`: the
/// one of Ubuntu before it and the one of Debian after it. A meta package gives the rest of its name.
fn image_release(name: &str) -> Option<&str> {
    let rest = name.strip_prefix("linux-image-")?;
    Some(
        rest.strip_prefix("unsigned-")
            .or_else(|| rest.strip_suffix("-unsigned"))
            .unwrap_or(rest),
    )
}

/// Whether the text is the release of a kernel: it starts with three numbers, such as `6.8.0`. The
/// rest of the name of a meta package, such as `generic` or `6.12-amd64`, does not.
pub(crate) fn is_kernel_release(text: &str) -> bool {
    let mut parts = text.splitn(3, '.');
    let is_number = |part: &str| !part.is_empty() && part.bytes().all(|c| c.is_ascii_digit());
    parts.next().is_some_and(is_number)
        && parts.next().is_some_and(is_number)
        && parts
            .next()
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
}

/// The flavour of a kernel release: the release without its first part between `-`, and without the
/// second one when that starts with a digit. `6.8.0-155-generic` gives `generic`, and
/// `6.12.121+deb13-cloud-amd64` gives `cloud-amd64`.
fn flavour(release: &str) -> &str {
    let rest = release.split_once('-').map_or("", |(_, rest)| rest);
    if !rest.starts_with(|c: char| c.is_ascii_digit()) {
        return rest;
    }
    rest.split_once('-').map_or("", |(_, flavour)| flavour)
}

/// The version of the kernel in a `linux-image-*` package. Ubuntu rebuilds a signed image with
/// `+<number>` at the end of the version of the package, and the kernel in it stays the same.
fn kernel_in<'a>(distribution: &str, version: &'a str) -> &'a str {
    match version.rsplit_once('+') {
        Some((kernel, rebuild))
            if distribution.starts_with("ubuntu ")
                && !rebuild.is_empty()
                && rebuild.bytes().all(|c| c.is_ascii_digit()) =>
        {
            kernel
        }
        _ => version,
    }
}

/// `kernel_reboot_pending`: a kernel on the disk of the flavour of the running one with a higher
/// version than the running one. The package of the running kernel counts too, because an upgrade can
/// keep its name. It reads no advisory data, so old data does not hide a waiting reboot.
pub(crate) fn kernel_reboot_pending(distribution: &str, context: &Context<'_>) -> Outcome {
    let packages = value(context, Fact::PackageVersions);
    let kernel = value(context, Fact::KernelRelease);
    let version = value(context, Fact::KernelVersion);
    let mut outcome = Outcome::default();
    let failed = [packages.failed, kernel.failed, version.failed];
    outcome
        .failed
        .extend(failed.into_iter().flatten().map(str::to_string));
    let (Some(lines), Some(running)) = (packages.text, kernel.text) else {
        return outcome;
    };
    // The kernels of the flavour with their release. A meta package is none.
    let kernels: Vec<(&str, Package<'_>)> = listed(lines)
        .filter_map(|package| Some((image_release(package.name)?, package)))
        .filter(|(release, _)| is_kernel_release(release) && flavour(release) == flavour(running))
        .collect();
    let comparable: Vec<&(&str, Package<'_>)> = kernels
        .iter()
        .filter(|(_, package)| package.has_its_files() && valid_debian_version(package.version))
        .collect();
    let order = |a: &str, b: &str| {
        compare_debian_versions(kernel_in(distribution, a), kernel_in(distribution, b))
    };
    // Of two packages with the same kernel, the version of the package decides.
    let by_version = |a: &&Package<'_>, b: &&Package<'_>| {
        order(a.version, b.version).then_with(|| compare_debian_versions(a.version, b.version))
    };
    let own = comparable
        .iter()
        .filter(|(release, _)| *release == running)
        .map(|(_, package)| package)
        .min_by(by_version);
    let newest = comparable
        .iter()
        .map(|(_, package)| package)
        .max_by(by_version);
    // Without the version of the running kernel, that of its package can still prove a finding,
    // because an upgrade that keeps the name of the package only makes this version newer.
    let running_version = version.text.filter(|version| *version != UNKNOWN);
    if let (Some(own), Some(newest)) = (own, newest)
        && let from = running_version.unwrap_or(own.version)
        && order(newest.version, from).is_gt()
    {
        outcome.items.push(FindingItem {
            key: running.to_string(),
            fields: vec![from.to_string(), newest.key(), newest.version.to_string()],
        });
        outcome.item_count = 1;
    }
    if comparable.len() < kernels.len() {
        outcome.failed.push(UNEXPECTED_VALUE.to_string());
    } else if outcome.failed.is_empty()
        && (own.is_none() || (running_version.is_none() && outcome.items.is_empty()))
    {
        // The list is whole and has no package of the running kernel, or the version of that kernel
        // is not known, so there is no version to compare. In a cut list, the package can be in the
        // part that is missing.
        outcome.failed.push("cannot_tell".to_string());
    }
    outcome
}
