//! The three evaluators on package lists in the form of the fact `package_versions`: the security
//! data in each state, failed and cut reads, packages without an answer, the limits, and the names of
//! the kernels. The advisory data is synthetic.

mod common;

use std::collections::BTreeMap;

use advisories::form::{Channel, Entry, FORM_VERSION, Meta, ReleaseFile, ReleaseMeta};
use advisories::index::AdvisoryIndex;
use checks::library::State;
use checks::{
    AdvisoryView, Check, Context, Evaluation, Fact, FindingItem, Library, ReadKey, ReadOutcome,
};

use Channel::{DebianElts, Free, UbuntuPro};
use common::{TODAY, complete, failed, item, key, partial};

const BELOW: &str = "advisories_below_fixed";
const PRO: &str = "ubuntu_pro_only";
const REBOOT: &str = "kernel_reboot_pending";

const UBUNTU_20: &str = "ubuntu 20.04";
const DEBIAN_12: &str = "debian 12";
const DEBIAN_13: &str = "debian 13";
const UBUNTU_22: &str = "ubuntu 22.04";
const UBUNTU_24: &str = "ubuntu 24.04";

const DEBIAN_KERNEL: &str = "6.12.121+deb13-amd64";
const MAX_AGE_DAYS: u32 = 7;
const DAY: u64 = 86_400;

fn check(evaluator: &str) -> Check {
    let text = format!(
        "[[check]]\nid = \"a-check\"\narea = \"packages\"\ntitle = \"A check\"\n\
         class = \"human-only\"\nexposure = \"hardening\"\nprofiles = [\"strict\"]\n\
         distributions = [\"debian 12\", \"debian 13\", \"ubuntu 20.04\", \"ubuntu 22.04\", \"ubuntu 24.04\"]\n\
         advice = \"Some advice.\"\nevaluator = \"{evaluator}\"\n"
    );
    let library = Library::parse_area("packages", &text).unwrap_or_else(|e| panic!("{e}"));
    library.check("a-check").unwrap().clone()
}

fn entry(source: &str, version: &str, channel: Channel) -> Entry {
    Entry {
        source: source.to_string(),
        version: version.to_string(),
        channel,
        ids: vec!["CVE-2026-0001".to_string()],
    }
}

fn index_of(distribution: &str, entries: Vec<Entry>) -> AdvisoryIndex {
    let id = distribution.replace(' ', "-");
    let time = "2026-01-02T03:04:05Z".to_string();
    let release = ReleaseMeta {
        url: "https://feed.example/data".to_string(),
        fetch_time: time.clone(),
        feed_time: None,
        data_time: time,
        download_sha256: "0".repeat(64),
        file_sha256: "0".repeat(64),
        entries: u32::try_from(entries.len()).unwrap(),
    };
    let meta = Meta {
        form_version: FORM_VERSION,
        generation: "20260102T030405Z".to_string(),
        releases: BTreeMap::from([(id.clone(), release)]),
    };
    let file = ReleaseFile {
        form_version: FORM_VERSION,
        release: id,
        entries,
    };
    AdvisoryIndex::build(file, &meta).unwrap_or_else(|e| panic!("{e}"))
}

fn index(distribution: &str, entries: &[(&str, &str, Channel)]) -> AdvisoryIndex {
    let entries = entries.iter().map(|(s, v, c)| entry(s, v, *c)).collect();
    index_of(distribution, entries)
}

fn view(index: &AdvisoryIndex) -> AdvisoryView<'_> {
    AdvisoryView {
        index,
        now: index.data_time() + DAY,
        max_age_days: MAX_AGE_DAYS,
    }
}

/// The value of `package_origins` with each package of the list from the distribution. A cut list gives a
/// cut value, and a failed one the same failure.
fn all_from_the_distribution(packages: &ReadOutcome) -> ReadOutcome {
    let origins = |lines: &str| -> String {
        let lines = lines.lines().filter(|line| line.split(' ').count() == 6);
        let line = |line: &str| {
            let fields: Vec<&str> = line.split(' ').take(3).collect();
            format!("{} distribution\n", fields.join(" "))
        };
        lines.map(line).collect()
    };
    match packages {
        ReadOutcome::Complete(value) => complete(origins(value).trim_end()),
        ReadOutcome::Partial { value, reason } => ReadOutcome::Partial {
            value: origins(value.rsplit_once('\n').map_or("", |(lines, _)| lines)),
            reason: reason.clone(),
        },
        failed => failed.clone(),
    }
}

/// The version of the installed package of the running kernel, as a kernel of this package gives it.
fn version_of_running(packages: &ReadOutcome, kernel: &ReadOutcome) -> ReadOutcome {
    let (ReadOutcome::Complete(value) | ReadOutcome::Partial { value, .. }) = packages else {
        return complete("unknown");
    };
    let ReadOutcome::Complete(release) = kernel else {
        return kernel.clone();
    };
    let names = [
        format!("linux-image-{release} "),
        format!("linux-image-unsigned-{release} "),
        format!("linux-image-{release}-unsigned "),
    ];
    let own = |line: &&str| names.iter().any(|name| line.starts_with(name));
    let version = value.lines().find(own).and_then(|l| l.split(' ').nth(2));
    complete(version.unwrap_or("unknown"))
}

/// The reads of a server whose packages are all from the distribution, and whose kernel is the one of
/// its installed package.
fn run_reads(
    evaluator: &str,
    distribution: &str,
    advisories: Option<AdvisoryView<'_>>,
    packages: ReadOutcome,
    kernel: ReadOutcome,
) -> Evaluation {
    let origins = all_from_the_distribution(&packages);
    let version = version_of_running(&packages, &kernel);
    let reads = [packages, origins, kernel, version];
    run_all(evaluator, distribution, advisories, reads)
}

/// The reads are those of `package_versions`, `package_origins`, `kernel_release` and `kernel_version`.
fn run_all(
    evaluator: &str,
    distribution: &str,
    advisories: Option<AdvisoryView<'_>>,
    [packages, origins, kernel, version]: [ReadOutcome; 4],
) -> Evaluation {
    let reads: BTreeMap<ReadKey, ReadOutcome> = BTreeMap::from([
        (key(Fact::PackageVersions, &[]), packages),
        (key(Fact::PackageOrigins, &[]), origins),
        (key(Fact::KernelRelease, &[]), kernel),
        (key(Fact::KernelVersion, &[]), version),
    ]);
    check(evaluator).evaluate(&Context {
        distribution: Some(distribution),
        reads: &reads,
        requirements: &BTreeMap::new(),
        today: TODAY,
        advisories,
    })
}

/// The evaluation with fresh data and both reads complete.
fn run(evaluator: &str, index: &AdvisoryIndex, lines: &[&str], kernel: &str) -> Evaluation {
    let distribution = index.release().os_release;
    let packages = complete(&lines.join("\n"));
    let view = Some(view(index));
    run_reads(evaluator, distribution, view, packages, complete(kernel))
}

/// Asserts a finding with exactly these items and nothing missing.
fn finding(e: &Evaluation, items: &[FindingItem]) {
    assert_eq!(e.state, State::Finding, "{e:?}");
    assert_eq!((&e.reason, e.read_failed), (&None, false), "{e:?}");
    assert_eq!((e.items.as_slice(), e.item_count), (items, items.len()));
    assert_eq!((e.unanswered.len(), e.unanswered_count), (0, 0));
}

fn clean(e: &Evaluation) {
    assert_eq!((e.state, &e.reason), (State::Clean, &None), "{e:?}");
    assert_eq!((e.item_count, e.unanswered_count), (0, 0), "{e:?}");
}

fn check_failed(e: &Evaluation, reason: &str) {
    let got = (e.state, e.reason.as_deref());
    assert_eq!(got, (State::CheckFailed, Some(reason)), "{e:?}");
    assert!(e.items.is_empty() && !e.read_failed, "{e:?}");
}

fn unanswered(e: &Evaluation) -> Vec<(&str, &str)> {
    let packages = e.unanswered.iter();
    packages
        .map(|u| (u.key.as_str(), u.reason.as_str()))
        .collect()
}

// --- The comparison with the data ------------------------------------------------------------

/// `alpha` has a free fix and a higher subscription fix, `beta` only a subscription fix, and `gamma`
/// is below its fix on one architecture only. `delta` is below its fix in each state that has the files
/// of a known version on the disk. The fault: a state that is not `installed` hides it.
#[test]
fn packages_below_a_fix() {
    for (distribution, subscription, state) in [
        (DEBIAN_13, DebianElts, "unpacked"),
        (DEBIAN_13, DebianElts, "half-configured"),
        (UBUNTU_24, UbuntuPro, "triggers-awaited"),
        (UBUNTU_24, UbuntuPro, "triggers-pending"),
    ] {
        let index = index(
            distribution,
            &[
                ("alpha", "1.0-3", Free),
                ("alpha", "1.0-5", subscription),
                ("beta", "2.0-2", subscription),
                ("gamma-source", "3.0-2", Free),
                ("delta", "4.0-2", Free),
                ("delta", "4.0-3", subscription),
            ],
        );
        let delta = format!("delta amd64 4.0-1 delta 4.0-1 {state}");
        let lines = [
            "alpha amd64 1.0-1 alpha 1.0-1 installed",
            "beta amd64 2.0-1 beta 2.0-1 installed",
            &delta,
            // The binary version differs from the source version, which is the one that counts.
            "gamma amd64 1:9.0 gamma-source 3.0-2 installed",
            "gamma i386 1:9.0 gamma-source 3.0-1 installed",
        ];
        let id = "CVE-2026-0001";
        let free = [
            item(
                "alpha:amd64",
                &["amd64", "1.0-1", "alpha", "1.0-1", "1.0-3", id, "-"],
            ),
            item(
                "delta:amd64",
                &["amd64", "4.0-1", "delta", "4.0-1", "4.0-2", id, "-"],
            ),
            item(
                "gamma:i386",
                &["i386", "1:9.0", "gamma-source", "3.0-1", "3.0-2", id, "-"],
            ),
        ];
        finding(&run(BELOW, &index, &lines, DEBIAN_KERNEL), &free);
        let pro = [
            item(
                "alpha:amd64",
                &["amd64", "1.0-1", "alpha", "1.0-1", "1.0-5", id],
            ),
            item(
                "beta:amd64",
                &["amd64", "2.0-1", "beta", "2.0-1", "2.0-2", id],
            ),
            item(
                "delta:amd64",
                &["amd64", "4.0-1", "delta", "4.0-1", "4.0-3", id],
            ),
        ];
        finding(&run(PRO, &index, &lines, DEBIAN_KERNEL), &pro);
        let fixed = [
            "alpha amd64 1.0-5 alpha 1.0-5 installed",
            "beta amd64 2.0-2 beta 2.0-2 installed",
            "other amd64 1 other 1 installed",
        ];
        clean(&run(BELOW, &index, &fixed, DEBIAN_KERNEL));
        clean(&run(PRO, &index, &fixed, DEBIAN_KERNEL));
    }
}

/// The version of the signed source sorts above the fix, and the one of the kernel below it.
#[test]
fn a_signed_kernel_compares_by_the_version_of_its_package() {
    let index = index(DEBIAN_13, &[("linux", "6.12.122-2", Free)]);
    let line =
        "linux-image-6.12.122+deb13-amd64 amd64 6.12.122-1 linux-signed-amd64 6.12.122+1 installed";
    let e = run(BELOW, &index, &[line], "6.12.122+deb13-amd64");
    let fields = [
        "amd64",
        "6.12.122-1",
        "linux-signed-amd64",
        "6.12.122+1",
        "6.12.122-2",
        "CVE-2026-0001",
        "running",
    ];
    let key = "linux-image-6.12.122+deb13-amd64:amd64";
    finding(&e, &[item(key, &fields)]);
}

#[test]
fn the_running_kernel_has_a_mark() {
    let marks = |e: &Evaluation| -> Vec<(String, String)> {
        e.items
            .iter()
            .map(|i| (i.key.clone(), i.fields.last().unwrap().clone()))
            .collect()
    };
    for (distribution, running, name) in [
        (DEBIAN_13, DEBIAN_KERNEL, "linux-image-6.12.121+deb13-amd64"),
        (
            DEBIAN_13,
            DEBIAN_KERNEL,
            "linux-image-6.12.121+deb13-amd64-unsigned",
        ),
        (
            UBUNTU_24,
            "6.8.0-155-generic",
            "linux-image-unsigned-6.8.0-155-generic",
        ),
    ] {
        let index = index(distribution, &[("linux", "9.0-1", Free)]);
        let mut lines = [
            format!("{name} amd64 6.0-1 linux 6.0-1 installed"),
            "linux-image-5.0.0-1-generic amd64 5.0-1 linux 5.0-1 installed".to_string(),
            "linux-image-generic amd64 6.0-1 linux 6.0-1 installed".to_string(),
        ];
        lines.sort();
        let lines = lines.each_ref().map(String::as_str);
        let e = run(BELOW, &index, &lines, running);
        let marks_of = |own: &str, other: &str| {
            [
                (format!("{name}:amd64"), own.to_string()),
                (
                    "linux-image-5.0.0-1-generic:amd64".to_string(),
                    other.to_string(),
                ),
                ("linux-image-generic:amd64".to_string(), other.to_string()),
            ]
        };
        assert_eq!(marks(&e), marks_of("running", "-"), "{name}");
        assert!(!e.read_failed, "{name}");

        // Without the running release, no mark is known, and a list without a finding is not clean.
        let read = |line: &str| {
            let (packages, kernel) = (complete(line), failed("read_failed"));
            run_reads(BELOW, distribution, Some(view(&index)), packages, kernel)
        };
        let e = read(&lines.join("\n"));
        let mut unknown = marks_of("unknown", "unknown");
        unknown.sort();
        assert_eq!(marks(&e), unknown, "{name}");
        assert!(e.read_failed, "{name}");
        check_failed(&read("other all 1 other 1 installed"), "read_failed");
    }
}

// --- The data --------------------------------------------------------------------------------

/// One input that is a finding of all three evaluators, with the data in each state. Only the check
/// for a waiting reboot answers without data that can be used.
#[test]
fn the_state_of_the_data() {
    let entries = [("alpha", "1.0-3", Free), ("alpha", "1.0-5", DebianElts)];
    let index_13 = index(DEBIAN_13, &entries);
    let index_12 = index(DEBIAN_12, &entries);
    let lines = "alpha amd64 1.0-1 alpha 1.0-1 installed\n\
                 linux-image-6.12.121+deb13-amd64 amd64 6.12.121-1 linux-signed-amd64 6.12.121+1 installed\n\
                 linux-image-6.12.122+deb13-amd64 amd64 6.12.122-1 linux-signed-amd64 6.12.122+1 installed";
    let time = index_13.data_time();
    let at = |now: u64| {
        Some(AdvisoryView {
            index: &index_13,
            now,
            max_age_days: MAX_AGE_DAYS,
        })
    };
    let oldest = time + u64::from(MAX_AGE_DAYS) * DAY;
    for (name, advisories, reason) in [
        ("fresh", at(oldest), None),
        ("none", None, Some("no_advisory_data")),
        (
            "another release",
            Some(view(&index_12)),
            Some("no_advisory_data"),
        ),
        ("old", at(oldest + 1), Some("advisory_data_stale")),
        ("future", at(time - 3601), Some("advisory_data_stale")),
    ] {
        for evaluator in [BELOW, PRO, REBOOT] {
            let (packages, kernel) = (complete(lines), complete(DEBIAN_KERNEL));
            let e = run_reads(evaluator, DEBIAN_13, advisories, packages, kernel);
            match reason {
                Some(reason) if evaluator != REBOOT => check_failed(&e, reason),
                _ => assert_eq!(
                    (e.state, e.item_count),
                    (State::Finding, 1),
                    "{evaluator} {name}: {e:?}"
                ),
            }
        }
    }
}

// --- The reads -------------------------------------------------------------------------------

#[test]
fn a_read_that_is_not_complete_is_never_clean() {
    let index = index(
        DEBIAN_13,
        &[("alpha", "1.0-3", Free), ("alpha", "1.0-5", DebianElts)],
    );
    let running =
        "linux-image-6.12.121+deb13-amd64 amd64 6.12.121-1 linux-signed-amd64 6.12.121+1 installed";
    let newer =
        "linux-image-6.12.122+deb13-amd64 amd64 6.12.122-1 linux-signed-amd64 6.12.122+1 installed";
    let below = "alpha amd64 1.0-1 alpha 1.0-1 installed";
    let read = |evaluator: &str, packages: ReadOutcome| {
        let kernel = complete(DEBIAN_KERNEL);
        run_reads(evaluator, DEBIAN_13, Some(view(&index)), packages, kernel)
    };
    for (evaluator, proof) in [
        (BELOW, format!("{below}\n{running}")),
        (PRO, format!("{below}\n{running}")),
        (REBOOT, format!("{running}\n{newer}")),
    ] {
        check_failed(&read(evaluator, failed("deadline")), "deadline");
        let e = read(evaluator, failed("helper_too_old"));
        let got = (e.state, e.reason.as_deref());
        assert_eq!(got, (State::NotChecked, Some("helper_too_old")));

        let e = read(evaluator, partial(&format!("{proof}\nzz am")));
        assert_eq!((e.state, e.item_count), (State::Finding, 1), "{evaluator}");
        assert!(e.read_failed, "{evaluator}");
        // The last line is the finding, and it can be cut.
        let (cut, whole) = match evaluator {
            REBOOT => (proof.clone(), running.to_string()),
            _ => (below.to_string(), running.to_string()),
        };
        check_failed(&read(evaluator, partial(&cut)), "output_limit");
        check_failed(
            &read(evaluator, partial(&format!("{whole}\n"))),
            "output_limit",
        );
        // One line that the fact cannot print stops the whole list, also next to a proof.
        for lines in [
            format!("{running}\nzz amd64 1"),
            format!("{proof}\nzz amd64 1"),
        ] {
            check_failed(&read(evaluator, complete(&lines)), "unexpected_value");
        }
    }
    // The running release of a cut list can be in the missing part, and a failed one is no release.
    let e = read(REBOOT, partial(&format!("{newer}\n")));
    check_failed(&e, "output_limit");
    let (packages, kernel) = (complete(running), failed("read_failed"));
    let e = run_reads(REBOOT, DEBIAN_13, None, packages, kernel);
    check_failed(&e, "read_failed");
}

// --- Packages without an answer --------------------------------------------------------------

#[test]
fn a_package_without_an_answer_is_reported_and_never_clean() {
    let ubuntu = index(
        UBUNTU_24,
        &[("alpha", "1.0-3", Free), ("alpha", "1.0-5", UbuntuPro)],
    );
    let bluefield = "linux-bluefield amd64 1 linux-bluefield 1 installed";
    let bad = "zeta amd64 x zeta x installed";
    let missing = ("linux-bluefield:amd64", "no_advisory_data");
    let unreadable = ("zeta:amd64", "advisory_parse_failed");
    for evaluator in [BELOW, PRO] {
        let e = run(evaluator, &ubuntu, &[bluefield], "6.8.0-155-generic");
        check_failed(&e, "no_advisory_data");
        assert_eq!(unanswered(&e), [missing]);
        // The first package of the list gives the reason.
        let e = run(evaluator, &ubuntu, &[bluefield, bad], "6.8.0-155-generic");
        check_failed(&e, "no_advisory_data");
        assert_eq!(unanswered(&e), [missing, unreadable]);
        let lines = ["alpha amd64 1.0-1 alpha 1.0-1 installed", bluefield];
        let e = run(evaluator, &ubuntu, &lines, "6.8.0-155-generic");
        assert_eq!((e.state, e.item_count), (State::Finding, 1), "{e:?}");
        assert_eq!(unanswered(&e), [missing]);
        assert!(e.read_failed);
        // The files of a half-installed package can be of any version, also when dpkg names one.
        for version in ["1.0-1", "1.0-9", "-"] {
            let half = format!("alpha amd64 {version} alpha {version} half-installed");
            let e = run(evaluator, &ubuntu, &[&half], "6.8.0-155-generic");
            check_failed(&e, "no_advisory_data");
            assert_eq!(unanswered(&e), [("alpha:amd64", "no_advisory_data")]);
        }
    }

    // The data says nothing about a backport that sorts above its fixes.
    let kernel_of_backports = "linux-image-6.12.90+deb12-amd64 amd64 6.12.90-1~bpo12+1 linux-signed-amd64 6.12.90+1~bpo12+1 installed";
    let openvpn = "openvpn amd64 2.6.12-0ubuntu0.24.04.3~bpo22.04.1 openvpn 2.6.12-0ubuntu0.24.04.3~bpo22.04.1 installed";
    // This one is a security update, although its version contains `~bpo`.
    let rustc = "rustc amd64 1.75.0+dfsg0ubuntu1~bpo0-0ubuntu0.22.04.1 rustc 1.75.0+dfsg0ubuntu1~bpo0-0ubuntu0.22.04.1 installed";
    // Debian lists the fixes of a signed boot loader under the source that it was built from.
    let debian_grub = "grub-efi-amd64-signed amd64 1+2.06+13+deb12u1 grub-efi-amd64-signed 1+2.06+13+deb12u1 installed";
    // Ubuntu lists them under the signed source.
    let ubuntu_grub = "grub-efi-amd64-signed amd64 1.2+2.06-2 grub2-signed 1.2 installed";
    let debian = index(
        DEBIAN_12,
        &[
            ("grub2", "2.06-13+deb12u2", Free),
            ("linux", "6.1.170-1", Free),
        ],
    );
    let jammy = index(
        UBUNTU_22,
        &[
            ("grub2-signed", "1.2", Free),
            ("openvpn", "2.5.11-0ubuntu0.22.04.6", Free),
            ("rustc", "1.75.0+dfsg0ubuntu1~bpo0-0ubuntu0.22.04.1", Free),
        ],
    );
    for (index, line, key) in [
        (
            &debian,
            kernel_of_backports,
            "linux-image-6.12.90+deb12-amd64:amd64",
        ),
        (&debian, debian_grub, "grub-efi-amd64-signed:amd64"),
        (&jammy, openvpn, "openvpn:amd64"),
    ] {
        let e = run(BELOW, index, &[line], "6.1.0-56-amd64");
        check_failed(&e, "no_advisory_data");
        assert_eq!(unanswered(&e), [(key, "no_advisory_data")]);
    }
    let covered = [ubuntu_grub, rustc];
    clean(&run(BELOW, &jammy, &covered, "5.15.0-217-generic"));
}

/// The fault: a package from another archive has no entry in the data, so it counts as clean.
#[test]
fn a_package_from_another_archive_is_never_clean() {
    let covered = "alpha amd64 1.0-3 alpha 1.0-3 installed";
    let packages = format!("{covered}\nzeta all 2.0-1 zeta 2.0-1 installed");
    let origins = "alpha amd64 1.0-3 distribution";
    let missing = [("zeta:all", "no_advisory_data")];
    for (distribution, kernel) in [
        (DEBIAN_13, DEBIAN_KERNEL),
        (UBUNTU_20, "5.4.0-1-generic"),
        (UBUNTU_24, "6.8.0-155-generic"),
    ] {
        let index = index(distribution, &[("alpha", "1.0-3", Free)]);
        for evaluator in [BELOW, PRO] {
            let read = |packages: &str, origins: ReadOutcome| {
                let kernel = complete(kernel);
                let reads = [complete(packages), origins, kernel, complete("unknown")];
                run_all(evaluator, distribution, Some(view(&index)), reads)
            };
            let line = |line: &str| read(&packages, complete(&format!("{origins}\n{line}")));
            clean(&line("zeta all 2.0-1 distribution"));
            for foreign in [
                "zeta all 2.0-1 other",
                // The package changed between the two reads, or only its other architecture has a line.
                "zeta all 2.0-2 distribution",
                "zeta amd64 2.0-1 distribution",
            ] {
                let e = line(foreign);
                check_failed(&e, "no_advisory_data");
                assert_eq!(unanswered(&e), missing, "{foreign}");
            }
            let e = read(&packages, complete(origins));
            check_failed(&e, "no_advisory_data");
            assert_eq!(unanswered(&e), missing);

            // A failed read names no package, and a cut one names those of its whole lines.
            for reason in ["read_failed", "deadline"] {
                let e = read(&packages, failed(reason));
                check_failed(&e, reason);
                assert_eq!(unanswered(&e), []);
            }
            let e = read(&packages, partial(&format!("{origins}\nzeta all")));
            check_failed(&e, "output_limit");
            assert_eq!(unanswered(&e), []);
            let e = read(
                &packages,
                partial(&format!("{origins}\nzeta all 2.0-1 other\n")),
            );
            check_failed(&e, "output_limit");
            assert_eq!(unanswered(&e), missing);
            check_failed(&read(&packages, complete("zeta all")), "unexpected_value");
        }

        // A fix above the version stays a finding, whatever the origin is.
        let below = "alpha amd64 1.0-1 alpha 1.0-1 installed";
        let reads = [
            complete(below),
            complete("alpha amd64 1.0-1 other"),
            complete(kernel),
            complete("unknown"),
        ];
        let e = run_all(BELOW, distribution, Some(view(&index)), reads);
        assert_eq!((e.state, e.item_count), (State::Finding, 1), "{e:?}");
        assert_eq!((unanswered(&e).len(), e.read_failed), (0, false));
    }
}

/// The faults: an id twice, or in another order than that of the versions; and the marker of a backport
/// that hides a fix above it.
#[test]
fn a_package_below_two_fixes_and_a_backport_below_a_fix() {
    let with_ids = |version: &str, ids: &[&str]| Entry {
        ids: ids.iter().map(|id| id.to_string()).collect(),
        ..entry("alpha", version, Free)
    };
    let entries = vec![
        with_ids("1.0-4", &["CVE-2026-0002", "CVE-2026-0003"]),
        with_ids("1.0-5", &["CVE-2026-0001", "CVE-2026-0002"]),
        entry("beta", "2.0-1", Free),
    ];
    let index = index_of(DEBIAN_12, entries);
    let lines = [
        "alpha amd64 1.0-1 alpha 1.0-1 installed",
        "beta amd64 2.0-1~bpo12+1 beta 2.0-1~bpo12+1 installed",
    ];
    let ids = "CVE-2026-0001,CVE-2026-0002,CVE-2026-0003";
    let old = "2.0-1~bpo12+1";
    let id = "CVE-2026-0001";
    let items = [
        item(
            "alpha:amd64",
            &["amd64", "1.0-1", "alpha", "1.0-1", "1.0-5", ids, "-"],
        ),
        item("beta:amd64", &["amd64", old, "beta", old, "2.0-1", id, "-"]),
    ];
    finding(&run(BELOW, &index, &lines, "6.1.0-56-amd64"), &items);
}

// --- The limits ------------------------------------------------------------------------------

#[test]
fn an_evaluator_keeps_500_items_and_32_ids() {
    let mut kernel = entry("linux", "9.0-1", Free);
    kernel.ids = (1..=33).map(|n| format!("CVE-2026-{n:04}")).collect();
    let debian = index_of(DEBIAN_13, vec![kernel, entry("alpha", "2.0-1", Free)]);
    let mut lines: Vec<String> = (0..500)
        .map(|n| format!("a{n:03} all 1.0-1 alpha 1.0-1 installed"))
        .collect();
    lines.push(
        "linux-image-6.12.121+deb13-amd64 amd64 6.12.121-1 linux-signed-amd64 6.12.121+1 installed"
            .to_string(),
    );
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    let e = run(BELOW, &debian, &lines, DEBIAN_KERNEL);
    assert_eq!((e.items.len(), e.item_count), (500, 501));
    assert!(e.read_failed);
    assert_eq!(e.items[0].key, "linux-image-6.12.121+deb13-amd64:amd64");
    assert_eq!(e.items[1].key, "a000:all");
    let ids: Vec<&str> = e.items[0].fields[5].split(',').collect();
    assert_eq!(
        (ids.len(), ids[0], ids[31], ids[32]),
        (33, "CVE-2026-0001", "CVE-2026-0032", "+1")
    );

    let lines: Vec<String> = (0..501)
        .map(|n| format!("a{n:03} all x alpha x installed"))
        .collect();
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    let e = run(BELOW, &debian, &lines, DEBIAN_KERNEL);
    check_failed(&e, "advisory_parse_failed");
    assert_eq!((e.unanswered.len(), e.unanswered_count), (500, 501));
}

// --- The waiting reboot ----------------------------------------------------------------------

/// The lines `linux-image-<name> amd64 <version> linux <version> <state>`, sorted as the fact is.
fn kernels(packages: &[(&str, &str)]) -> String {
    let mut lines: Vec<String> = packages
        .iter()
        .map(|(name, rest)| {
            let (version, state) = rest.split_once(' ').unwrap_or((rest, "installed"));
            format!("linux-image-{name} amd64 {version} linux {version} {state}")
        })
        .collect();
    lines.sort();
    lines.join("\n")
}

#[test]
fn a_newer_installed_kernel_of_the_flavour_waits_for_a_reboot() {
    let state = |distribution: &str, running: &str, packages: &[(&str, &str)]| {
        let (list, kernel) = (complete(&kernels(packages)), complete(running));
        run_reads(REBOOT, distribution, None, list, kernel)
    };
    for (distribution, running, version, newer, newer_version) in [
        (
            DEBIAN_13,
            "6.12.121+deb13-cloud-amd64",
            "6.12.121-1",
            "6.12.122+deb13-cloud-amd64",
            "6.12.122-1",
        ),
        (
            DEBIAN_12,
            "6.1.0-56-cloud-amd64",
            "6.1.176-1",
            "6.1.0-59-cloud-amd64-unsigned",
            "6.1.195-1",
        ),
        (
            UBUNTU_24,
            "6.8.0-99-generic",
            "6.8.0-99.99",
            "unsigned-6.8.0-155-generic",
            "6.8.0-155.155",
        ),
    ] {
        let e = state(
            distribution,
            running,
            &[(running, version), (newer, newer_version)],
        );
        let newest = format!("linux-image-{newer}:amd64");
        finding(&e, &[item(running, &[version, &newest, newer_version])]);
        // The running kernel is the newest one.
        let running = newer.replace("unsigned-", "").replace("-unsigned", "");
        let e = state(distribution, &running, &[(running.as_str(), newer_version)]);
        clean(&e);
        // The files of a newer one can be on the disk before it is fully installed. Those of a
        // half-installed one have no known version.
        let flavour = if distribution == UBUNTU_24 {
            "generic"
        } else {
            "cloud-amd64"
        };
        let other = format!("7.0.0-1-{flavour}");
        let beside = |in_state: &str| {
            let own = format!("{newer_version} triggers-pending");
            let other_version = format!("{newer_version}0 {in_state}");
            let packages = [(running.as_str(), own.as_str()), (&other, &other_version)];
            state(distribution, &running, &packages)
        };
        let e = beside("unpacked");
        assert_eq!((e.state, e.item_count), (State::Finding, 1), "{e:?}");
        check_failed(&beside("half-installed"), "unexpected_value");
    }

    // A kernel of another flavour, and a meta package, also one that looks like a kernel.
    for (distribution, running, other) in [
        (
            DEBIAN_13,
            "6.12.121+deb13-amd64",
            "6.12.122+deb13-cloud-amd64",
        ),
        (
            DEBIAN_13,
            "6.12.121+deb13-cloud-amd64",
            "6.12.122+deb13-amd64",
        ),
        (DEBIAN_13, "6.12.121+deb13-amd64", "amd64"),
        (DEBIAN_12, "6.1.0-56-amd64", "6.12-amd64"),
        (UBUNTU_24, "6.8.0-155-generic", "generic"),
    ] {
        clean(&state(
            distribution,
            running,
            &[(running, "6.0-1"), (other, "99.0-1")],
        ));
    }

    // Without a package of the running kernel, or with a version that has no order, no state is known.
    let e = state(
        DEBIAN_13,
        DEBIAN_KERNEL,
        &[("6.12.122+deb13-amd64", "6.12.122-1")],
    );
    check_failed(&e, "cannot_tell");
    let e = state(
        DEBIAN_13,
        DEBIAN_KERNEL,
        &[
            (DEBIAN_KERNEL, "6.12.121-1"),
            ("6.12.122+deb13-amd64", "abc"),
        ],
    );
    check_failed(&e, "unexpected_value");
}

/// The fault: an upgrade that keeps the package name of the running kernel shows no waiting reboot.
#[test]
fn an_upgrade_that_keeps_the_name_of_the_kernel_waits_for_a_reboot() {
    let state =
        |distribution: &str, release: &str, version: ReadOutcome, packages: &[(&str, &str)]| {
            let packages = complete(&kernels(packages));
            let origins = all_from_the_distribution(&packages);
            let reads = [packages, origins, complete(release), version];
            run_all(REBOOT, distribution, None, reads)
        };
    let debian = (DEBIAN_KERNEL, "6.12.121-2");
    let newest = format!("linux-image-{DEBIAN_KERNEL}:amd64");
    let e = state(DEBIAN_13, DEBIAN_KERNEL, complete("6.12.121-1"), &[debian]);
    let fields = ["6.12.121-1", &newest, "6.12.121-2"];
    finding(&e, &[item(DEBIAN_KERNEL, &fields)]);
    let e = state(DEBIAN_13, DEBIAN_KERNEL, complete("6.12.121-2"), &[debian]);
    clean(&e);
    // Debian never adds `+<n>` to a signed image, so there it is a newer version.
    let rebuilt = (DEBIAN_KERNEL, "6.12.121-1+1");
    let e = state(DEBIAN_13, DEBIAN_KERNEL, complete("6.12.121-1"), &[rebuilt]);
    assert_eq!((e.state, e.item_count), (State::Finding, 1));

    // Without the running version, a newer kernel is still a finding, and none is no answer.
    let newer = ("6.12.122+deb13-amd64", "6.12.122-1");
    let newest = "linux-image-6.12.122+deb13-amd64:amd64";
    let fields = ["6.12.121-2", newest, "6.12.122-1"];
    for (version, reason) in [
        (complete("unknown"), "cannot_tell"),
        (failed("deadline"), "deadline"),
    ] {
        let e = state(DEBIAN_13, DEBIAN_KERNEL, version.clone(), &[debian]);
        check_failed(&e, reason);
        let e = state(DEBIAN_13, DEBIAN_KERNEL, version, &[debian, newer]);
        assert_eq!(e.items, [item(DEBIAN_KERNEL, &fields)], "{reason}");
        assert_eq!(e.read_failed, reason == "deadline");
    }
    // The running version does not say that its package is installed.
    let e = state(DEBIAN_13, DEBIAN_KERNEL, complete("6.12.121-1"), &[newer]);
    check_failed(&e, "cannot_tell");

    // Ubuntu rebuilds a signed image with `+<n>` at the end of its version, and the kernel in it is the
    // same.
    let release = "6.17.0-42-generic";
    let running = "6.17.0-42.42";
    let state = |packages: &[(&str, &str)]| state(UBUNTU_24, release, complete(running), packages);
    clean(&state(&[(release, "6.17.0-42.42+1")]));
    clean(&state(&[(release, "6.17.0-42.42")]));
    let next = ("6.17.0-43-generic", "6.17.0-43.43+1");
    let e = state(&[(release, "6.17.0-42.42+1"), next]);
    let newest = "linux-image-6.17.0-43-generic:amd64";
    finding(&e, &[item(release, &[running, newest, "6.17.0-43.43+1"])]);
    // Another ending is another kernel.
    let e = state(&[(release, "6.17.0-42.42+fips1")]);
    assert_eq!((e.state, e.item_count), (State::Finding, 1));
}

/// The faults: the last kernel of the list counts as the newest one, and a version without an order hides
/// a newer kernel.
#[test]
fn the_newest_kernel_is_the_one_with_the_highest_version() {
    let state = |packages: &[(&str, &str)]| {
        let list = complete(&kernels(packages));
        run_reads(REBOOT, DEBIAN_12, None, list, complete("6.1.0-9-amd64"))
    };
    let own = ("6.1.0-9-amd64", "6.1.27-1");
    let newest = ("6.1.0-10-amd64", "6.1.38-1");
    let middle = ("6.1.0-8-amd64", "6.1.30-1");
    let fields = ["6.1.27-1", "linux-image-6.1.0-10-amd64:amd64", "6.1.38-1"];
    let items = [item("6.1.0-9-amd64", &fields)];
    finding(&state(&[own, newest, middle]), &items);
    let e = state(&[own, newest, ("6.1.0-7-amd64", "abc")]);
    assert_eq!((e.state, &e.reason), (State::Finding, &None));
    assert_eq!((e.items.as_slice(), e.read_failed), (&items[..], true));
}

#[test]
fn the_items_that_an_evaluator_can_have() {
    for evaluator in [BELOW, PRO] {
        let check = check(evaluator);
        assert!(check.can_have_item(Some("libc6:amd64")));
        for key in [None, Some("libc6"), Some("Libc6:amd64"), Some("libc6:")] {
            assert!(!check.can_have_item(key), "{evaluator} {key:?}");
        }
    }
    let check = check(REBOOT);
    assert!(check.can_have_item(Some("6.8.0-155-generic")));
    for key in [None, Some("generic"), Some("libc6:amd64")] {
        assert!(!check.can_have_item(key), "{key:?}");
    }
}
