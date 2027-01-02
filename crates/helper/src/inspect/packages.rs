//! The reads of `package_version`, which runs `dpkg-query`, and of `package_versions`, which reads the
//! files of dpkg.

use std::path::Path;

use protocol::names;
use protocol::parse::dpkg_status;
use protocol::tables::Program;

use super::{Budget, Cannot, Host, MAX_LISTED_FILES, exit_code, no_known_name};
use crate::fsops::FsError;

/// The most bytes of the status file and the journal together. A real status file has about 900
/// bytes for each package.
const MAX_DPKG_BYTES: usize = 32 * 1024 * 1024;

/// The format of `dpkg-query`, as the shell passes it in one word.
pub(super) const DPKG_FORMAT: &str = "-f=${db:Status-Status} ${Version}\n";

pub(crate) fn package_version(host: &dyn Host, name: &str) -> Result<String, Cannot> {
    // dpkg-query would start an automount that its files are behind, or give an error that names none.
    if let Some(status) = names::DPKG_STATUS.get(host.family())
        && matches!(host.lstat(Path::new(status)), Err(FsError::NotMounted))
    {
        return Err(Cannot::new("dpkg-query failed"));
    }
    let out = match exit_code(host, Program::DpkgQuery, &["-W", DPKG_FORMAT, name]) {
        (Some(0), out) => out,
        // dpkg-query exits 1 when no package matches the name.
        (Some(1), _) => return Ok("not-installed".to_string()),
        _ => return Err(Cannot::new("dpkg-query failed")),
    };
    Ok(dpkg_status::package_version(&out)?.value().to_string())
}

fn dpkg_budget() -> Budget {
    Budget {
        left: MAX_DPKG_BYTES,
        over: "the package status is too large",
    }
}

/// dpkg removes its journal only after the status file holds it. So the journal is read first, and
/// what is gone from it by then is in the status file that is read after it.
pub(super) fn package_versions(host: &dyn Host) -> Result<String, Cannot> {
    let known = |name: Option<&'static str>| name.ok_or_else(|| no_known_name("package_versions"));
    let status = known(names::DPKG_STATUS.get(host.family()))?;
    let folder = known(names::DPKG_JOURNAL.get(host.family()))?;
    let mut budget = dpkg_budget();
    let journal = match dpkg_journal(host, folder, &mut budget)? {
        Some(journal) => journal,
        None => {
            budget = dpkg_budget();
            Vec::new()
        }
    };
    let status = budget
        .read(host, Path::new(status))?
        .map_err(|_| Cannot(format!("{status} is missing or unreadable")))?;
    Ok(dpkg_status::package_versions(&status, &journal)?)
}

/// The texts of dpkg's journal in the order of their numbers, or `None` when a file is gone since
/// the listing. An older file that was read may then be older than the status file, so none counts.
fn dpkg_journal(
    host: &dyn Host,
    folder: &str,
    budget: &mut Budget,
) -> Result<Option<Vec<String>>, Cannot> {
    let unreadable = || Cannot(format!("{folder} cannot be read"));
    let mut names = match host.list_config(Path::new(folder)) {
        Ok(names) => names,
        Err(e) if e.is_missing() => return Ok(Some(Vec::new())),
        Err(_) => return Err(unreadable()),
    };
    names.retain(|name| !name.is_empty() && name.bytes().all(|c| c.is_ascii_digit()));
    if names.len() > MAX_LISTED_FILES {
        return Err(Cannot(format!("{folder} has too many files")));
    }
    // dpkg gives all names one length.
    names.sort_by(|a, b| (a.len(), a).cmp(&(b.len(), b)));
    let mut texts = Vec::new();
    for name in names {
        match budget.read(host, &Path::new(folder).join(name))? {
            Ok(text) => texts.push(text),
            Err(e) if e.is_missing() => return Ok(None),
            Err(_) => return Err(unreadable()),
        }
    }
    Ok(Some(texts))
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU32, Ordering};

    use protocol::facts::Fact;

    use super::*;
    use crate::inspect::testing::*;
    use crate::skip::skip;

    const DPKG_STATUS: &str = names::DPKG_STATUS.debian;
    const DPKG_JOURNAL: &str = names::DPKG_JOURNAL.debian;

    /// The fault: `dpkg-query` starts the mount of its files, or its error for a file that it cannot open reads as
    /// a package that is not there.
    #[test]
    fn a_status_file_that_is_not_mounted_is_not_asked_for() {
        let fake = Fake::new().program(&dpkg("sudo"), 1, "");
        let read = |fake: &Fake| fake.read(Fact::PackageVersion, Some("sudo"));
        assert_eq!(read(&fake), Ok("not-installed".to_string()));
        let fake = Fake::new()
            .program(&dpkg("sudo"), 1, "")
            .not_mounted(DPKG_STATUS);
        assert_eq!(read(&fake), Err("dpkg-query failed".to_string()));
        assert!(fake.ran.borrow().is_empty());
    }

    /// A new folder under the system's temporary folder, removed on drop.
    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            // The write modes set this mask for the whole process, so every test has it.
            crate::fsops::private_umask();
            loop {
                let n = NEXT.fetch_add(1, Ordering::Relaxed);
                let name = format!("seawall-helper-dpkg-{}-{n}", std::process::id());
                let path = std::env::temp_dir().join(name);
                match std::fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    // A killed run left it, and this process got the id of that one.
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                    Err(e) => panic!("{}: {e}", path.display()),
                }
            }
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The packages of this machine are those of `dpkg-query`. Both read one copy of the status
    /// file, so a run of dpkg beside the test changes nothing.
    #[test]
    fn package_versions_are_those_of_dpkg_query() {
        let missing = |e: &std::io::Error| e.kind() == ErrorKind::NotFound;
        if let Err(e) = Command::new("dpkg-query").arg("--version").output() {
            assert!(missing(&e), "dpkg-query: {e}");
            skip("this machine has no dpkg-query to compare with");
            return;
        }
        let folder = Folder::new();
        let copy = folder.0.join("status");
        std::fs::copy(DPKG_STATUS, &copy).unwrap_or_else(|e| panic!("{DPKG_STATUS}: {e}"));
        let text = std::fs::read_to_string(&copy).unwrap();
        let fake = Fake::new().file(DPKG_STATUS, &text);
        let value = fake.read(Fact::PackageVersions, None).unwrap();

        let format = "-f=${Package} ${Architecture} ${Version} ${source:Package} \
                      ${source:Version} ${db:Status-Status}\n";
        let out = Command::new("dpkg-query")
            .arg(format!("--admindir={}", folder.0.display()))
            .args(["-W", format])
            .output()
            .unwrap();
        let errors = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "dpkg-query: {}: {errors}", out.status);
        let mut want: Vec<&str> = std::str::from_utf8(&out.stdout)
            .unwrap()
            .lines()
            .filter(|l| !l.ends_with(" not-installed") && !l.ends_with(" config-files"))
            .collect();
        assert!(!want.is_empty(), "dpkg-query printed no package");
        want.sort_by_key(|line| line.split(' ').take(2).collect::<Vec<_>>());
        assert_eq!(value.lines().collect::<Vec<_>>(), want);
    }

    #[test]
    fn package_version_reads_the_fixtures() {
        for (machine, version) in [
            ("debian-planted", "1.0.15-1+deb13u2"),
            ("debian-clean", "1.1.3-0+deb13u1"),
            ("ubuntu-planted", "1.0.15-1build3"),
            ("ubuntu-clean", "1.0.15-1ubuntu0.2"),
        ] {
            let fake = Fake::new().program(
                &dpkg("libde265-0"),
                0,
                &fixture("dpkg_status", &format!("{machine}.dpkg.libde265-0")),
            );
            assert_eq!(
                fake.read(Fact::PackageVersion, Some("libde265-0")).unwrap(),
                version,
                "{machine}"
            );
        }
    }

    #[test]
    fn package_version_exit_codes_and_reasons() {
        let read = |fake: Fake| fake.read(Fact::PackageVersion, Some("vim"));
        assert_eq!(
            read(Fake::new().program(&dpkg("vim"), 1, "")).unwrap(),
            "not-installed"
        );
        for fake in [
            Fake::new(),
            Fake::new().program(&dpkg("vim"), 2, ""),
            Fake::new().signal(&dpkg("vim")),
        ] {
            assert_eq!(read(fake).unwrap_err(), "dpkg-query failed");
        }
        assert_eq!(
            read(Fake::new().program(&dpkg("vim"), 0, "half-installed 2:9.1-1\n")).unwrap_err(),
            "the package is in a state other than installed, not installed or config files"
        );
        assert_eq!(
            read(Fake::new().program(&dpkg("vim"), 0, "installed 1\ninstalled 2\n")).unwrap_err(),
            "the installed versions differ or have an unexpected form"
        );
        assert_eq!(
            read(Fake::new().program(&dpkg("vim"), 0, "config-files 1\n")).unwrap(),
            "not-installed"
        );
    }

    /// An entry of the status file, of `n` bytes when that is more than the entry needs.
    fn package(name: &str, version: &str, state: &str, n: usize) -> String {
        let entry = format!(
            "Package: {name}\nStatus: install ok {state}\nArchitecture: all\nVersion: {version}\n"
        );
        let fill = n.saturating_sub(entry.len() + "X: \n\n".len());
        format!("{entry}X: {}\n\n", "x".repeat(fill))
    }

    fn journal_path(name: &str) -> String {
        format!("{DPKG_JOURNAL}/{name}")
    }

    #[test]
    fn package_versions_reads_a_killed_upgrade() {
        for release in ["debian-13", "ubuntu-24.04"] {
            let text = |name: &str| fixture("dpkg_status", &format!("{release}.{name}"));
            let mut fake = Fake::new()
                .file(DPKG_STATUS, &text("status"))
                .file(&journal_path("tmp.i"), "#padding\n")
                .folder(DPKG_JOURNAL, &["tmp.i", "0002", "0000", "0001", "0001x"]);
            for name in ["0000", "0001", "0002"] {
                fake = fake.file(&journal_path(name), &text(&format!("updates.{name}")));
            }
            let value = fake.read(Fact::PackageVersions, None).unwrap();
            assert_eq!(
                value.lines().last(),
                Some("seawall-fixture all 1.0 seawall-fixture-source 0.9 half-installed")
            );
            // The journal in the order of its numbers, and the status file after it.
            let read: Vec<PathBuf> = ["0000", "0001", "0002"]
                .map(journal_path)
                .iter()
                .map(PathBuf::from)
                .chain([PathBuf::from(DPKG_STATUS)])
                .collect();
            assert_eq!(*fake.read.borrow(), read);
            assert!(fake.ran.borrow().is_empty());
        }
    }

    #[test]
    fn package_versions_reasons() {
        let status = package("a", "1", "installed", 0);
        let read = |fake: Fake| fake.read(Fact::PackageVersions, None);
        let missing = "/var/lib/dpkg/status is missing or unreadable";
        let journal = "/var/lib/dpkg/updates cannot be read";
        assert_eq!(read(Fake::new()).unwrap_err(), missing);
        assert_eq!(read(Fake::new().denied(DPKG_STATUS)).unwrap_err(), missing);
        assert_eq!(
            read(Fake::new().folder(DPKG_STATUS, &[])).unwrap_err(),
            missing
        );
        // No journal folder is no journal.
        let fake = || Fake::new().file(DPKG_STATUS, &status);
        assert_eq!(read(fake()).unwrap(), "a all 1 a 1 installed");
        assert_eq!(read(fake().denied(DPKG_JOURNAL)).unwrap_err(), journal);
        let listed = || fake().folder(DPKG_JOURNAL, &["0"]);
        assert_eq!(
            read(listed().denied(&journal_path("0"))).unwrap_err(),
            journal
        );
        assert_eq!(
            read(listed().null(&journal_path("0"))).unwrap_err(),
            journal
        );
        assert_eq!(
            read(listed().file(&journal_path("0"), "#padding\n")).unwrap_err(),
            "a line of the package status has an unexpected form"
        );
        assert_eq!(
            read(Fake::new().file(DPKG_STATUS, "")).unwrap_err(),
            "the package status names no installed package"
        );
    }

    /// dpkg removes a file of the journal once the status file holds all of them. So the status file
    /// alone counts then, also when an older entry of the package was read.
    #[test]
    fn package_versions_with_a_journal_that_goes_away() {
        let status = package("a", "2", "installed", 0);
        let old = package("a", "1", "half-installed", 0);
        let fake = || {
            Fake::new()
                .file(DPKG_STATUS, &status)
                .folder(DPKG_JOURNAL, &["0000", "0001"])
        };
        for (name, text) in [("0001", &old), ("0000", &old)] {
            let fake = fake().file(&journal_path(name), text);
            assert_eq!(
                fake.read(Fact::PackageVersions, None).unwrap(),
                "a all 2 a 2 installed",
                "{name}"
            );
            assert_eq!(
                fake.read.borrow().last(),
                Some(&PathBuf::from(DPKG_STATUS)),
                "{name}"
            );
        }
    }

    #[test]
    fn package_versions_has_limits_on_its_files() {
        let journal = package("a", "1", "unpacked", 1000);
        for (over, want) in [
            (
                0,
                Ok("a all 1 a 1 unpacked\nb all 1 b 1 installed".to_string()),
            ),
            (1, Err("the package status is too large".to_string())),
        ] {
            let status = package("b", "1", "installed", MAX_DPKG_BYTES - 1000 + over);
            let fake = Fake::new()
                .file(DPKG_STATUS, &status)
                .file(&journal_path("0"), &journal)
                .folder(DPKG_JOURNAL, &["0"]);
            assert_eq!(fake.read(Fact::PackageVersions, None), want);
        }
        let status = package("a", "1", "installed", 0);
        for (files, want) in [
            (MAX_LISTED_FILES, Ok("a all 1 a 1 unpacked".to_string())),
            (
                MAX_LISTED_FILES + 1,
                Err("/var/lib/dpkg/updates has too many files".to_string()),
            ),
        ] {
            let names: Vec<String> = (0..files).map(|n| format!("{n:04}")).collect();
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            let mut fake = Fake::new()
                .file(DPKG_STATUS, &status)
                .folder(DPKG_JOURNAL, &[&names[..], &["tmp.i"]].concat());
            for name in names {
                fake = fake.file(&journal_path(name), &journal);
            }
            assert_eq!(fake.read(Fact::PackageVersions, None), want, "{files}");
        }
    }

    /// The value with its line feed has at most `max_output` bytes.
    #[test]
    fn the_output_limit_of_package_versions() {
        for (over, fits) in [(0, true), (1, false)] {
            let max = Fact::PackageVersions.max_output() - 1 + over;
            // The version stands in the line twice, so one of two states gives the exact length.
            let line = |version: &str, state: &str| format!("a all {version} a {version} {state}");
            let state = ["installed", "unpacked"]
                .into_iter()
                .find(|state| (max - line("", state).len()).is_multiple_of(2))
                .unwrap();
            let version = "1".repeat((max - line("", state).len()) / 2);
            let fake = Fake::new().file(DPKG_STATUS, &package("a", &version, state, 0));
            let value = fake.read(Fact::PackageVersions, None);
            if fits {
                assert_eq!(value.unwrap().len(), 4_194_303);
            } else {
                assert_eq!(value.unwrap_err(), "the value has an unexpected form");
            }
        }
    }
}
