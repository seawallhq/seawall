//! The reads of `apt_sources` and `apt_sources_unsigned`: the files of apt. No program runs.

use std::path::{Path, PathBuf};

use protocol::names::{APT_SOURCES, APT_SOURCES_D};
use protocol::parse::apt_sources::{self, Format};

use super::{Budget, Cannot, Host, MAX_LISTED_FILES, no_known_name};
use crate::fsops::Kind;

/// The most bytes of all files of package sources together.
const MAX_APT_BYTES: usize = 1024 * 1024;

pub(super) fn apt_sources(host: &dyn Host) -> Result<String, Cannot> {
    Ok(apt_sources::apt_sources(&files(host)?)?)
}

pub(super) fn apt_sources_unsigned(host: &dyn Host) -> Result<String, Cannot> {
    Ok(apt_sources::apt_sources_unsigned(&files(host)?)?)
}

/// The files of package sources, in the order of apt. It reads the main file first and then those of
/// the folder, sorted by name. It ignores a path that leads to no regular file.
fn files(host: &dyn Host) -> Result<Vec<(Format, String)>, Cannot> {
    let family = host.family();
    let places = APT_SOURCES.get(family).zip(APT_SOURCES_D.get(family));
    let (main, folder) = places.ok_or_else(|| no_known_name("apt_sources"))?;
    let mut names = match host.list_config(Path::new(folder)) {
        Ok(names) => names,
        Err(e) if e.is_missing() => Vec::new(),
        Err(_) => return Err(Cannot(format!("{folder} cannot be read"))),
    };
    names.sort();
    let mut paths = vec![(Format::OneLine, PathBuf::from(main))];
    paths.extend(names.iter().filter_map(|name| {
        let format = apt_sources::source_format(name)?;
        Some((format, Path::new(folder).join(name)))
    }));
    if paths.len() > MAX_LISTED_FILES + 1 {
        return Err(Cannot(format!("{folder} has too many files")));
    }
    let unreadable = || Cannot::new("a file of package sources cannot be read");
    let mut budget = Budget {
        left: MAX_APT_BYTES,
        over: "the files of package sources are too large",
    };
    let mut files = Vec::new();
    for (format, path) in paths {
        if host.kind(&path).map_err(|_| unreadable())? == Some(Kind::File) {
            let text = budget.read(host, &path)?.map_err(|_| unreadable())?;
            files.push((format, text));
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use super::*;
    use crate::inspect::testing::*;

    const APT_SOURCES: &str = super::APT_SOURCES.debian;
    const APT_SOURCES_D: &str = super::APT_SOURCES_D.debian;

    fn source_path(name: &str) -> String {
        format!("{APT_SOURCES_D}/{name}")
    }

    #[test]
    fn apt_sources_reads_the_file_and_the_folder() {
        let read = |fake: &Fake| fake.read(Fact::AptSources, None);
        let line = |host: &str| format!("deb http://{host}.example x main");
        assert_eq!(read(&Fake::new()).unwrap(), "none");
        let main = || Fake::new().file(APT_SOURCES, &line("main"));
        assert_eq!(read(&main()).unwrap(), line("main"));
        let names = [
            "z.list",
            "b.sources",
            "B.list",
            "folder.list",
            "null.list",
            "gone.list",
            "b.list.save",
            ".h.list",
        ];
        let folder = |fake: Fake| {
            fake.folder(APT_SOURCES_D, &names)
                .file(&source_path("z.list"), &line("z"))
                .file(
                    &source_path("b.sources"),
                    "Types: deb\nURIs: http://b.example\nSuites: x\nComponents: main\n",
                )
                .file(&source_path("B.list"), &line("upper"))
                .folder(&source_path("folder.list"), &[])
                .null(&source_path("null.list"))
                .file(&source_path("b.list.save"), "not read")
                .file(&source_path(".h.list"), "not read")
        };
        let sorted = format!("{}\n{}\n{}", line("upper"), line("b"), line("z"));
        assert_eq!(read(&folder(Fake::new())).unwrap(), sorted);
        let both = folder(main());
        assert_eq!(read(&both).unwrap(), format!("{}\n{sorted}", line("main")));
        assert_eq!(both.read.borrow().len(), 4);
        assert!(both.ran.borrow().is_empty());
        // A main file that is a link to the null device has no source.
        assert_eq!(read(&Fake::new().null(APT_SOURCES)).unwrap(), "none");
    }

    /// The second fact reads the same files, and its own parser.
    #[test]
    fn apt_sources_unsigned_reads_both_places() {
        let fake = Fake::new()
            .file(APT_SOURCES, "deb [trusted=yes] file:/a ./")
            .folder(APT_SOURCES_D, &["b.sources"])
            .file(
                &source_path("b.sources"),
                "Types: deb\nURIs: file:/b\nSuites: ./\nTrusted: yes\n",
            );
        assert_eq!(
            fake.read(Fact::AptSourcesUnsigned, None).unwrap(),
            "trusted deb file:/a ./ -\ntrusted deb file:/b ./ -"
        );
    }

    #[test]
    fn apt_sources_reasons() {
        let read = |fake: Fake| fake.read(Fact::AptSources, None).unwrap_err();
        let file = "a file of package sources cannot be read";
        assert_eq!(read(Fake::new().denied(APT_SOURCES)), file);
        assert_eq!(
            read(
                Fake::new()
                    .folder(APT_SOURCES_D, &["a.list"])
                    .denied(&source_path("a.list"))
            ),
            file
        );
        assert_eq!(
            read(Fake::new().denied(APT_SOURCES_D)),
            "/etc/apt/sources.list.d cannot be read"
        );
        let secret = "deb http://u:seawall-fixture-secret-1 x@h.example/ main";
        assert_eq!(
            read(Fake::new().file(APT_SOURCES, secret)),
            "an apt source has a user or password in an unexpected place"
        );
    }

    #[test]
    fn apt_sources_has_limits_on_its_files() {
        for (over, want) in [
            (0, Ok("none".to_string())),
            (
                1,
                Err("the files of package sources are too large".to_string()),
            ),
        ] {
            let fake = Fake::new()
                .file(APT_SOURCES, &"#".repeat(1000))
                .folder(APT_SOURCES_D, &["a.sources"])
                .file(
                    &source_path("a.sources"),
                    &"#".repeat(MAX_APT_BYTES - 1000 + over),
                );
            assert_eq!(fake.read(Fact::AptSources, None), want);
        }
        for (files, want) in [
            (MAX_LISTED_FILES, Ok("none".to_string())),
            (
                MAX_LISTED_FILES + 1,
                Err("/etc/apt/sources.list.d has too many files".to_string()),
            ),
        ] {
            let mut names: Vec<String> = (0..files).map(|n| format!("{n}.list")).collect();
            names.push("README".to_string());
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            let mut fake = Fake::new().folder(APT_SOURCES_D, &names);
            for name in names {
                fake = fake.file(&source_path(name), "");
            }
            assert_eq!(fake.read(Fact::AptSources, None), want, "{files}");
        }
    }

    /// The value with its line feed has at most `max_output` bytes.
    #[test]
    fn the_output_limit_of_apt_sources() {
        for (over, fits) in [(0, true), (1, false)] {
            let max = Fact::AptSources.max_output() - 1 + over;
            let line = |suite: &str| format!("deb http://h.example {suite} main");
            let suite = "x".repeat(max - line("").len());
            let fake = Fake::new().file(APT_SOURCES, &line(&suite));
            let value = fake.read(Fact::AptSources, None);
            if fits {
                assert_eq!(value.unwrap().len(), 65_535);
            } else {
                assert_eq!(value.unwrap_err(), "the value has an unexpected form");
            }
        }
    }
}
