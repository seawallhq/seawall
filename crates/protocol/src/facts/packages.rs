//! The installed packages: `package_version`, `package_versions` and `package_origins`.

use super::forms::{ESCAPED, sorted_lines, split_fields};
use super::{
    ArgForm, Arguments, Compares, FactRecord, FieldForm, ItemKey, MAX_OUTPUT, MAX_PACKAGES_OUTPUT,
    ValueForm,
};
use crate::args::valid_package_name;
use crate::debver::valid_debian_version;
use crate::parse::apt_lists::ORIGINS;
use crate::parse::dpkg_status::{STATES, valid_name};

/// `package_version <name>`: a Debian version or `not-installed`.
pub(super) const PACKAGE_VERSION: FactRecord = FactRecord {
    name: "package_version",
    implemented: true,
    arguments: Arguments {
        forms: &[ArgForm::word(valid_package_name)],
        takes: "one package name",
        refusal: "the package name is not valid",
        fit: None,
    },
    value: ValueForm {
        compares: &[Compares::DebianVersion, Compares::RpmVersion],
        ..ValueForm::one_line(|value| value == "not-installed" || valid_debian_version(value))
    },
    max_output: MAX_OUTPUT,
};

/// `package_versions`: 1 or more lines
/// `<name> <architecture> <version> <source> <source version> <state>`, sorted by the bytes of the
/// name and then of the architecture, with no pair twice. A package can be installed for more than
/// one architecture, so `<name>:<architecture>` keys an item: an exception for one architecture
/// never covers another. A name has no colon.
pub(super) const PACKAGE_VERSIONS: FactRecord = FactRecord {
    name: "package_versions",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm {
        item_key: ItemKey::FirstTwoFields(':'),
        ..ValueForm::lines(valid_packages, FIELDS, &[])
    },
    max_output: MAX_PACKAGES_OUTPUT,
};

const FIELDS: &[FieldForm] = &[
    // The name of an installed package, in lower case.
    FieldForm::Word(valid_name),
    ESCAPED,
    ESCAPED,
    ESCAPED,
    ESCAPED,
    FieldForm::OneOf(&STATES),
];

/// `package_origins`: one line `<name> <architecture> <version> <origin>` for each line of
/// `package_versions`, in the same order. The origin is `distribution` when a package list of the
/// release has exactly this name, architecture and version, and `other` for everything else.
pub(super) const PACKAGE_ORIGINS: FactRecord = FactRecord {
    name: "package_origins",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm {
        item_key: ItemKey::FirstTwoFields(':'),
        ..ValueForm::lines(valid_origins, ORIGIN_FIELDS, &[])
    },
    max_output: MAX_PACKAGES_OUTPUT,
};

const ORIGIN_FIELDS: &[FieldForm] = &[
    FieldForm::Word(valid_name),
    ESCAPED,
    ESCAPED,
    FieldForm::OneOf(&ORIGINS),
];

fn valid_packages(value: &str) -> bool {
    sorted_by_package(FIELDS, value)
}

fn valid_origins(value: &str) -> bool {
    sorted_by_package(ORIGIN_FIELDS, value)
}

fn sorted_by_package(forms: &[FieldForm], value: &str) -> bool {
    sorted_lines(value, |line| {
        split_fields(forms, line).map(|f| (f[0], f[1]))
    })
}

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_records() {
        shape(
            Fact::PackageVersion,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: false,
                fields: 0,
                arguments: 1,
                unknown_id: None,
            },
        );
        shape(
            Fact::PackageVersions,
            Shape {
                max_output: 4_194_304,
                unset_words: UNSET,
                multi_line: true,
                fields: 6,
                arguments: 0,
                unknown_id: None,
            },
        );
        shape(
            Fact::PackageOrigins,
            Shape {
                max_output: 4_194_304,
                unset_words: UNSET,
                multi_line: true,
                fields: 4,
                arguments: 0,
                unknown_id: None,
            },
        );
        prints(
            Fact::PackageOrigins,
            &["a all 1 distribution\na amd64 - other"],
            &[
                "",
                "a all 1",
                "a all 1 Debian",
                "b all 1 other\na all 1 other",
            ],
        );
        takes(Fact::PackageVersion, &["openssh-server"], &["Libc6"]);
        assert!(!Fact::PackageVersion.is_unknown_id(&["nologin"]));
        prints(
            Fact::PackageVersion,
            &["not-installed", "1:2.3-4", "2.36-9+deb12u7"],
            &["", "installed", "a1.0", "1.0-"],
        );
    }

    #[test]
    fn package_versions_value_form() {
        let form = Fact::PackageVersions.value_form();
        let good = "bash arm64 5.2.15-2+b10 bash 5.2.15-2 installed";
        assert!(form.check(good));
        for (n, accepted, refused) in [
            (
                1,
                &["a", "0ad", "g++", "lib_x.y-1"][..],
                &["Bash", "-a", "+a", "a:b", "a\\040b", ""][..],
            ),
            (2, &["-", "all", "a\\040b"], &["", "a\\141"]),
            (3, &["-", "1:2~3", "\\303\\251"], &["", "\u{e9}"]),
            (4, &["ss\\011(4)", "(4)"], &["", "a\tb"]),
            (5, &["-", "4"], &["", "a\\"]),
            (
                6,
                &[
                    "half-installed",
                    "unpacked",
                    "half-configured",
                    "triggers-awaited",
                    "triggers-pending",
                ],
                &["not-installed", "config-files", "Installed", "-", ""],
            ),
        ] {
            for field in accepted {
                let line = with(good, n, field);
                assert!(form.check(&line), "{line:?}");
            }
            for field in refused {
                let line = with(good, n, field);
                assert!(!form.check(&line), "{line:?}");
            }
        }
        let lines = |keys: &[&str]| {
            let lines: Vec<String> = keys
                .iter()
                .map(|k| format!("{k} 1 a 1 installed"))
                .collect();
            lines.join("\n")
        };
        // Sorted by the name, then by the architecture, each by its bytes.
        assert!(form.check(&lines(&[
            "a amd64", "a arm64", "a-b all", "a.b -", "ab all"
        ])));
        for keys in [
            &["a arm64", "a amd64"][..],
            &["a amd64", "a amd64"],
            &["b all", "a all"],
        ] {
            assert!(!form.check(&lines(keys)), "{keys:?}");
        }
        for value in ["", "none", &format!("{good}\n"), &format!("{good} x")] {
            assert!(!form.check(value), "{value:?}");
        }
    }
}
