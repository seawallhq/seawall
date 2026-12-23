//! The cases of `package_version` and `package_versions`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

const NAME: &str = "the package name is not valid";

pub fn cases() -> Vec<FactCases> {
    let mut package_version = FactCases::new(
        Fact::PackageVersion,
        Counts {
            refused: 13,
            accepted: 2,
            refused_in_batch: 11,
            unknown_ids: 0,
        },
    );
    package_version.refuse(&[], "package_version takes one package name");
    package_version.refuse(&["-x"], NAME);
    package_version.refuse_metas(&["openssh-server"], 0, NAME);
    package_version.accept(&["openssh-server"]);
    package_version.accept(&["libde265-0"]);

    let mut package_versions = FactCases::new(
        Fact::PackageVersions,
        Counts {
            refused: 1,
            accepted: 1,
            refused_in_batch: 1,
            unknown_ids: 0,
        },
    );
    package_versions.refuse(&["extra"], "package_versions takes no argument");
    package_versions.accept(&[]);
    vec![package_version, package_versions]
}
