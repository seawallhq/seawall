//! The arguments of `kernel_version`, and its parser on the texts of real kernels and on others.

mod common;

use protocol::facts::Fact;
use protocol::parse::kernel_version::kernel_version;

#[test]
fn arguments() {
    common::takes_no_argument(Fact::KernelVersion);
}

#[test]
fn the_package_version_of_a_kernel() {
    for (release, version, want) in [
        (
            "6.12.122+deb13-amd64",
            "#1 SMP PREEMPT_DYNAMIC Debian 6.12.122-1 (2026-12-15)",
            "6.12.122-1",
        ),
        (
            "6.8.0-1076-aws",
            "#82~22.04.1-Ubuntu SMP Mon Dec 14 10:00:00 UTC 2026",
            "6.8.0-1076.82~22.04.1",
        ),
        (
            "6.8.0-155-generic",
            "#155-Ubuntu SMP PREEMPT_DYNAMIC",
            "6.8.0-155.155",
        ),
        (
            "5.15.0-73-fips",
            "#80+fips1-Ubuntu SMP",
            "5.15.0-73.80+fips1",
        ),
        // The kernel cut the text inside the version.
        ("6.12.122+deb13-amd64", "#1 SMP Debian 6.12.12", "unknown"),
        // A kernel that somebody built.
        ("6.8.0-155-generic", "#155 SMP", "unknown"),
        ("6.8.0-custom", "#1-Ubuntu SMP", "unknown"),
        ("6.8.0", "#1-Ubuntu SMP", "unknown"),
        ("6.8.0-155-generic", "#x-Ubuntu SMP", "unknown"),
        ("6.8.0-155-generic", "#1 SMP Debian a b (c)", "unknown"),
        ("", "", "unknown"),
    ] {
        let value = kernel_version(release, version);
        assert_eq!(value, want, "{release} {version}");
        assert!(Fact::KernelVersion.can_print(&value));
    }
}
