//! Tests of the feed's name of a signed kernel source.

use advisories::aliases::signed_kernel;
use advisories::releases::by_id;

#[track_caller]
fn check(release: &str, rows: &[(&str, &str)]) {
    let release = by_id(release).unwrap();
    for (source, expected) in rows {
        assert_eq!(
            signed_kernel(release, source).as_deref(),
            Some(*expected),
            "{} {source}",
            release.id
        );
    }
}

#[test]
fn a_signed_kernel_has_the_name_of_the_feed() {
    check(
        "debian-11",
        &[
            ("linux-signed-amd64", "linux"),
            ("linux-signed-arm64", "linux"),
            ("linux-signed-i386", "linux"),
            ("linux-signed-6.1-amd64", "linux-6.1"),
            ("linux-signed-6.1-arm64", "linux-6.1"),
        ],
    );
    for release in ["debian-12", "debian-13"] {
        check(
            release,
            &[
                ("linux-signed-amd64", "linux"),
                ("linux-signed-arm64", "linux"),
            ],
        );
    }
    for release in ["ubuntu-20.04", "ubuntu-22.04", "ubuntu-24.04"] {
        check(
            release,
            &[
                ("linux-signed", "linux"),
                ("linux-signed-aws", "linux-aws"),
                ("linux-signed-azure", "linux-azure"),
                ("linux-signed-gcp", "linux-gcp"),
                ("linux-signed-fips", "linux-fips"),
                ("linux-signed-aws-fips", "linux-aws-fips"),
            ],
        );
    }
    check(
        "ubuntu-20.04",
        &[("linux-signed-hwe-5.15", "linux-hwe-5.15")],
    );
    check(
        "ubuntu-22.04",
        &[
            ("linux-signed-hwe-6.8", "linux-hwe-6.8"),
            ("linux-signed-realtime-6.8", "linux-realtime-6.8"),
            (
                "linux-signed-intel-iot-realtime",
                "linux-intel-iot-realtime",
            ),
        ],
    );
    check(
        "ubuntu-24.04",
        &[
            ("linux-signed-hwe-6.17", "linux-hwe-6.17"),
            ("linux-signed-realtime-6.17", "linux-realtime-6.17"),
        ],
    );
    // Every signed kernel source in the archive of Ubuntu 26.04 on 2026-12-23.
    check(
        "ubuntu-26.04",
        &[
            ("linux-signed", "linux"),
            ("linux-signed-aws", "linux-aws"),
            ("linux-signed-aws-7.3", "linux-aws-7.3"),
            ("linux-signed-aws-nvidia", "linux-aws-nvidia"),
            ("linux-signed-azure", "linux-azure"),
            ("linux-signed-azure-7.3", "linux-azure-7.3"),
            ("linux-signed-azure-fde", "linux-azure-fde"),
            ("linux-signed-gcp", "linux-gcp"),
            ("linux-signed-gcp-nvidia", "linux-gcp-nvidia"),
            ("linux-signed-gke", "linux-gke"),
            ("linux-signed-hwe-7.3", "linux-hwe-7.3"),
            ("linux-signed-ibm", "linux-ibm"),
            ("linux-signed-nvidia", "linux-nvidia"),
            ("linux-signed-nvidia-7.3", "linux-nvidia-7.3"),
            ("linux-signed-nvidia-bos", "linux-nvidia-bos"),
            ("linux-signed-nvidia-tegra", "linux-nvidia-tegra"),
            ("linux-signed-oem-7.0", "linux-oem-7.0"),
            ("linux-signed-oem-7.3", "linux-oem-7.3"),
            ("linux-signed-oracle", "linux-oracle"),
            ("linux-signed-realtime", "linux-realtime"),
            ("linux-signed-vmware", "linux-vmware"),
        ],
    );
}

#[test]
fn another_source_has_no_alias() {
    for (release, sources) in [
        (
            "debian-13",
            &[
                "linux-signed",
                "linux-signed-riscv64",
                "linux-signedx-amd64",
                "linux-signed--amd64",
                "linux-signedamd64",
            ][..],
        ),
        ("ubuntu-24.04", &["linux-signed-"][..]),
        // These sources of the archive build kernel modules and no kernel.
        (
            "ubuntu-26.04",
            &["linux-main-signed", "linux-main-signed-aws"][..],
        ),
    ] {
        let release = by_id(release).unwrap();
        let common = [
            "",
            "linux",
            "linux-signedx",
            "linux-meta",
            "openssl",
            "x-linux-signed",
        ];
        for source in sources.iter().chain(&common) {
            assert_eq!(
                signed_kernel(release, source),
                None,
                "{} {source}",
                release.id
            );
        }
    }
}
