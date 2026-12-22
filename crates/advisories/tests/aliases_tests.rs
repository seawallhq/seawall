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
