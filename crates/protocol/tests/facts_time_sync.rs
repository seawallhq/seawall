//! The arguments of `time_sync`, and its parser on recorded outputs and on inline cases.

use crate::common;

use protocol::facts::Fact;
use protocol::parse::ParseError;
use protocol::parse::timedatectl::time_sync;

use common::{
    cuts, each_file_has_a_secret, fixture, fixture_names, takes_no_argument, value_or_error,
};

#[test]
fn arguments() {
    takes_no_argument(Fact::TimeSync);
}

#[test]
fn the_clock() {
    for distribution in ["debian-13", "ubuntu-24.04"] {
        let text = fixture("timedatectl", &format!("{distribution}.timedatectl-show"));
        assert_eq!(
            time_sync(&text).as_deref(),
            Ok("ntp=yes synced=yes local_rtc=no"),
            "{distribution}"
        );
    }
    let good = "LocalRTC=yes\nCanNTP=yes\nNTP=no\nNTPSynchronized=no\n";
    assert_eq!(
        time_sync(good).as_deref(),
        Ok("ntp=no synced=no local_rtc=yes")
    );
    for text in [
        String::new(),
        good.replace("LocalRTC=yes\n", ""),
        good.replace("\nNTP=no\n", "\n"),
        good.replace("NTPSynchronized=no\n", ""),
        format!("{good}NTP=yes\n"),
        good.replace("NTPSynchronized=no", "NTPSynchronized="),
        good.replace("NTPSynchronized=no", "NTPSynchronized=1"),
        good.replace("LocalRTC=yes", "LocalRTC=Yes"),
        format!("{good}text\n"),
    ] {
        assert_eq!(
            time_sync(&text),
            Err(ParseError("timedatectl show printed an unexpected form")),
            "{text:?}"
        );
    }
}

#[test]
fn no_secret_in_any_output() {
    each_file_has_a_secret("timedatectl");
    for name in fixture_names("timedatectl", "") {
        for text in cuts(&fixture("timedatectl", &name)) {
            value_or_error(Fact::TimeSync, time_sync(&text));
        }
    }
}
