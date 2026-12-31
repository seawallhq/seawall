//! The arguments of `apparmor`, and its parser.

use crate::common;

use protocol::facts::Fact;
use protocol::parse::ParseError;
use protocol::parse::apparmor::counts;

use common::{fixture, takes_no_argument};

const FORM: Result<String, ParseError> = Err(ParseError("aa-status printed an unexpected form"));

#[test]
fn arguments() {
    takes_no_argument(Fact::Apparmor);
}

#[test]
fn fixtures_apparmor() {
    for (name, want) in [
        ("debian-13.aa-status", "enabled 7 23 0"),
        ("ubuntu-24.04.aa-status", "enabled 23 4 0"),
    ] {
        let text = fixture("apparmor", name);
        assert_eq!(counts(&text), Ok(want.to_string()), "{name}");
        // The output ends before its last count.
        let at = text.find("processes are unconfined").unwrap();
        assert_eq!(counts(&text[..at]), FORM, "{name}");
    }
}

#[test]
fn each_count_is_there_once() {
    let text = "2 profiles are in enforce mode.\n   9 profiles are in complain mode.\n\
                0 profiles are in complain mode.\n\
                12 processes are unconfined but have a profile defined.\n\
                \t7 profiles are in enforce mode.\n";
    assert_eq!(counts(text), Ok("enabled 2 0 12".to_string()));
    for bad in [
        String::new(),
        text.replace("0 profiles are in complain mode.\n", ""),
        text.replace("0 profiles", "no profiles"),
        text.replace("0 profiles", " profiles"),
        text.replace("0 profiles", "-1 profiles"),
        format!("{text}2 profiles are in enforce mode.\n"),
    ] {
        assert_eq!(counts(&bad), FORM, "{bad:?}");
    }
}
