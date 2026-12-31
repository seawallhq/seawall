//! The argument of `apt_setting`, and its parser.

use crate::common;

use protocol::facts::Fact;
use protocol::parse::apt_config::setting;
use protocol::tables::{APT_KEYS, AptValue};

use common::{TOKEN, fixture, takes_one_argument};

#[test]
fn arguments() {
    takes_one_argument(
        Fact::AptSetting,
        "APT::Periodic::Unattended-Upgrade",
        "Acquire::http::Proxy",
    );
}

/// The whole configuration, which has the form of the output for one key.
#[test]
fn fixtures_apt_config() {
    for distribution in ["debian-13", "ubuntu-24.04"] {
        let text = fixture("apt_config", &format!("{distribution}.apt-config"));
        assert!(text.contains(TOKEN));
        for ((key, kind), want) in APT_KEYS
            .iter()
            .zip(["unset", "unset", "1", "false", "unset"])
        {
            let got = setting(key, *kind, &text);
            assert_eq!(got.as_deref(), Ok(want), "{distribution}: {key}");
        }
    }
}

#[test]
fn a_yes_or_a_no() {
    let read = |value: &str| setting("A::B", AptValue::YesNo, &format!("A::B \"{value}\";\n"));
    for word in ["yes", "true", "with", "on", "enable", "1", "YES", "On"] {
        assert_eq!(read(word).as_deref(), Ok("true"), "{word}");
    }
    for word in ["no", "false", "without", "off", "disable", "0", "False"] {
        assert_eq!(read(word).as_deref(), Ok("false"), "{word}");
    }
    assert_eq!(read("").as_deref(), Ok("unset"));
    // APT takes the first four as yes.
    for word in ["01", "0x1", "+1", " 1", "2", "maybe", TOKEN] {
        let error = read(word).unwrap_err().to_string();
        assert_eq!(error, "the APT key has a value that is no plain yes or no");
    }
}

/// The shell compares the value with 0. A word fails that comparison, so it is not 0, also `false`.
#[test]
fn a_number() {
    let read = |value: &str| setting("A::B", AptValue::Number, &format!("A::B \"{value}\";\n"));
    for (value, want) in [
        ("0", "0"),
        ("00", "0"),
        ("1", "1"),
        ("", "unset"),
        ("true", "true"),
        ("false", "false"),
    ] {
        assert_eq!(read(value).as_deref(), Ok(want), "{value:?}");
    }
    for value in ["+0", "-0", " 0", "99999999999999999999", TOKEN] {
        let error = read(value).map_err(|e| e.to_string());
        let want = "the APT key has a value that is no plain number or word";
        assert_eq!(error, Err(want.to_string()), "{value:?}");
    }
}

#[test]
fn a_text() {
    let read = |text: &str| setting("A::B", AptValue::Text, text).map_err(|e| e.to_string());
    for (text, want) in [
        ("", "unset"),
        ("A::B \"always\";\n", "always"),
        // Any case of the key, and the last value.
        ("A::B \"1\";\na::b \"3\";\n", "3"),
        ("A::B \"1\";\nA::B \"\";\n", "unset"),
        // Only the key itself.
        ("A::B \"\";\nA::B::C \"1\";\nA::B:: \"2\";\n", "unset"),
        ("A::B \"a\"b\";\n", "a\"b"),
        (
            "A::B \"http://u:seawall-fixture-secret-1@h.example:80/\";\n",
            "http://<blanked>@h.example:80/",
        ),
    ] {
        assert_eq!(read(text).as_deref(), Ok(want), "{text:?}");
    }
    for text in [
        "A::B\n",
        "A::B 1;\n",
        "A::B \"1\"\n",
        "A::B \"seawall-fixture-secret-1\nx\";\n",
    ] {
        let error = read(text).unwrap_err();
        assert_eq!(error, "apt-config printed an unexpected form", "{text:?}");
    }
}
