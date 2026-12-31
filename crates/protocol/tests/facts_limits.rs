//! The argument of `limits`.

use crate::common;

use protocol::args::ArgError;
use protocol::facts::Fact;

use common::takes_one_argument;

#[test]
fn arguments() {
    takes_one_argument(Fact::Limits, "core", "Core");
}

#[test]
fn limits_arguments() {
    for item in ["as", "core", "maxsyslogins", "abcdefghijklmnop"] {
        assert_eq!(Fact::Limits.check_arguments(&[item]), Ok(()), "{item}");
    }
    for item in [
        "",
        "a",
        "abcdefghijklmnopq",
        "Core",
        "c0re",
        "co re",
        "core\t",
        "-core",
    ] {
        let got = Fact::Limits.check_arguments(&[item]);
        assert_eq!(got, Err(ArgError::Form { index: 1 }), "{item:?}");
    }
}
