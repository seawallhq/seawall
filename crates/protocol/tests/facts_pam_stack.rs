//! The argument of `pam_stack`.

use crate::common;

use protocol::args::ArgError;
use protocol::facts::Fact;

use common::takes_one_argument;

#[test]
fn arguments() {
    takes_one_argument(Fact::PamStack, "login", "sshd");
}

#[test]
fn pam_stack_arguments() {
    for service in ["common-auth", "common-password", "login", "su"] {
        assert_eq!(
            Fact::PamStack.check_arguments(&[service]),
            Ok(()),
            "{service}"
        );
    }
    for service in [
        "",
        "sshd",
        "Login",
        "../login",
        "/etc/pam.d/login",
        "login\t",
    ] {
        let got = Fact::PamStack.check_arguments(&[service]);
        assert_eq!(got, Err(ArgError::Form { index: 1 }), "{service:?}");
    }
}
