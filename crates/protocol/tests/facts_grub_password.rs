//! The arguments of `grub_password`, and its parser.

use crate::common;

use protocol::facts::Fact;
use protocol::parse::grub::{password, user_password};

use common::{each_file_has_a_secret, fixture, takes_no_argument};

#[test]
fn arguments() {
    takes_no_argument(Fact::GrubPassword);
}

#[test]
fn a_password_counts_with_a_superuser() {
    const HASH: &str = "password_pbkdf2 root grub.pbkdf2.sha512.10000.AB";
    for (text, want) in [
        (String::new(), "unset"),
        (HASH.to_string(), "unset"),
        ("set superusers=\"root\"".to_string(), "unset"),
        (format!("set superusers=\"root\"\n{HASH}"), "set"),
        (format!("{HASH}\n\tset superusers=root,admin"), "set"),
        ("superusers=a\npassword a b".to_string(), "set"),
        ("set superusers=a; password a b".to_string(), "set"),
        ("set superusers=a\npassword a".to_string(), "unset"),
        // Blocks on one line.
        (
            format!("if [ -z \"$x\" ]; then set superusers=\"root\"; {HASH}; fi"),
            "set",
        ),
        (format!("else set superusers=root; {HASH}; fi"), "set"),
        (format!("do set superusers=root; {HASH}; done"), "set"),
        (
            format!("function auth {{ set superusers=root; {HASH}; }}"),
            "set",
        ),
        (
            "set superusers=a\npassword_pbkdf2 ${user} ${hash}".to_string(),
            "set",
        ),
        // A later line empties the list.
        (
            format!("set superusers=\"root\"\n{HASH}\nset superusers=\"\""),
            "unset",
        ),
        (
            format!("set superusers=\"root\"\n{HASH}\nsuperusers= # none"),
            "unset",
        ),
        (
            format!("set superusers=root\n{HASH}\nunset superusers"),
            "unset",
        ),
        (
            format!("set superusers=\"\"\n{HASH}\nset superusers=''\n"),
            "unset",
        ),
        // Comments.
        (format!("set superusers=root\n  # {HASH}\n#{HASH}"), "unset"),
        (format!("#set superusers=root\n{HASH}"), "unset"),
        (format!("set superusers_old=root\n{HASH}"), "unset"),
    ] {
        assert_eq!(password(&text, true), want, "{text:?}");
    }
}

/// The faults: a superuser in the block that GRUB does not run counts for a password outside it, the
/// reader takes the lines after the block for a part of it, an `if` inside the block ends it, or an
/// empty password counts, also after a full one.
#[test]
fn the_block_of_user_cfg_counts_only_with_its_password() {
    let stock = fixture("grub", "almalinux-9.grub.cfg");
    let own = "password_pbkdf2 admin grub.pbkdf2.x\n";
    for (added, want) in [
        (own.to_string(), "unset"),
        (format!("set superusers=admin\n{own}"), "set"),
    ] {
        assert_eq!(password(&format!("{stock}{added}"), false), want, "{added}");
    }
    let users = "set superusers=";
    assert!(stock.contains(users));
    let inner = stock.replace(users, &format!("if true; then\ntrue\nfi\n{users}"));
    assert_eq!(
        password(&inner, false),
        "unset",
        "a block with an if inside"
    );
    assert!(!user_password("GRUB2_PASSWORD=x\nGRUB2_PASSWORD=\n"));
}

#[test]
fn fixtures_grub() {
    each_file_has_a_secret("grub");
    assert_eq!(
        password(&fixture("grub", "made.default.grub.cfg"), true),
        "unset"
    );
    assert_eq!(
        password(&fixture("grub", "made.password.grub.cfg"), true),
        "set"
    );
}
