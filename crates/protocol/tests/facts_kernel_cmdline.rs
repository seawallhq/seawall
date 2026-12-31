//! The argument of `kernel_cmdline`, and its parser.

use crate::common;

use protocol::facts::Fact;
use protocol::parse::cmdline::parameter;

use common::{TOKEN, fixture, takes_one_argument};

#[test]
fn arguments() {
    takes_one_argument(Fact::KernelCmdline, "audit", "root");
}

#[test]
fn the_kernel_reads_the_line() {
    for (text, want) in [
        ("", "absent"),
        ("ro audit=1 quiet\n", "1"),
        ("ro xaudit=1 audit.a=1 audits=1", "absent"),
        // The last use counts.
        ("audit=1 audit=0", "0"),
        ("audit=1 audit", "present"),
        ("audit=", "present"),
        ("audit=\"\"", "present"),
        // Quotes group a value, or a whole word.
        ("audit=\"a b\" ro", "a b"),
        ("\"audit=a b\" ro", "a b"),
        ("x=\"a audit=1\" ro", "absent"),
        ("audit=a\" \"b", "a\" \"b"),
        ("audit=a=b", "a=b"),
        ("\taudit=2\n", "2"),
        // The rest is for the first process.
        ("audit=1 -- audit=0", "1"),
        ("--=x audit=1", "1"),
    ] {
        assert_eq!(parameter("audit", text), want, "{text:?}");
    }
    for name in ["audit-backlog-limit", "audit_backlog-limit"] {
        let text = format!("{name}=8192");
        assert_eq!(parameter("audit_backlog_limit", &text), "8192", "{name}");
    }
}

#[test]
fn the_lines_of_the_releases() {
    for distribution in ["debian-13", "ubuntu-24.04"] {
        let text = fixture("cmdline", &format!("{distribution}.cmdline"));
        assert!(text.contains(TOKEN));
        assert_eq!(parameter("audit", &text), "absent", "{distribution}");
        // The last of two.
        assert!(parameter("console", &text).starts_with("ttyS0"));
        assert_eq!(parameter("ro", &text), "present", "{distribution}");
    }
}
