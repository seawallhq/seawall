//! The arguments of `sysctl` and `sysctl_persisted`, and the value that the files of `sysctl.d` set.

use crate::common;

use protocol::facts::Fact;
use protocol::parse::sysctl_d::{one_line, persisted};

use common::{TOKEN, fixture, takes_one_argument};

const DISTRIBUTIONS: [&str; 2] = ["debian-13", "ubuntu-24.04"];

#[test]
fn arguments() {
    for fact in [Fact::Sysctl, Fact::SysctlPersisted] {
        takes_one_argument(fact, "net.ipv4.ip_forward", "net/ipv4/ip_forward");
    }
}

#[test]
fn the_value_is_one_line() {
    for (text, want) in [
        ("4\t4\t1\t7\n", "4 4 1 7"),
        ("a  b\n\nc\n", "a b c"),
        ("", "empty"),
        (" \t\n", "empty"),
    ] {
        assert_eq!(one_line(text), want, "{text:?}");
    }
}

/// The value of `net.ipv4.conf.lo.tag` after `systemd-sysctl` has read these files. The rows
/// follow what the program did on five releases, and its source.
#[test]
fn the_order_of_the_assignments() {
    for (files, want) in [
        (&[""][..], "unset"),
        (&["net.ipv4.conf.lo.tag=1\n"], "1"),
        // The spellings of a key and a line.
        (&["  net/ipv4/conf/lo/tag  =  2  "], "2"),
        (&["/net/ipv4/conf/lo/tag=2"], "2"),
        (&["/proc/sys/net/ipv4/conf/lo/tag=2"], "unset"),
        (&["net/ipv4.conf.lo.tag=2"], "unset"),
        (&["net.ipv4.conf.lo.tag = 1 # tail"], "1 # tail"),
        (
            &["#net.ipv4.conf.lo.tag=1\n;net.ipv4.conf.lo.tag=2"],
            "unset",
        ),
        (&["net.ipv4.conf.lo.tag 1"], "unset"),
        // A carriage return and a NUL byte end a line too.
        (&["# a\rnet.ipv4.conf.lo.tag=1\0# b"], "1"),
        (&["net.ipv4.conf.lo.tag=1\\\n2"], "1\\"),
        (&["net.ipv4.conf.lo.tag="], "empty"),
        (&["net.ipv4.conf.lo.tag=a=b"], "a=b"),
        (&["net.ipv4.conf.lo.tags=1\nnet.ipv4.conf.tag=1"], "unset"),
        // A later line wins, also in a later file.
        (&["net.ipv4.conf.lo.tag=1\nnet/ipv4/conf/lo/tag=2"], "2"),
        (&["net.ipv4.conf.lo.tag=1", "net.ipv4.conf.lo.tag=2"], "2"),
        // An exact key wins over a pattern in either order.
        (&["net.ipv4.conf.lo.tag=1\nnet.ipv4.conf.*.tag=2"], "1"),
        (&["net.ipv4.conf.*.tag=2\nnet.ipv4.conf.lo.tag=1"], "1"),
        // Of two patterns the later one wins. The same one again keeps its place, and with another
        // value it moves to the end.
        (&["net.ipv4.conf.*.tag=1\nnet.ipv4.conf.l*.tag=0"], "0"),
        (
            &["net.ipv4.conf.*.tag=1\nnet.ipv4.conf.l*.tag=0\nnet.ipv4.conf.*.tag=1"],
            "0",
        ),
        (
            &["net.ipv4.conf.*.tag=1\nnet.ipv4.conf.l*.tag=0\nnet.ipv4.conf.*.tag=2"],
            "2",
        ),
        // A `-` before an assignment changes nothing for the value. Without a value, it takes the
        // key out of the patterns and drops an earlier line of the key.
        (&["-net.ipv4.conf.lo.tag=1"], "1"),
        (&["net.ipv4.conf.*.tag=1\n-net.ipv4.conf.lo.tag"], "unset"),
        (&["net.ipv4.conf.lo.tag=2\n-net.ipv4.conf.lo.tag"], "unset"),
        (&["-net.ipv4.conf.lo.tag\nnet.ipv4.conf.lo.tag=1"], "1"),
        (&["net.ipv4.conf.*.tag=0\n-net.ipv4.conf.l*.tag"], "0"),
        // The characters of a pattern.
        (&["net.ipv4.conf.l?.tag=1"], "1"),
        (&["net.ipv4.conf.?.tag=1"], "unset"),
        (&["net.ipv4.conf.[l]o.tag=1"], "1"),
        (&["net.ipv4.conf.[a-m][!a-m].tag=1"], "1"),
        (&["net.ipv4.conf.[^l]o.tag=1"], "unset"),
        (&["net.ipv4.conf.[lo.tag=1"], "unset"),
        (&["net.ipv4.*.tag=1\nnet.*=1"], "unset"),
        (&["net.*.*.*.t*g=1"], "1"),
    ] {
        let got = persisted("net.ipv4.conf.lo.tag", files);
        assert_eq!(got.as_deref(), Ok(want), "{files:?}");
    }
    // A pattern in a form that the reader does not know could set the key.
    for pattern in ["{lo,all}*", "l\\o*", "[[:alpha:]]o"] {
        let text = format!("net.ipv4.conf.{pattern}.tag=1");
        assert!(persisted("net.ipv4.conf.lo.tag", &[&text]).is_err());
        // It cannot when the key has its own line.
        let text = format!("{text}\nnet.ipv4.conf.lo.tag=3");
        let got = persisted("net.ipv4.conf.lo.tag", &[&text]);
        assert_eq!(got.as_deref(), Ok("3"), "{pattern}");
    }
}

/// The recorded files of a clean machine, and the values that the kernel then had.
#[test]
fn the_files_of_the_releases() {
    for (key, debian, ubuntu) in [
        ("fs.protected_regular", "2", "2"),
        ("kernel.core_pattern", "core", "unset"),
        ("kernel.kptr_restrict", "unset", "1"),
        ("kernel.pid_max", "4194304", "4194304"),
        ("kernel.printk", "unset", "4 4 1 7"),
        ("kernel.sysrq", "0x01b6", "176"),
        ("net.core.default_qdisc", "fq_codel", "fq_codel"),
        ("net.ipv4.conf.all.rp_filter", "unset", "2"),
        ("net.ipv4.conf.default.rp_filter", "2", "2"),
        ("net.ipv4.conf.lo.rp_filter", "2", "unset"),
        // Two files set it, and the later one wins.
        ("net.ipv6.conf.default.use_tempaddr", "unset", "0"),
    ] {
        for (distribution, want) in DISTRIBUTIONS.iter().zip([debian, ubuntu]) {
            let text = fixture("sysctl_d", &format!("{distribution}.cat-config"));
            assert!(text.contains(TOKEN));
            let got = persisted(key, &[&text]);
            assert_eq!(got.as_deref(), Ok(want), "{distribution}: {key}");
        }
    }
}

/// Two files on a machine, and the values that the program then set.
#[test]
fn an_exact_key_wins_on_a_machine() {
    for distribution in DISTRIBUTIONS {
        for order in ["exact-first", "glob-first"] {
            let name = format!("{distribution}.glob-order-{order}");
            let text = fixture("sysctl_d", &name);
            let (files, values) = text.split_once("systemd-sysctl: exit 0\n").unwrap();
            for key in ["net.ipv4.conf.all.rp_filter", "net.ipv4.conf.lo.rp_filter"] {
                let mut lines = values.lines();
                let set = lines.find_map(|l| l.strip_prefix(key)?.strip_prefix(" = "));
                assert_eq!(
                    persisted(key, &[files]).ok().as_deref(),
                    set,
                    "{name}: {key}"
                );
            }
        }
    }
}
