//! The comparisons of `finding_when` and `clean_when`: how they read a value, and which facts each
//! one fits. The folder `fixtures/comparisons` holds the comparisons and the facts.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::Duration;

use checks::{
    CheckLine, Comparison, Cover, Covers, Fact, FormatError, Library, ReadOutcome, State,
    Unexpected, counts_as_accepted,
};
use generated_input::{Limits, read_within};

use common::{
    NO_LOGIN_SHELLS, TODAY, compares, comparison, complete, evaluate, item, key, ssh_check,
};

fn comparison_refused(text: &str) {
    let value: toml::Value =
        toml::from_str::<toml::Table>(&format!("c = {text}")).unwrap()["c"].clone();
    assert!(
        matches!(
            Comparison::parse(&value),
            Err(FormatError::BadComparison(_))
        ),
        "{text}"
    );
}

#[test]
fn value_comparisons() {
    compares("{ equals = \"enabled\" }", &["disabled"], &["enabled"], &[]);
    compares("{ not_equals = \"0\" }", &["0"], &["1", ""], &[]);
    compares("{ in = [\"a\", \"b\"] }", &["c"], &["a", "b"], &[]);
    compares("{ not_in = [\"a\", \"b\"] }", &["a", "b"], &["c"], &[]);
    compares(
        "{ int_below = 5 }",
        &["5", "6"],
        &["4", "-1"],
        &["x", "", "5.0", "-"],
    );
    compares(
        "{ int_above = 99999 }",
        &["99999", "-3"],
        &["100000"],
        &["unset", "1e6"],
    );
    compares(
        "{ mode_exceeds = \"0644\" }",
        &["0644", "0600", "0400"],
        &["0664", "0755", "4644"],
        &["644", "0648", "rw-r--r--"],
    );
    compares("{ owner_not = \"root\" }", &["root"], &["daemon"], &[]);
    compares(
        "{ group_not_in = [\"root\", \"shadow\"] }",
        &["root", "shadow"],
        &["users"],
        &[],
    );
    compares(
        "{ word_missing = \"noexec\" }",
        &["rw,nosuid,noexec", "a noexec"],
        &["rw,nosuid", ""],
        &[],
    );
    compares(
        "{ word_present = \"nullok\" }",
        &["pam_unix.so try_first_pass"],
        &["pam_unix.so nullok", "a,nullok"],
        &[],
    );
    compares(
        "{ list_has_any = [\"3des-cbc\", \"arcfour\"] }",
        &[
            "aes128-ctr,aes256-ctr",
            "aes128-ctr\n3des-cbc-x",
            "3des\n-cbc",
        ],
        &[
            "aes128-ctr,3des-cbc",
            "arcfour",
            "arcfour\naes128-ctr",
            "aes128-ctr\n3des-cbc\naes256-ctr",
            "aes128-ctr\naes256-ctr, arcfour",
        ],
        &[],
    );
    compares(
        "{ base_name = \"pam_unix.so\" }",
        &["pam_unix.so.bak", "/pam_unix.so/", "xpam_unix.so", "-"],
        &["pam_unix.so", "/lib/security/pam_unix.so", "/pam_unix.so"],
        &[],
    );
    compares(
        "{ not_empty = true }",
        &["none", "", "\n"],
        &["p1", "p1\np2", "\np1"],
        &[],
    );
    compares(
        "{ version_below = \"1.0.15-1+deb13u1\" }",
        &["1.0.15-1+deb13u1", "1.0.16-1", "not-installed"],
        &["1.0.15-1", "1.0.14-2+deb13u3"],
        &["installed", ""],
    );
}

#[test]
fn line_comparisons() {
    let value = "alice 1000 users\nbob 0 root\ncarol 0 wheel";
    // has_line: one item per matching line, keyed by the line.
    let c = comparison("{ has_line = \"p2\" }");
    assert_eq!(
        c.evaluate("pending", "p1\np2", TODAY),
        Ok(vec![item("p2", &[])])
    );
    assert_eq!(c.evaluate("pending", "p1", TODAY), Ok(Vec::new()));
    // lacks_line: one item keyed by the read's key, with the given text.
    let c = comparison("{ lacks_line = \"p2\" }");
    assert_eq!(c.evaluate("pending", "p1\np2", TODAY), Ok(Vec::new()));
    assert_eq!(
        c.evaluate("pending", "p1", TODAY),
        Ok(vec![item("pending", &["p2"])])
    );
    // any_line: one item per matching line, keyed by field 1, with its fields.
    let c = comparison("{ any_line = { 2 = { equals = \"0\" }, 3 = { not_equals = \"root\" } } }");
    assert_eq!(
        c.evaluate("accounts", value, TODAY),
        Ok(vec![item("carol", &["carol", "0", "wheel"])])
    );
    assert_eq!(
        c.evaluate("accounts", "alice 1000 users", TODAY),
        Ok(Vec::new())
    );
    assert_eq!(
        c.evaluate("accounts", "alice 1000", TODAY),
        Err(Unexpected::Value)
    );
    let c = comparison("{ any_line = { 2 = { int_below = 1000 } } }");
    assert_eq!(
        c.evaluate("accounts", "alice x users", TODAY),
        Err(Unexpected::Value)
    );
    // no_line: one item keyed by the read's key, with the field numbers of the table.
    let c = comparison("{ no_line = { 1 = { equals = \"dave\" }, 3 = { equals = \"users\" } } }");
    assert_eq!(
        c.evaluate("accounts", value, TODAY),
        Ok(vec![item("accounts", &["1", "3"])])
    );
    let c = comparison("{ no_line = { 1 = { equals = \"alice\" } } }");
    assert_eq!(c.evaluate("accounts", value, TODAY), Ok(Vec::new()));
    // A key of two argument words, as config_value has.
    let c = comparison("{ lacks_line = \"persistent\" }");
    assert_eq!(
        c.evaluate("journald Storage", "auto", TODAY),
        Ok(vec![item("journald Storage", &["persistent"])])
    );
    let c = comparison("{ not_equals = \"persistent\" }");
    assert_eq!(
        c.evaluate("journald Storage", "auto", TODAY),
        Ok(vec![item("journald Storage", &["auto"])])
    );
    // duplicate_field: one item per shared value, with field 1 of each line that shares it.
    let c = comparison("{ duplicate_field = 2 }");
    assert_eq!(
        c.evaluate("accounts", value, TODAY),
        Ok(vec![item("0", &["bob", "carol"])])
    );
    assert_eq!(
        c.evaluate("accounts", "alice 1000\nbob 1001", TODAY),
        Ok(Vec::new())
    );
    assert_eq!(
        c.evaluate("accounts", "alice 1000\nbob", TODAY),
        Err(Unexpected::Value)
    );
}

/// The search for a shared value stays fast on a list of the full size that a server can send. The
/// lines are as short as a group can be, so that the list has the most of them.
#[test]
fn duplicate_field_is_fast_on_the_longest_list() {
    let max = Fact::Groups.max_output();
    let last = "\nz 0 -";
    let mut value = String::from("a 0 -");
    for id in 1.. {
        let line = format!("\na {id} -");
        if value.len() + line.len() + last.len() > max {
            break;
        }
        value.push_str(&line);
    }
    value.push_str(last);
    let c = comparison("{ duplicate_field = 2 }");
    let limits = Limits {
        time: Duration::from_secs(1),
        ..Limits::default()
    };
    let found = read_within(limits, "duplicate_field", "a full list of groups", || {
        c.evaluate("groups", &value, TODAY)
    });
    assert_eq!(found, Ok(vec![item("0", &["a", "z"])]));
}

/// A value of exactly `none` has no line, so no field of it is missing.
#[test]
fn none_has_no_line() {
    let relative = "{ 2 = { equals = \"relative\" } }";
    for text in [
        format!("{{ any_line = {relative} }}"),
        "{ any_line = { 1 = { not_equals = \"/bin/sh\" } } }".to_string(),
        "{ duplicate_field = 1 }".to_string(),
        "{ duplicate_field = 2 }".to_string(),
    ] {
        assert_eq!(
            comparison(&text).evaluate("k", "none", TODAY),
            Ok(Vec::new()),
            "{text}"
        );
    }
    let c = comparison(&format!("{{ no_line = {relative} }}"));
    assert_eq!(c.evaluate("k", "none", TODAY), Ok(vec![item("k", &["2"])]));
    // Only the whole value: a line `none` among others is a line.
    let c = comparison(&format!("{{ any_line = {relative} }}"));
    assert_eq!(
        c.evaluate("k", "none\n. relative", TODAY),
        Err(Unexpected::Value)
    );
}

/// A false field comparison settles a line, also when another field cannot be read.
#[test]
fn a_false_field_settles_the_line() {
    let c = comparison("{ any_line = { 1 = { equals = \"tmout\" }, 2 = { int_above = 900 } } }");
    let settings = |tmout: &str| format!("umask_system unset -\numask_root other -\ntmout {tmout}");
    assert_eq!(
        c.evaluate("k", &settings("600 readonly"), TODAY),
        Ok(Vec::new())
    );
    assert_eq!(
        c.evaluate("k", &settings("901 readonly"), TODAY),
        Ok(vec![item("tmout", &["tmout", "901", "readonly"])])
    );
    // With no false comparison, the field that cannot be read is an error.
    assert_eq!(
        c.evaluate("k", &settings("unset not-readonly"), TODAY),
        Err(Unexpected::Value)
    );
    // The order of the table changes nothing.
    let c = comparison("{ any_line = { 1 = { int_above = 1 }, 2 = { equals = \"b\" } } }");
    assert_eq!(c.evaluate("k", "x a", TODAY), Ok(Vec::new()));
    assert_eq!(c.evaluate("k", "x b", TODAY), Err(Unexpected::Value));
    let c = comparison("{ no_line = { 1 = { int_above = 1 }, 2 = { equals = \"b\" } } }");
    assert_eq!(
        c.evaluate("k", "x a", TODAY),
        Ok(vec![item("k", &["1", "2"])])
    );
    assert_eq!(c.evaluate("k", "x b", TODAY), Err(Unexpected::Value));
    // A missing field stays an error, beside a false comparison on either side.
    for table in [
        "{ 1 = { equals = \"b\" }, 3 = { equals = \"c\" } }",
        "{ 1 = { equals = \"a\" }, 3 = { equals = \"c\" } }",
    ] {
        for name in ["any_line", "no_line"] {
            let c = comparison(&format!("{{ {name} = {table} }}"));
            assert_eq!(
                c.evaluate("k", "a x", TODAY),
                Err(Unexpected::Value),
                "{name} {table}"
            );
        }
    }
    let c = comparison("{ no_line = { 1 = { equals = \"tmout\" }, 2 = { int_below = 901 } } }");
    assert_eq!(
        c.evaluate("k", &settings("900 readonly"), TODAY),
        Ok(Vec::new())
    );
    assert_eq!(
        c.evaluate("k", &settings("901 readonly"), TODAY),
        Ok(vec![item("k", &["1", "2"])])
    );
}

/// The keys of the items that any of the comparisons finds in the value of the fact, which must
/// be one that the fact can print.
fn found(fact: Fact, value: &str, comparisons: &[&str]) -> Vec<String> {
    assert!(fact.can_print(value), "{value}");
    let mut keys = BTreeSet::new();
    for text in comparisons {
        let c = comparison(text);
        assert!(c.fits(fact.value_form()), "{text}");
        let items = c
            .evaluate(fact.name(), value, TODAY)
            .unwrap_or_else(|_| panic!("{text}: unexpected value"));
        keys.extend(items.into_iter().map(|i| i.key));
    }
    keys.into_iter().collect()
}

/// The conditions that docs/designs/check_library_catalogue.md names for the facts of the
/// account and login files, on example values.
#[test]
fn conditions_of_the_catalogue() {
    let accounts = "root 0 0 /bin/bash set 0 99999 7 -1 -1 no yes 0700 yes yes\n\
                    toor 0 0 /bin/bash locked 0 99999 7 -1 -1 no yes 0700 yes yes\n\
                    sys 3 3 /usr/sbin/nologin locked 0 99999 7 -1 -1 no yes 0777 yes root\n\
                    ann 1000 1000 /bin/bash set 0 365 7 30 -1 no yes 0750 no yes\n\
                    bob 1001 1001 /bin/bash empty -1 -1 -1 -1 -1 yes no 0755 no yes\n\
                    cid 1002 1002 /bin/bash set 0 400 7 60 -1 no yes 0700 no no\n\
                    dee 1003 1003 /bin/bash in-passwd -1 -1 -1 -1 -1 no yes absent no -\n\
                    eve 1004 1004 /bin/bash set 0 365 7 30 -1 no yes unreadable no -\n\
                    sync 4 65534 /bin/sync locked 0 99999 7 -1 -1 no yes 0755 yes root";
    let nologin = format!("4 = {{ not_in = {NO_LOGIN_SHELLS:?} }}");
    let find = |comparisons: &[&str]| found(Fact::Accounts, accounts, comparisons);
    assert_eq!(find(&["{ duplicate_field = 2 }"]), ["0"]);
    assert_eq!(
        find(&["{ any_line = { 5 = { equals = \"empty\" } } }"]),
        ["bob"]
    );
    assert_eq!(
        find(&["{ any_line = { 5 = { equals = \"in-passwd\" } } }"]),
        ["dee"]
    );
    assert_eq!(
        find(&["{ any_line = { 11 = { equals = \"yes\" } } }"]),
        ["bob"]
    );
    assert_eq!(
        find(&["{ any_line = { 12 = { equals = \"no\" } } }"]),
        ["bob"]
    );
    // The aging of the accounts with a password, of root and system accounts too. -1 is no limit.
    let set = "5 = { equals = \"set\" }";
    for (field, bound) in [(7, 365), (9, 45)] {
        let above = format!("{{ any_line = {{ {set}, {field} = {{ int_above = {bound} }} }} }}");
        let none = format!("{{ any_line = {{ {set}, {field} = {{ equals = \"-1\" }} }} }}");
        assert_eq!(find(&[&above, &none]), ["cid", "root"]);
    }
    // The home folder: its owner and mode. An absent home has a condition of its own, and one that
    // the helper cannot read is never clean. The shell of the stock account sync is no login shell.
    let login = format!("1 = {{ not_in = [\"sync\", \"shutdown\", \"halt\"] }}, {nologin}");
    let owner = format!("{{ any_line = {{ {login}, 15 = {{ in = [\"no\", \"root\"] }} }} }}");
    let mode = format!(
        "{{ any_line = {{ {login}, 15 = {{ not_equals = \"-\" }}, 13 = {{ mode_exceeds = \"0750\" }} }} }}"
    );
    assert_eq!(find(&[&owner]), ["cid"]);
    assert_eq!(find(&[&mode]), ["bob"]);
    let unreadable = format!("{{ any_line = {{ {login}, 13 = {{ equals = \"unreadable\" }} }} }}");
    assert_eq!(find(&[&unreadable]), ["eve"]);
    let missing =
        format!("{{ any_line = {{ {nologin}, 13 = {{ in = [\"absent\", \"unreadable\"] }} }} }}");
    assert_eq!(find(&[&missing]), ["dee", "eve"]);

    let root_path = [
        "{ any_line = { 2 = { equals = \"relative\" } } }",
        "{ any_line = { 2 = { not_equals = \"relative\" }, 3 = { mode_exceeds = \"0755\" } } }",
        "{ any_line = { 2 = { not_equals = \"relative\" }, 4 = { owner_not = \"root\" } } }",
    ];
    let value = "/bin directory 0755 root root\n/gone absent 0755 root root\n/tmp/x absent 1777 root root\n. relative - - -\n\
                 /tmp directory 1777 root root\n/opt/x directory 0755 ann ann";
    assert_eq!(
        found(Fact::RootPath, value, &root_path),
        [".", "/opt/x", "/tmp", "/tmp/x"]
    );
    let clean = "/bin directory 0755 root root\n/gone absent 0755 root root";
    assert!(found(Fact::RootPath, clean, &root_path).is_empty());

    let groups = "root 0 -\nshadow 42 ann\nusers 100 -\nstaff 100 bob";
    let shadow = "{ any_line = { 1 = { equals = \"shadow\" }, 3 = { not_equals = \"-\" } } }";
    assert_eq!(found(Fact::Groups, groups, &[shadow]), ["shadow"]);
    assert_eq!(
        found(Fact::Groups, groups, &["{ duplicate_field = 2 }"]),
        ["100"]
    );

    let umask =
        "{ any_line = { 1 = { equals = \"umask_root\" }, 2 = { not_in = [\"027\", \"077\"] } } }";
    let tmout = [
        "{ any_line = { 1 = { equals = \"tmout\" }, 2 = { in = [\"unset\", \"0\", \"other\"] } } }",
        "{ any_line = { 1 = { equals = \"tmout\" }, 3 = { equals = \"not-readonly\" } } }",
    ];
    let above = "{ any_line = { 1 = { equals = \"tmout\" }, 2 = { int_above = 900 } } }";
    for (umask_root, timeout, umask_finding, tmout_finding) in [
        ("027", "900 readonly", false, false),
        ("077", "600 not-readonly", false, true),
        ("022", "0 readonly", true, true),
        ("other", "901 readonly", true, true),
    ] {
        let value = format!("umask_system unset -\numask_root {umask_root} -\ntmout {timeout}");
        assert_eq!(
            !found(Fact::ShellSettings, &value, &[umask]).is_empty(),
            umask_finding,
            "{value}"
        );
        assert_eq!(
            !found(Fact::ShellSettings, &value, &[tmout[0], tmout[1], above]).is_empty(),
            tmout_finding,
            "{value}"
        );
    }
}

#[test]
fn comparison_refusals() {
    for text in [
        "\"enabled\"",
        "{}",
        "{ equals = \"a\", in = [\"a\"] }",
        "{ matches = \"a\" }",
        "{ equals = 1 }",
        "{ in = [] }",
        "{ in = \"a\" }",
        "{ in = [1] }",
        "{ int_below = \"5\" }",
        "{ mode_exceeds = \"644\" }",
        "{ mode_exceeds = 644 }",
        "{ not_empty = false }",
        "{ support_ended = false }",
        "{ support_ended = \"debian 13\" }",
        "{ any_line = { 1 = { support_ended = true } } }",
        "{ duplicate_field = 0 }",
        "{ any_line = {} }",
        "{ any_line = { 0 = { equals = \"a\" } } }",
        "{ any_line = { x = { equals = \"a\" } } }",
        "{ any_line = { 01 = { equals = \"a\" } } }",
        "{ any_line = { 1 = { equals = \"a\" }, 01 = { equals = \"b\" } } }",
        "{ any_line = { 1 = { any_line = { 1 = { equals = \"a\" } } } } }",
        "{ no_line = { 1 = { no_line = { 1 = { equals = \"a\" } } } } }",
        "{ any_line = { 1 = { duplicate_field = 1 } } }",
        "{ no_line = { 1 = \"a\" } }",
        // The list form of a field.
        "{ any_line = { 1 = [] } }",
        "{ no_line = { 1 = [] } }",
        "{ any_line = { 1 = [\"a\"] } }",
        "{ any_line = { 1 = [{ equals = \"a\" }, { any_line = { 1 = { equals = \"a\" } } }] } }",
        "{ any_line = { 1 = [[{ equals = \"a\" }]] } }",
        "[{ equals = \"a\" }]",
        "{ word_int_above = 5 }",
        "{ word_int_above = {} }",
        "{ word_int_above = { delay = \"5\" } }",
        "{ word_int_above = { delay = -2 } }",
        "{ word_int_above = { delay = 5, remember = 5 } }",
        "{ base_name = [\"pam_unix.so\"] }",
    ] {
        comparison_refused(text);
    }
}

/// The readings of the sudo facts that a check needs.
#[test]
fn field_comparisons_read_the_sudo_facts() {
    let rules = "/etc/sudoers root ALL:ALL - ALL\n/etc/sudoers.d/10-a guest ALL NOPASSWD ALL\n/etc/sudoers.d/10-a guest () NOEXEC,NOPASSWD /bin/ls";
    let c = comparison(r#"{ any_line = { 4 = { word_present = "NOPASSWD" } } }"#);
    assert_eq!(c.evaluate("sudo_rules", rules, TODAY).unwrap().len(), 2);
    let c = comparison(r#"{ no_line = { 1 = { equals = "use_pty" }, 3 = { equals = "all" } } }"#);
    assert_eq!(
        c.evaluate("sudo_defaults", "use_pty - user", TODAY)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        c.evaluate("sudo_defaults", "env_reset - all\nuse_pty - all", TODAY),
        Ok(Vec::new())
    );
    // The number of one setting, next to settings whose field 2 is no number.
    let c = comparison(
        r#"{ any_line = { 1 = { equals = "timestamp_timeout" }, 2 = { int_above = 15 } } }"#,
    );
    let settings = |timeout: &str| {
        format!("env_reset - all\nsecure_path set all\ntimestamp_timeout {timeout} all")
    };
    assert_eq!(
        c.evaluate("sudo_defaults", &settings("60"), TODAY),
        Ok(vec![item(
            "timestamp_timeout",
            &["timestamp_timeout", "60", "all"]
        )])
    );
    assert_eq!(
        c.evaluate("sudo_defaults", &settings("15"), TODAY),
        Ok(Vec::new())
    );
    assert_eq!(
        c.evaluate("sudo_defaults", "env_reset - all\nuse_pty - all", TODAY),
        Ok(Vec::new())
    );
    // A timeout that is no number is never clean.
    assert_eq!(
        c.evaluate("sudo_defaults", &settings("set"), TODAY),
        Err(Unexpected::Value)
    );
}

/// Two package sources of one type are two items with their own keys, so an exception for one does
/// not cover the other. So are two architectures of one package.
#[test]
fn an_item_of_apt_sources_and_package_versions_has_its_own_key() {
    let read = |fact: &str, table: &str, unset: &str| {
        let any_line = format!("finding_when = {{ any_line = {table} }}");
        format!("{{ fact = \"{fact}\", {any_line}{unset} }}")
    };
    let sources = read(
        "apt_sources",
        "{ 1 = { equals = \"deb\" } }",
        ", unset_is = \"clean\"",
    );
    let packages = read(
        "package_versions",
        "{ 6 = { not_equals = \"installed\" } }",
        "",
    );
    let first = "deb http://a.example/*** trixie main";
    let second = "deb http://b.example/*** ./ -";
    let keys = |read: &str, fact: Fact, value: &str| {
        let library = Library::parse_area("ssh", &ssh_check("a-check", "", &[read])).unwrap();
        let check = library.check("a-check").unwrap();
        let evaluation = evaluate(
            check,
            Some("debian 13"),
            &[(key(fact, &[]), complete(value))],
            &[],
        );
        let keys: Vec<String> = evaluation.items.iter().map(|i| i.key.clone()).collect();
        for key in &keys {
            assert!(check.can_have_item(Some(key)), "{key}");
        }
        for other in [
            "deb",
            "none",
            "",
            ":amd64",
            "libc6:",
            "libc6",
            "libc6:a b",
            "Libc6:amd64",
            &format!("{first}\n{second}"),
        ] {
            assert!(!check.can_have_item(Some(other)), "{other:?}");
        }
        keys
    };
    let value = format!("{first}\n{second}\ndeb-src http://a.example/*** trixie main");
    assert_eq!(keys(&sources, Fact::AptSources, &value), [first, second]);
    assert_eq!(keys(&sources, Fact::AptSources, "none"), [""; 0]);
    let unsigned = read(
        "apt_sources_unsigned",
        "{ 1 = { equals = \"trusted\" } }",
        ", unset_is = \"clean\"",
    );
    let trusted = [format!("trusted {first}"), format!("trusted {second}")];
    assert_eq!(
        keys(&unsigned, Fact::AptSourcesUnsigned, &trusted.join("\n")),
        trusted
    );
    // Two sources that print the same line are one item.
    let value = format!("{first}\n{second}\n{first}");
    assert_eq!(keys(&sources, Fact::AptSources, &value), [first, second]);
    let value = "aa amd64 1 aa 1 installed\nbb - - bb - half-installed\n\
                 libc6 amd64 2.41-12 glibc 2.41-12 unpacked\n\
                 libc6 arm64 2.41-12 glibc 2.41-12 half-configured";
    assert_eq!(
        keys(&packages, Fact::PackageVersions, value),
        ["bb:-", "libc6:amd64", "libc6:arm64"]
    );
}

/// Two rules of one file are two items with their own keys, so an exception for one does not cover
/// the other.
#[test]
fn an_item_of_sudo_rules_has_the_whole_line_as_its_key() {
    let read = |fact: &str, table: &str| {
        format!(
            "{{ fact = \"{fact}\", finding_when = {{ any_line = {table} }}, unset_is = \"clean\" }}"
        )
    };
    let nopasswd = read("sudo_rules", "{ 4 = { word_present = \"NOPASSWD\" } }");
    let library = Library::parse_area("ssh", &ssh_check("a-check", "", &[&nopasswd])).unwrap();
    let check = library.check("a-check").unwrap();
    let first = "/etc/sudoers.d/90-cloud-init-users debian ALL NOPASSWD ALL";
    let second = "/etc/sudoers.d/90-cloud-init-users guest ALL NOPASSWD ALL";
    let keys = |outcome: ReadOutcome| {
        let cut = matches!(outcome, ReadOutcome::Partial { .. });
        let evaluation = evaluate(
            check,
            Some("debian 13"),
            &[(key(Fact::SudoRules, &[]), outcome)],
            &[],
        );
        assert_eq!(evaluation.state, State::Finding);
        assert_eq!(evaluation.read_failed, cut);
        evaluation
            .items
            .iter()
            .map(|i| {
                assert_eq!(i.fields.join(" "), i.key);
                i.key.clone()
            })
            .collect::<Vec<_>>()
    };
    let both = keys(complete(&format!("{first}\n{second}")));
    assert_eq!(both, [first, second]);
    // A partial value too: its last line can be cut.
    let partial = ReadOutcome::Partial {
        value: format!("{first}\n{second}\n/etc/sud"),
        reason: "deadline".to_string(),
    };
    assert!(!Fact::SudoRules.can_print("/etc/sud"));
    assert_eq!(keys(partial), [first, second]);
    let line = |items: &[String]| CheckLine {
        check: "a-check".to_string(),
        state: State::Finding,
        reason: None,
        items: items.to_vec(),
        item_count: Some(items.len() as u64),
        has_unanswered: false,
        requirement: None,
        outside_profile: false,
    };
    let mut covers = Covers::default();
    covers.insert(
        "a-check",
        Cover {
            all: false,
            items: [first.to_string()].into(),
        },
    );
    assert!(counts_as_accepted(
        &line(&both[..1]),
        &BTreeMap::new(),
        &covers
    ));
    assert!(!counts_as_accepted(&line(&both), &BTreeMap::new(), &covers));
    // An item can be any one line of the fact, and nothing else.
    for (item, can) in [
        (Some(first), true),
        (Some("/etc/sudoers root ALL - ALL"), true),
        (Some("/etc/sudoers.d/90-cloud-init-users"), false),
        (Some("none"), false),
        (
            Some("/etc/sudoers root ALL - ALL\n/etc/sudoers bob ALL - ALL"),
            false,
        ),
        (Some(""), false),
    ] {
        assert_eq!(check.can_have_item(item), can, "{item:?}");
    }
    // An item of `sudo_defaults` has the setting, field 1, as its key.
    let settings = read("sudo_defaults", "{ 1 = { equals = \"!authenticate\" } }");
    let library = Library::parse_area("ssh", &ssh_check("b-check", "", &[&settings])).unwrap();
    let evaluation = evaluate(
        library.check("b-check").unwrap(),
        Some("debian 13"),
        &[(
            key(Fact::SudoDefaults, &[]),
            complete("!authenticate - user\nuse_pty - all"),
        )],
        &[],
    );
    assert_eq!(
        evaluation.items,
        [item("!authenticate", &["!authenticate", "-", "user"])]
    );
}

/// The lines of a file of `fixtures/comparisons` that are no comment.
fn comparison_file(name: &str) -> Vec<String> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/comparisons");
    let text = fs::read_to_string(folder.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
    let lines = text.lines().filter(|l| !l.starts_with('#'));
    lines.map(str::to_string).collect()
}

/// The facts that each comparison fits. `common.txt` holds comparisons that every fact is tried
/// with, those that fit no fact included. It is a closed set, so a new fact adds nothing to it. The
/// file of a fact starts with the two numbers of its lines, `common <n>` and `own <n>`. Then come
/// the lines of `common.txt` that fit the fact, and the comparisons that only this fact is tried
/// with, as `own fits` or `own refuses`.
///
/// A single word such as `enabled` is also a plan id, a value of an SSH option, a keyword and a
/// value of a configuration file, values that `pending`, `sshd_option`, `sshd_match_keywords` and
/// `config_value` can print.
#[test]
fn comparisons_fit_the_value_forms() {
    let common = comparison_file("common.txt");
    assert_eq!(common.len(), 180);
    let distinct: BTreeSet<&String> = common.iter().collect();
    assert_eq!(distinct.len(), common.len(), "a repeated comparison");
    for fact in Fact::implemented() {
        let name = format!("{}.txt", fact.name());
        let lines = comparison_file(&name);
        let of_kind = |kind: &str| -> Vec<&str> {
            let lines = lines.iter().skip(2);
            lines.filter_map(|l| l.strip_prefix(kind)).collect()
        };
        let (listed, fits, refuses) = (
            of_kind("common "),
            of_kind("own fits "),
            of_kind("own refuses "),
        );
        let own = fits.len() + refuses.len();
        let counts = [format!("common {}", listed.len()), format!("own {own}")];
        assert_eq!(lines[..2], counts, "{name}");
        assert_eq!(lines.len(), 2 + listed.len() + own, "{name}: another line");

        let fit = |text: &str| comparison(text).fits(fact.value_form());
        let fitting: Vec<&str> = common
            .iter()
            .map(String::as_str)
            .filter(|c| fit(c))
            .collect();
        assert_eq!(listed, fitting, "{name}");
        let mut seen = BTreeSet::new();
        for (texts, want) in [(&fits, true), (&refuses, false)] {
            for text in texts {
                assert_eq!(fit(text), want, "{name}: {text}");
                assert!(!distinct.contains(&text.to_string()), "{name}: {text}");
                assert!(seen.insert(text), "{name}: {text} is there twice");
            }
        }
    }
}
