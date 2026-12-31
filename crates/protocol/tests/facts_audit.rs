//! The arguments of `audit_status`, `audit_ruleset` and `audit_ruleset_persisted`, and their parser on
//! recorded outputs and on inline cases.

use crate::common;

use protocol::facts::Fact;
use protocol::parse::ParseError;
use protocol::parse::audit_rules::{audit_status, loaded, rules, ruleset};
use protocol::sums::Arch;
use protocol::tables::{AUDIT_RULES, AUDIT_RULESETS, audit_rules_of};

use common::{
    TOKEN, cuts, each_file_has_a_secret, fixture, fixture_names, takes_no_argument,
    takes_one_argument, value_or_error,
};

const RULE_FORM: ParseError = ParseError("an audit rule has a form that is not known");
const RULE_TEXT: ParseError =
    ParseError("an audit rule has a quote, a backslash or a control character");
const RULE_CALL: ParseError =
    ParseError("an audit rule has a system call that is not known for this server");

#[test]
fn arguments() {
    takes_no_argument(Fact::AuditStatus);
    takes_one_argument(Fact::AuditRuleset, "mac-policy", "mac_policy");
    takes_one_argument(Fact::AuditRulesetPersisted, "mac-policy", "mac_policy");
}

/// The value of a ruleset for the text of rule files.
fn persisted(name: &str, arch: Arch, text: &str) -> Result<String, ParseError> {
    ruleset(name, arch, &rules(text, arch)?)
}

/// The rulesets that the recorded rules do not cover, with the number of missing rules.
const RECORDED: [(&str, usize); 9] = [
    ("access", 4),
    ("cron", 2),
    ("delete", 2),
    ("journal", 1),
    ("logins", 1),
    ("modules", 3),
    ("perm-mod", 2),
    ("perm-tools", 4),
    ("priv-standard", 18),
];

#[test]
fn the_recorded_rules() {
    let text = fixture("audit_rules", "debian-13.rules");
    for distribution in ["debian-13", "ubuntu-24.04"] {
        let listing = fixture("audit_rules", &format!("{distribution}.auditctl-l"));
        for name in AUDIT_RULESETS {
            let missing = RECORDED.iter().find(|(n, _)| *n == *name);
            let want = missing.map_or("complete".to_string(), |(_, n)| format!("missing {n}"));
            let got = ruleset(name, Arch::X86_64, &loaded(&listing, Arch::X86_64).unwrap());
            assert_eq!(got.as_ref(), Ok(&want), "{distribution} {name}");
            let got = persisted(name, Arch::X86_64, &text);
            assert_eq!(got.as_ref(), Ok(&want), "rules.d {name}");
        }
    }
}

#[test]
fn a_server_without_rules_misses_each_rule() {
    assert_eq!(loaded("No rules\n", Arch::X86_64), Ok(Vec::new()));
    for (name, table) in AUDIT_RULES {
        let want = format!("missing {}", table.len());
        assert_eq!(ruleset(name, Arch::X86_64, &[]).as_ref(), Ok(&want));
        assert!(Fact::AuditRuleset.can_print(&want));
    }
}

/// The lines that the STIG asks for in place of the five rulesets that are more than the recording.
#[test]
fn the_rules_of_the_stig() {
    let text = fixture("audit_rules", "made.stig.rules");
    for (name, want) in [
        ("access", "complete"),
        ("delete", "complete"),
        ("perm-mod", "complete"),
        // No line is for /var/run/faillock, and none for create_module and query_module.
        ("logins", "missing 1"),
        ("modules", "missing 1"),
    ] {
        let got = persisted(name, Arch::X86_64, &text);
        assert_eq!(got.as_deref(), Ok(want), "{name}");
    }
}

/// The rules of a ruleset with one text replaced, which they must hold.
fn edited(name: &str, from: &str, to: &str) -> String {
    let text = audit_rules_of(name).unwrap().join("\n");
    assert!(text.contains(from), "{name}: {from}");
    text.replace(from, to)
}

/// The rules of a ruleset and one more line.
fn with(name: &str, line: &str) -> String {
    format!("{}\n{line}", audit_rules_of(name).unwrap().join("\n"))
}

#[test]
fn a_rule_is_covered() {
    const USER: &str = "-F auid>=1000 -F auid!=unset";
    for (name, text) in [
        // The order, the keys, the other names of one value and the older list form.
        ("mounts", edited("mounts", "always,exit", "exit,always")),
        ("mounts", edited("mounts", USER, "-F auid!=-1 -F auid>=1000 -k x")),
        ("mounts", edited("mounts", "!=unset", "!=unset -F key=x")),
        ("mounts", edited("mounts", "!=unset", "!=4294967295")),
        ("mounts", edited("mounts", " -S", "  -S")),
        // The calls in several rules, more calls, every call and a rule for every user.
        (
            "time-change",
            edited("time-change", "adjtimex,settimeofday", "adjtimex -S settimeofday,reboot"),
        ),
        ("mounts", edited("mounts", "-S mount", "-S all")),
        ("mounts", edited("mounts", " -S mount", "")),
        ("mounts", edited("mounts", &format!(" {USER}"), "")),
        (
            "delete",
            ["rename,rmdir", "unlink,renameat,unlinkat"]
                .map(|calls| {
                    edited("delete", "rename,renameat,rmdir,unlink,unlinkat", calls)
                })
                .join("\n"),
        ),
        // A rule with no arch is counted for b64.
        ("mounts", edited("mounts", "-F arch=b64 -S mount", "-S all")),
        // The number of a value in another base.
        ("time-change", edited("time-change", "a0=0x0", "a0=0")),
        // The other forms of a watch, and more accesses.
        ("sudoers", edited("sudoers", " -p wa", "")),
        ("sudoers", edited("sudoers", " -p wa", "/ -p rwxa -k scope")),
        (
            "sudoers",
            "-a always,exit -S all -F path=/etc/sudoers -F perm=wa -F key=x\n\
             -a always,exit -F dir=/etc/sudoers.d/ -F perm=aw"
                .to_string(),
        ),
        ("modules", edited("modules", "-w /usr/", "-w /")),
        // A watch records each use of a program, so also that of a user.
        (
            "perm-tools",
            "-w /usr/bin/chacl -p x\n-w /bin/chcon\n-w /usr/bin/setfacl -p rx\n-w /sbin/usermod -p x"
                .to_string(),
        ),
        // Rules that hide nothing of the table.
        ("mounts", with("mounts", "-a never,exit -F arch=b64 -S open")),
        ("mounts", with("mounts", "-a never,user -F subj_type=crond_t")),
        ("mounts", with("mounts", "-a always,exclude -F msgtype=CRED_REFR")),
        ("mounts", with("mounts", "-a never,filesystem -F fstype=tracefs")),
        // Lines that are no rule.
        (
            "mounts",
            with(
                "mounts",
                "## \ttext\n\n-D\n-b 8192\n-f 1\n--backlog_wait_time 60000\n-i\n-c\n\
                 --loginuid-immutable\n-e 2",
            ),
        ),
    ] {
        assert_eq!(
            persisted(name, Arch::X86_64, &text).as_deref(),
            Ok("complete"),
            "{text}"
        );
    }
}

#[test]
fn a_rule_is_missing() {
    for (name, text, missing) in [
        ("delete", edited("delete", "rmdir,", ""), 2),
        ("mounts", edited("mounts", ">=1000", ">=500"), 2),
        (
            "mounts",
            edited("mounts", "-S mount", "-S mount -F uid=0"),
            2,
        ),
        (
            "mounts",
            edited("mounts", "-S mount", "-S mount -C uid!=euid"),
            2,
        ),
        (
            "mounts",
            edited("mounts", "-S mount", "-S mount -F path=/a"),
            2,
        ),
        // With no arch, the rule is not counted for b32.
        (
            "mounts",
            edited("mounts", "-F arch=b32 -S mount", "-S all"),
            1,
        ),
        ("sudoers", edited("sudoers", "-p wa", "-p w"), 2),
        ("sudoers", edited("sudoers", "sudoers.d", "sudoers.d/a"), 1),
        // The newer form of a watch, in which auditctl puts a list of calls for `perm`.
        (
            "sudo-log",
            "-a always,exit -F arch=b64 -F path=/var/log/sudo.log -F perm=wa".to_string(),
            1,
        ),
        (
            "sudo-log",
            "-a always,exit -F arch=b64 -S open -F path=/var/log/sudo.log".to_string(),
            1,
        ),
        (
            "sudo-log",
            "-a always,exit -F arch=b64 -S all".to_string(),
            1,
        ),
        // A rule that hides events, at any place and however narrow.
        ("mounts", with("mounts", "-a never,exit -S all"), 2),
        ("mounts", with("mounts", "-a exit,never -F auid=1001"), 2),
        ("mounts", with("mounts", "-a never,exit -C uid!=euid"), 2),
        (
            "mounts",
            with("mounts", "-a never,exit -F arch=b32 -S open,mount"),
            1,
        ),
        (
            "sudoers",
            with("sudoers", "-a never,exit -F arch=b64 -S openat"),
            2,
        ),
        ("sudoers", with("sudoers", "-a never,task"), 2),
        ("sudoers", with("sudoers", "-a task,never"), 2),
    ] {
        assert_eq!(
            persisted(name, Arch::X86_64, &text),
            Ok(format!("missing {missing}")),
            "{text}"
        );
    }
}

/// A 64-bit ARM server has no `open` and no `chmod`, so no rule for them can be asked of it.
#[test]
fn the_system_calls_of_aarch64() {
    let text = "-a always,exit -F arch=b64 -S renameat,unlinkat -F auid>=1000 -F auid!=unset\n\
                -a always,exit -F arch=b32 -S rename,renameat,rmdir,unlink,unlinkat -F auid>=1000 -F auid!=unset";
    assert_eq!(
        persisted("delete", Arch::Aarch64, text).as_deref(),
        Ok("complete")
    );
    assert_eq!(
        persisted("delete", Arch::X86_64, text).as_deref(),
        Ok("missing 1")
    );
    let absent = [
        "open",
        "creat",
        "chmod",
        "chown",
        "lchown",
        "rename",
        "unlink",
        "rmdir",
        "create_module",
        "query_module",
    ];
    for (name, table) in AUDIT_RULES {
        // The same rules without these calls, as `auditctl` takes them on such a server.
        let lines: Vec<String> = table
            .iter()
            .map(|rule| match rule.split_once(" -S ") {
                Some((start, rest)) if start.ends_with("b64") => {
                    let (calls, fields) = rest.split_once(' ').unwrap_or((rest, ""));
                    let calls: Vec<&str> = calls
                        .split(',')
                        .filter(|call| !absent.contains(call))
                        .collect();
                    let line = format!("{start} -S {} {fields}", calls.join(","));
                    line.trim_end().to_string()
                }
                _ => rule.to_string(),
            })
            .collect();
        let got = persisted(name, Arch::Aarch64, &lines.join("\n"));
        assert_eq!(got.as_deref(), Ok("complete"), "{name}");
    }
    // `auditctl` ends the load at each of these on such a server, and on no other.
    for line in [
        "-a always,exit -F arch=b64 -S openat,open",
        "-a always,exit -F arch=b64 -F path=/etc/shadow -F perm=wa",
        "-a always,exit -S all -F path=/etc/shadow -F perm=wa",
    ] {
        assert_eq!(rules(line, Arch::Aarch64), Err(RULE_CALL), "{line}");
        assert_eq!(rules(line, Arch::X86_64).unwrap().len(), 1, "{line}");
    }
    // The program puts `-S all` into a listing itself.
    let listed = loaded(
        "-a always,exit -S all -F path=/a -F perm=wa -F uid=0",
        Arch::Aarch64,
    );
    assert_eq!(listed.unwrap().len(), 1);
}

/// The forms of the rule files of the distributions and of the hardening guides that no other test has.
#[test]
fn the_usual_forms_are_read() {
    for line in [
        "-w /var/log/audit/ -k audit-logs",
        "-w /var/log/audit/ -p wra -k auditlog",
        "-a always,exit -F arch=b64 -C euid!=uid -F auid!=unset -S execve -k user_emulation",
        "-a always,exit -F dir=/home -F uid=0 -F auid>=1000 -F auid!=unset -C auid!=obj_uid -F key=power-abuse",
        "-a always,exit -F arch=b32 -S openat,open_by_handle_at -F a2&01003 -F path=/etc/passwd -F auid>=1000 -F auid!=unset -F key=user-modify",
        "-a always,exit -F arch=b32 -F perm=x -F path=/usr/bin/dnf-3 -F key=software-installer",
        "-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -F key=10.2.5.b-privs",
        "-a always,exit -F arch=b64 -S clone -F a0&0x7C020000 -F key=container-create",
        "-a always,exit -S all -F exit=-EINVAL -F key=einval-retcode",
        "-a always,exit -F arch=b64 -S openat -F exit=-EIO -F success=0 -k access",
        "-a never,exit -F arch=b64 -S adjtimex -F auid=unset -F uid=101 -F subj_type=chronyd_t",
        "-a never,exit -F arch=b64 -S all -F exe=/usr/bin/vmtoolsd",
        "-a never,filesystem -F fstype=debugfs",
        "-a always,exclude -F msgtype=CRYPTO_KEY_USER",
    ] {
        assert_eq!(rules(line, Arch::X86_64).map(|r| r.len()), Ok(1), "{line}");
    }
}

/// Neither fact takes the line, alone and behind a rule.
fn refused(line: &str, reason: ParseError) {
    assert_eq!(rules(line, Arch::X86_64), Err(reason), "{line:?}");
    let listing = format!("-w /etc/sudoers -p wa\n{line}\n");
    assert_eq!(loaded(&listing, Arch::X86_64), Err(reason), "{line:?}");
}

#[test]
fn a_line_that_is_no_rule_is_refused() {
    let long = |n: usize| format!("#{}", "x".repeat(n - 1));
    let key = format!("-w /a -k {}", "k".repeat(129));
    let path = format!("-w /{}", "a".repeat(255));
    for line in [
        // Lines that act on the rules or the audit system, and settings with something more.
        "-d always,exit -S mount",
        "-W /etc/sudoers -p wa",
        "-R /etc/audit/x",
        "-D -k x",
        "-D ",
        " -D",
        "  -e 2",
        " ",
        " # text",
        "-e 0",
        "-r 1",
        "-f 3",
        "-b 4294967296",
        "--backlog_wait_time 60001",
        "-b 8192 -e 2",
        "-e 1 -W /etc/sudoers -p wa",
        "-i -W /etc/sudoers -p wa",
        // Lists and actions.
        "-a always",
        "-a always,exit",
        "-a always,task",
        "-a always,io_uring -S openat",
        "-A always,exit -S all",
        "-a never,task -F uid=0",
        "-a never,user -F uid=0",
        "-a never,filesystem -F fstype=ext4",
        "-a always,exclude -F msgtype=PATH",
        // The order and the number of the options.
        "-S all -a always,exit",
        "-a always,exit -S all -F arch=b64",
        "-a always,exit -k x -S all",
        "-a always,exit -S all -k x -k y",
        "-a always,exit -F auid=0 -k x",
        "-a always,exit -S all -F uid=0 -F uid=1",
        "-a always,exit -F path=/a -F dir=/b",
        "-a always,exit -S all -C uid!=euid -C euid!=uid",
        "-a always,exit -S all -p wa",
        "-a always,exit -S all -F perm=wa",
        "-w /etc/sudoers -k x -p wa",
        "-p wa -w /etc/sudoers",
        "-w /etc/sudoers -F auid=0",
        // The values.
        "-a always,exit -S mount",
        "-a always,exit -F arch=b64 -S all,mount",
        "-a always,exit -F arch=x86_64 -S mount",
        "-a always,exit -F arch!=b64 -S mount",
        "-a always,exit -S all -F",
        "-a always,exit -S all -F auid",
        "-a always,exit -S all -F auid>=",
        "-a always,exit -S all -F auid>=0x1",
        "-a always,exit -S all -F auid>=4294967295",
        "-a always,exit -S all -F AUID=0",
        "-a always,exit -S all -F uid=chrony",
        "-a always,exit -S all -F =1",
        "-a always,exit -S all -F foo=1",
        "-a always,exit -S all -F a0=08",
        "-a always,exit -S all -F exit=-13",
        "-a always,exit -S all -C uid!=gid",
        "-a always,exit -F path=/a -F perm=z",
        "-a always,exit -F path=/a/",
        "-w",
        "-w etc/sudoers -p wa",
        "-w / -p wa",
        "-w /etc//sudoers -p wa",
        "-w /etc/./sudoers -p wa",
        "-w /etc/../sudoers -p wa",
        "-w /etc/sudoer* -p wa",
        "-w /etc/sudoers -p",
        "-w /etc/sudoers -p wwa",
        "-w /etc/sudoers -k",
        "-w /etc/sudoers -k -pr",
        "-w /etc/sudoers -k a,b",
        &key,
        &path,
        "No rules",
        "text",
    ] {
        refused(line, RULE_FORM);
    }
    // `auditctl` splits a line only at a space, and joins two words at a backslash.
    for line in [
        "-w /etc/sudoers\t -p wa",
        "-w /etc/sudoers\r",
        "\t",
        "# text\r",
        "-w /etc/sudoers -p wa -k a\\ -k -pr",
        "-w \"/etc/sudoers\" -p wa",
        "-w '/etc/sudoers' -p wa",
    ] {
        refused(line, RULE_TEXT);
    }
    // It ends the load at a name that it does not know.
    for calls in ["ALL", "MOUNT", "0xa5", "21", "open,", "nosuch", "stime"] {
        refused(&format!("-a never,exit -F arch=b64 -S {calls}"), RULE_CALL);
    }
    // It takes what follows this length for the next line.
    assert_eq!(rules(&long(6142), Arch::X86_64), Ok(Vec::new()));
    refused(
        &long(6143),
        ParseError("a line of the audit rules is too long"),
    );
    for line in [
        "-a always,exit -F dir=/etc/sudoers -F perm=wa",
        "-a always,exit -F dir=/bin/su -F perm=x",
        "-a always,exit -F path=/etc/sudoers.d -F perm=wa",
    ] {
        let reason = "an audit rule has dir for a file or path for a folder";
        refused(line, ParseError(reason));
    }
    // `auditctl` 4 adds the calls of `perm` to those of a rule: this one hides `open` too. In a listing
    // the calls are already there.
    let hides = "-a never,exit -F arch=b64 -S mount -F path=/etc/shadow -F perm=r";
    assert_eq!(rules(hides, Arch::X86_64), Err(RULE_FORM));
    assert_eq!(loaded(hides, Arch::X86_64).map(|r| r.len()), Ok(1));
    // A listing has a blank of a path as it is: these are files with a blank in the name.
    for line in [
        "-w /etc/sudoers  -p wa",
        "-a always,exit -S all -F path=/etc/sudoers -F perm=wa",
        "-a always,exit -S all -F path=/etc/sudoers -F key=x",
    ] {
        assert_eq!(loaded(line, Arch::X86_64), Err(RULE_FORM), "{line}");
    }
    // The kernel compares the names of one user or value, not their texts.
    for (first, second) in [
        ("-w /a -p wa -k x", "-w /a/ -p aw -k x"),
        (
            "-a always,exit -S all -F a0=0x3 -k x",
            "-a exit,always -F a0=3 -S all -F key=x",
        ),
        (
            "-a always,exit -S all -F uid=0",
            "-a always,exit -S all -F uid=root",
        ),
    ] {
        let twice = Err(ParseError("an audit rule is there twice"));
        assert_eq!(rules(&format!("{first}\n{second}"), Arch::X86_64), twice);
    }
    assert_eq!(
        loaded("\n", Arch::X86_64),
        Err(ParseError("auditctl -l printed nothing"))
    );
    assert_eq!(
        persisted("later", Arch::X86_64, ""),
        Err(ParseError("the audit ruleset is not known"))
    );
}

#[test]
fn the_status() {
    for distribution in ["debian-13", "ubuntu-24.04"] {
        let text = fixture("audit_rules", &format!("{distribution}.auditctl-s"));
        assert_eq!(
            audit_status(&text).as_deref(),
            Ok("1 1 8192"),
            "{distribution}"
        );
    }
    let good = "enabled 2\nfailure 0\nbacklog_limit 64\n";
    assert_eq!(audit_status(good).as_deref(), Ok("2 0 64"));
    for text in [
        String::new(),
        good.replace("enabled 2\n", ""),
        good.replace("failure 0\n", ""),
        good.replace("backlog_limit 64\n", ""),
        format!("{good}enabled 1\n"),
        good.replace("enabled 2", "enabled yes"),
        good.replace("enabled 2", "enabled"),
        good.replace("enabled 2", "enabled "),
        good.replace("enabled 2", "enabled 2 locked"),
        good.replace("failure 0", "failure -1"),
    ] {
        assert_eq!(
            audit_status(&text),
            Err(ParseError("auditctl -s printed an unexpected form")),
            "{text:?}"
        );
    }
}

#[test]
fn no_secret_in_any_output() {
    each_file_has_a_secret("audit_rules");
    for file in fixture_names("audit_rules", "") {
        let text = fixture("audit_rules", &file);
        // A line with the secret where the reader refuses it.
        for text in [text.clone(), format!("{text}-w {TOKEN}\n")] {
            value_or_error(Fact::AuditStatus, audit_status(&text));
            for name in AUDIT_RULESETS {
                let listed =
                    loaded(&text, Arch::X86_64).and_then(|r| ruleset(name, Arch::X86_64, &r));
                value_or_error(Fact::AuditRuleset, listed);
                value_or_error(
                    Fact::AuditRulesetPersisted,
                    persisted(name, Arch::Aarch64, &text),
                );
            }
        }
    }
    for text in cuts(&fixture("audit_rules", "debian-13.auditctl-s")) {
        value_or_error(Fact::AuditStatus, audit_status(&text));
    }
}
