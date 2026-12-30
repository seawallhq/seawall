//! Every reader of `crates/protocol/src/parse/` on generated input. CONTRIBUTING.md, "Add a
//! reader", says how to add one and how to run more inputs.
//!
//! The first part edits the fixtures: no input may panic, take too long, hold too much memory or
//! give two results. The second part builds inputs
//! whose right answer is known, because a reader that skips a line it cannot read hides a finding.
//! For `login_shell`, that part is `login_shell_generated.rs`, where the right answer is that of bash.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use generated_input::proptest::collection::vec;
use generated_input::proptest::option;
use generated_input::proptest::prelude::*;
use generated_input::proptest::sample::{Index, select};
use generated_input::{Limits, check, child, edited, read, read_within, seeds};
use protocol::facts::Fact;
use protocol::parse::apt_sources::{Format, apt_sources, apt_sources_unsigned};
use protocol::parse::config::{MAX_INCLUDE_DEPTH, Texts, value};
use protocol::parse::nft::{Firewall, firewall};
use protocol::parse::nft_clear::is_clear;
use protocol::parse::nft_input::{RuledPorts, UNSURE, firewall_input, seawall_tables};
use protocol::parse::ss::{Listening, Owner, Socket, listening, sockets};
use protocol::parse::{
    ParseError, apparmor, approvers, apt_config, apt_lists, audit_rules, banner, cgroup, cmdline,
    dpkg_info, dpkg_status, findmnt, fstab, grub, limits, login_shell, modprobe_d, mountinfo,
    nsswitch, os_release, pam, passwd_shadow, shell_settings, sshd, sudoers, sysctl_d, systemd_cat,
    systemd_show, timedatectl,
};
use protocol::sums::Arch;
use protocol::tables::{
    APT_KEYS, AUDIT_RULES, AUDIT_RULESETS, BANNERS, CMDLINE_PARAMS, CONFIG_FILES, CONFIG_KEYS,
    MOUNT_POINTS, PAM_ARGUMENTS, config_file,
};

/// The inputs of each property. Not below 256, so that a rare form still comes up.
const CASES: u32 = 256;

/// The most rules or lines around the one that a property is about. More make a run slower and
/// find nothing new, because the readers look at one rule at a time.
const NOISE: usize = 6;

/// The most jumps in front of a rule. The deepest walk of the reader is longer.
const JUMPS: usize = 5;

/// The most built lines of a file.
const LINES: usize = 8;

const SECRET: &str = "Zq7-secret";

/// The texts of a fixture folder whose names pass.
fn texts(folder: &str, wanted: impl Fn(&str) -> bool) -> Vec<String> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(folder);
    let files = seeds(&folder).into_iter();
    let texts: Vec<String> = files.filter(|(n, _)| wanted(n)).map(|(_, t)| t).collect();
    assert!(!texts.is_empty(), "{}: no text", folder.display());
    texts
}

fn all(_: &str) -> bool {
    true
}

/// Reads the value of a fact, whose form must be that of the fact. The tool refuses a value of
/// another form as a failed read, so an edited text that puts such a word into the output of a
/// program goes to [`read`] instead: the reader hands it on.
fn fact(
    fact: Fact,
    input: &str,
    call: impl Fn() -> Result<String, ParseError>,
) -> Result<String, ParseError> {
    let value = read(fact.name(), input, call);
    if let Ok(value) = &value {
        assert!(fact.can_print(value), "{}: {value:?}", fact.name());
    }
    value
}

/// Puts the letters of a word in upper and lower case, one bit for each.
fn mixed_case(word: &str, bits: u64) -> String {
    let case = |(i, c): (usize, char)| match bits >> (i % 64) & 1 {
        0 => c.to_ascii_lowercase(),
        _ => c.to_ascii_uppercase(),
    };
    word.chars().enumerate().map(case).collect()
}

/// Some of these lines, in any order.
fn some_of(lines: &'static [&'static str]) -> impl Strategy<Value = Vec<String>> {
    vec(select(lines).prop_map(str::to_string), 0..=NOISE)
}

/// The bytes of an edited text, with some of them replaced, because a path or a rule can hold bytes
/// that are no UTF-8.
fn edited_bytes(texts: Vec<String>) -> impl Strategy<Value = Vec<u8>> {
    let bytes = vec((any::<Index>(), 0x80..=u8::MAX), 0..=NOISE);
    (edited(texts), bytes).prop_map(|(text, bytes)| {
        let mut text = text.into_bytes();
        for (at, byte) in bytes {
            if !text.is_empty() {
                *at.get_mut(&mut text) = byte;
            }
        }
        text
    })
}

// --- Edited fixtures --------------------------------------------------------------------------

/// Edits do not make a ruleset that takes much work. [`nft_a_slow_text_has_a_limit`] has those.
#[test]
fn edited_nft() {
    let texts = texts("nft", all);
    let tables = BTreeSet::from(["seawall-p1".to_string()]);
    check(CASES, edited(texts), |text| {
        for port in [22, 8080] {
            let _ = read("firewall", &text, || firewall(&text, port, true, true));
        }
        let _ = fact(Fact::FirewallInput, &text, || firewall_input(&text));
        let _ = fact(Fact::SeawallTables, &text, || {
            seawall_tables(&text, &tables)
        });
        let _ = read("RuledPorts", &text, || RuledPorts::read(&text));
        Ok(())
    });
    let text = &self::texts("nft", |name| name == "restrict-port.nft")[0];
    check(CASES, edited(self::texts("nft_json", all)), |json| {
        let _ = read("is_clear", &json, || is_clear(text, json.as_bytes()));
        Ok(())
    });
}

#[test]
fn edited_ss() {
    check(CASES, edited(texts("ss", all)), |text| {
        let _ = read("listening", &text, || listening(&text, 22));
        let _ = read("sockets", &text, || sockets(&text));
        Ok(())
    });
}

#[test]
fn edited_sshd() {
    let config = texts("sshd", |name| !name.ends_with("sshd-T"));
    check(
        CASES,
        (edited(config.clone()), edited(config)),
        |(main, included)| {
            let input = format!("{main}\n--- included\n{included}");
            let expand = |_: &str| Ok(vec![included.clone()]);
            let _ = read("match_flags", &input, || sshd::match_flags(&main, expand));
            let _ = fact(Fact::SshdMatchKeywords, &input, || {
                sshd::match_keywords(&main, expand)
            });
            Ok(())
        },
    );
    let effective = texts("sshd", |name| name.ends_with("sshd-T"));
    check(CASES, edited_bytes(effective.clone()), |text| {
        let input = String::from_utf8_lossy(&text);
        let _ = read("host_keys", &input, || sshd::host_keys(&text));
        Ok(())
    });
    check(CASES, edited(effective), |text| {
        let _ = read("effective", &text, || sshd::effective(&text));
        for keyword in ["permitrootlogin", "port", "setenv", "allowusers"] {
            let _ = read("sshd_option", &text, || sshd::option(&text, keyword));
        }
        Ok(())
    });
}

#[test]
fn edited_sudoers() {
    let outputs = texts("sudoers", |name| {
        name.contains("cvtsudoers") || name.ends_with("seawall")
    });
    let own = [("seawall".to_string(), b"guest ALL = /bin/a\n".to_vec())];
    check(CASES, edited_bytes(outputs), |text| {
        let input = String::from_utf8_lossy(&text);
        let _ = fact(Fact::SudoDefaults, &input, || sudoers::defaults(&text));
        let _ = fact(Fact::SudoRules, &input, || {
            sudoers::rules(&text[..], &text[..], &own)
        });
        Ok(())
    });
    let includes = [
        "@include /etc/sudoers.d/a.b\n",
        "#includedir\t/etc/sudoers.d",
        "  @includedir /etc/sudoers.d  \n",
        "@include \"/etc/sudoers.d/a\"",
    ];
    let includes = includes.map(str::to_string).to_vec();
    check(CASES, edited_bytes(includes), |line| {
        let input = String::from_utf8_lossy(&line);
        let include = read("include", &input, || sudoers::include(&line, false));
        // A line that is taken for another one loses the rules of its file in silence.
        if line.trim_ascii_start().starts_with(b"@include") {
            assert!(!matches!(include, Ok(None)), "{input}");
        }
        Ok(())
    });
}

#[test]
fn edited_pam() {
    let services = texts("pam", all);
    check(
        CASES,
        (edited(services.clone()), edited(services)),
        |(main, included)| {
            let input = format!("{main}\n--- included\n{included}");
            let _ = fact(Fact::PamStack, &input, || {
                pam::stack("main", |name, _| {
                    Ok(Some(if name == "main" { &main } else { &included }.clone()))
                })
            });
            Ok(())
        },
    );
}

#[test]
fn edited_limits() {
    check(CASES, edited(texts("limits", all)), |text| {
        for item in ["core", "maxlogins", "nice"] {
            let _ = fact(Fact::Limits, &text, || limits::hard_limit(item, &[&text]));
        }
        Ok(())
    });
}

/// What the file reader gives in place of a password.
const PASSWORD_KINDS: [&str; 10] = [
    "",
    "!",
    "yescrypt",
    "gost-yescrypt",
    "sha512",
    "sha256",
    "bcrypt",
    "md5",
    "des",
    "unknown",
];

#[test]
fn edited_accounts() {
    let of = |suffix: &'static str| edited(texts("passwd_shadow", move |n| n.ends_with(suffix)));
    check(
        CASES,
        (of(".passwd"), of(".shadow"), of(".group")),
        |(p, s, g)| {
            let input = format!("{p}\n--- shadow\n{s}\n--- group\n{g}");
            let accounts = read("passwd", &input, || passwd_shadow::passwd(&p));
            let shadow = read("shadow", &input, || passwd_shadow::shadow(&s));
            let kinds = read("without_hashes", &input, || {
                passwd_shadow::without_hashes(&s)
            });
            for name in ["root", "guest"] {
                let of = |text: &str| {
                    read("account_shadow", &input, || {
                        passwd_shadow::account_shadow(text, name)
                    })
                };
                if let Ok(kinds) = &kinds {
                    assert_eq!(of(kinds), of(&s), "{name}: {input}");
                }
            }
            for line in kinds.iter().flat_map(|text| text.lines()) {
                let kind = line.split(':').nth(1).unwrap();
                assert!(PASSWORD_KINDS.contains(&kind), "{line}: {input}");
            }
            let groups = read("group", &input, || passwd_shadow::group(&g));
            if let Ok(groups) = &groups {
                let _ = fact(Fact::Groups, &input, || passwd_shadow::groups_value(groups));
            }
            if let (Ok(accounts), Ok(shadow), Ok(groups)) = (&accounts, &shadow, &groups) {
                let context = passwd_shadow::AccountContext {
                    shadow,
                    groups,
                    uid_min: 1000,
                    today: 20_000,
                };
                let _ = fact(Fact::Accounts, &input, || {
                    passwd_shadow::accounts_value(accounts, &context, |_| Ok(None))
                });
            }
            Ok(())
        },
    );
    let states = texts("passwd_shadow", |n| {
        n.contains("passwd-S") || n.contains("shadow.")
    });
    check(CASES, edited(states), |text| {
        for name in ["root", "guest"] {
            let _ = read("status_letter", &text, || {
                passwd_shadow::status_letter(&text, name)
            });
            let _ = read("expiry", &text, || passwd_shadow::expiry(&text, name));
        }
        Ok(())
    });
}

#[test]
fn edited_shell_settings() {
    check(CASES, edited(texts("shell_settings", all)), |text| {
        let ok = |value: String| Ok(value);
        let _ = fact(Fact::Shells, &text, || ok(shell_settings::shells(&text)));
        let _ = read("uid_min", &text, || shell_settings::uid_min(&text));
        let _ = read("root_folders", &text, || {
            shell_settings::root_folders(&text, &text)
        });
        let paths = [
            "/etc/profile",
            "/etc/bash.bashrc",
            "/etc/profile.d/a.sh",
            "/root/.profile",
            "/root/.bashrc",
        ];
        let files = BTreeMap::from(paths.map(|path| (path.to_string(), text.clone())));
        let settings = read("shell_settings", &text, || {
            login_shell::shell_settings(&mut files.clone())
        });
        if let Ok(value) = settings {
            assert!(Fact::ShellSettings.can_print(&value), "{value:?}");
        }
        Ok(())
    });
}

/// Each file goes to the readers of every syntax, so each syntax gets text that is not its own.
#[test]
fn edited_config() {
    check(CASES, edited(texts("config", all)), |text| {
        for file in &CONFIG_FILES {
            let keys = CONFIG_KEYS.iter().filter(|(id, _)| *id == file.id);
            for (_, key) in keys {
                let texts = Texts {
                    main: Some(text.clone()),
                    drop_ins: vec![text.clone()],
                    aide_version: None,
                };
                let _ = read("config_value", &text, || {
                    value(file, key, &texts, &mut |_| Ok(Vec::new()))
                });
            }
        }
        Ok(())
    });
}

#[test]
fn edited_package_status() {
    let status = texts("dpkg_status", |name| name.ends_with(".status"));
    let journal = texts("dpkg_status", |name| name.contains(".updates."));
    check(
        CASES,
        (edited(status), edited(journal)),
        |(status, entry)| {
            let input = format!("{status}\n--- journal\n{entry}");
            let journal = [entry];
            let _ = fact(Fact::PackageVersions, &input, || {
                dpkg_status::package_versions(&status, &journal)
            });
            Ok(())
        },
    );
}

/// The value of `package_origins` for these installed packages and one list, in pieces of this size.
fn package_origins(installed: &str, list: &str, piece: usize) -> Result<String, ParseError> {
    let mut origins = apt_lists::Origins::new(installed);
    list.as_bytes()
        .chunks(piece)
        .for_each(|piece| origins.read(piece));
    origins.end_of_list();
    Ok(origins.value())
}

/// An edited list never has a package that no list has.
#[test]
fn edited_apt_lists() {
    let lists = texts("apt_lists", |name| name.ends_with(".Packages"));
    let installed = "tzdata all 0-none tzdata 0-none installed\n\
                     zz-none all 2026f-0+deb13u1 zz-none 1 installed";
    let want = "tzdata all 0-none other\nzz-none all 2026f-0+deb13u1 other";
    check(CASES, (edited(lists), 1..300_usize), |(list, piece)| {
        let got = fact(Fact::PackageOrigins, &list, || {
            package_origins(installed, &list, piece)
        });
        prop_assert_eq!(got.as_deref(), Ok(want), "{}", list);
        Ok(())
    });
    let releases = texts("apt_lists", |name| name.ends_with(".InRelease"));
    check(CASES, edited(releases), |text| {
        let _ = read("is_of_release", &text, || {
            apt_lists::is_of_release(&text, "trixie")
        });
        Ok(())
    });
}

/// Each file goes to the reader in both forms.
#[test]
fn edited_apt_sources() {
    check(CASES, edited(texts("apt_sources", all)), |text| {
        for format in [Format::OneLine, Format::Deb822] {
            let files = [(format, text.clone())];
            let _ = fact(Fact::AptSources, &text, || apt_sources(&files));
            let _ = fact(Fact::AptSourcesUnsigned, &text, || {
                apt_sources_unsigned(&files)
            });
        }
        Ok(())
    });
}

#[test]
fn edited_sysctl_d() {
    check(CASES, edited(texts("sysctl_d", all)), |text| {
        for key in ["net.ipv4.conf.all.rp_filter", "kernel.sysrq"] {
            // A value can hold a control character, which the form of the fact refuses.
            let _ = read("persisted", &text, || sysctl_d::persisted(key, &[&text]));
        }
        let _ = read("one_line", &text, || sysctl_d::one_line(&text));
        Ok(())
    });
}

#[test]
fn edited_cmdline() {
    check(CASES, edited(texts("cmdline", all)), |text| {
        for name in CMDLINE_PARAMS.iter().chain(&["console", "root"]) {
            let _ = read("parameter", &text, || cmdline::parameter(name, &text));
        }
        Ok(())
    });
}

#[test]
fn edited_modprobe_d() {
    check(CASES, edited(texts("modprobe_d", all)), |text| {
        for name in ["sctp", "usb-storage"] {
            let _ = read("is_loaded", &text, || modprobe_d::is_loaded(name, &text));
            let _ = read("state", &text, || modprobe_d::state(name, &text));
        }
        Ok(())
    });
}

#[test]
fn edited_grub() {
    let mut files = texts("grub", all);
    files.push("GRUB2_PASSWORD=grub.pbkdf2.x\n".to_string());
    check(CASES, edited(files), |text| {
        let _ = read("password", &text, || grub::password(&text, false));
        let _ = read("uses_user_cfg", &text, || grub::uses_user_cfg(&text));
        let _ = read("user_password", &text, || grub::user_password(&text));
        Ok(())
    });
}

#[test]
fn edited_banner() {
    check(CASES, edited(texts("banner", all)), |text| {
        for (id, _) in BANNERS {
            let _ = read("os_info", &text, || banner::os_info(id, &text));
        }
        Ok(())
    });
}

#[test]
fn edited_apparmor() {
    check(CASES, edited(texts("apparmor", all)), |text| {
        // A number can be larger than the form of the fact takes.
        let _ = read("counts", &text, || apparmor::counts(&text));
        Ok(())
    });
}

#[test]
fn edited_apt_config() {
    check(CASES, edited(texts("apt_config", all)), |text| {
        for (key, kind) in APT_KEYS {
            let _ = read("setting", &text, || apt_config::setting(key, kind, &text));
        }
        Ok(())
    });
}

#[test]
fn edited_audit_rules() {
    check(CASES, edited(texts("audit_rules", all)), |text| {
        let _ = read("audit_status", &text, || audit_rules::audit_status(&text));
        for name in AUDIT_RULESETS {
            let _ = fact(Fact::AuditRuleset, &text, || {
                audit_rules::ruleset(
                    name,
                    Arch::X86_64,
                    &audit_rules::loaded(&text, Arch::X86_64)?,
                )
            });
            let _ = fact(Fact::AuditRulesetPersisted, &text, || {
                audit_rules::ruleset(
                    name,
                    Arch::Aarch64,
                    &audit_rules::rules(&text, Arch::Aarch64)?,
                )
            });
        }
        Ok(())
    });
}

#[test]
fn edited_mounts() {
    check(CASES, edited(texts("findmnt", all)), |text| {
        for (_, path) in MOUNT_POINTS {
            let _ = fact(Fact::Mount, &text, || findmnt::mount(&text, path));
        }
        Ok(())
    });
    check(CASES, edited(texts("systemd_cat", all)), |text| {
        let _ = fact(Fact::MountPersisted, &text, || {
            systemd_cat::mount_options(&text)
        });
        Ok(())
    });
    check(CASES, edited(texts("fstab", all)), |text| {
        let _ = fact(Fact::MountPersisted, &text, || fstab::dev_shm(&text));
        Ok(())
    });
}

#[test]
fn edited_small_outputs() {
    check(CASES, edited(texts("timedatectl", all)), |text| {
        let _ = fact(Fact::TimeSync, &text, || timedatectl::time_sync(&text));
        Ok(())
    });
    check(CASES, edited(texts("systemd_show", all)), |text| {
        let _ = read("mounts_at_boot", &text, || {
            systemd_show::mounts_at_boot(&text)
        });
        let _ = read("unit", &text, || systemd_show::unit(&text));
        let _ = read("active_units", &text, || systemd_show::active_units(&text));
        Ok(())
    });
    check(
        CASES,
        edited(texts("dpkg_status", |n| n.contains(".dpkg."))),
        |text| {
            let _ = read("package_version", &text, || {
                dpkg_status::package_version(&text).map(|v| v.value().to_string())
            });
            Ok(())
        },
    );
    check(CASES, edited(texts("os_release", all)), |text| {
        let _ = fact(Fact::OsRelease, &text, || {
            os_release::parse(&text).map(|v| v.value())
        });
        let _ = read("id", &text, || os_release::id(&text));
        Ok(())
    });
    check(CASES, edited(texts("approvers", all)), |text| {
        if let Ok(keys) = read("approvers", &text, || approvers::parse(text.as_bytes())) {
            assert!(Fact::ApproverKeys.can_print(&approvers::approver_keys_value(&keys)));
        }
        Ok(())
    });
    let paths = [
        "/system.slice/ssh.service",
        "/user.slice/user-0.slice/session-1.scope",
    ];
    check(CASES, edited(paths.map(str::to_string).to_vec()), |text| {
        if let Some(unit) = read("cgroup", &text, || cgroup::unit(&text)) {
            assert!(cgroup::valid_unit(unit) && text.contains(unit), "{unit:?}");
        }
        Ok(())
    });
}

/// The readers of `scan`, which take the bytes of a file as they are.
#[test]
fn edited_scan_files() {
    let sum = "0123456789abcdef0123456789abcdef";
    let texts = vec![
        "22 1 8:2 / / rw shared:1 - ext4 /dev/sda2 rw\n30 22 0:27 /a /b\\040c rw - tmpfs tmpfs rw\n"
            .to_string(),
        "/.\n/usr\n/usr/bin/su\n".to_string(),
        format!("{sum}  usr/bin/su\n{sum}  usr/share/a b\n"),
        "/bin/sh\n/bin/sh.distrib\ndash\n/a\n/a.distrib\n:\n".to_string(),
        "??5?????? c /etc/a\n??5??????   /usr/bin/su\nmissing     /b\n".to_string(),
        "passwd: files systemd [!SUCCESS=return] ldap\ngroup: files\n".to_string(),
    ];
    check(CASES, edited(texts), |text| {
        let bytes = text.as_bytes();
        let _ = read("mounts", &text, || mountinfo::mounts(bytes));
        let _ = read("list_paths", &text, || dpkg_info::list_paths(bytes));
        let _ = read("summed_paths", &text, || dpkg_info::summed_paths(bytes));
        let _ = read("diversions", &text, || dpkg_info::diversions(bytes));
        let _ = read("verified", &text, || dpkg_info::verified(bytes));
        let _ = read("sources", &text, || nsswitch::sources(&text, "passwd"));
        Ok(())
    });
}

// --- nft --------------------------------------------------------------------------------------

/// Rules that let no new connection to port 22 in, and drop none.
const OTHER_RULES: &[&str] = &[
    "ct state established,related accept",
    "ct state vmap { established : accept, related : accept }",
    "iifname \"lo\" accept",
    "tcp dport 443 accept",
    "tcp dport { 80, 8000-8100 } counter packets 5 bytes 6 accept",
    "udp dport 53 drop",
    "meta l4proto icmp accept",
    "ip saddr 192.0.2.7 tcp dport 22 accept",
    "counter packets 1 bytes 2",
    "log prefix \"accept drop }\"",
    "tcp dport 22 ct state established accept comment \"drop, jump x\"",
];

/// Matches that let a new connection from any source to port 22 through, or that a reader cannot
/// know, and statements whose values are no matches.
const OPEN_MATCHES: &[&str] = &[
    "",
    "tcp dport 22",
    "tcp dport { 22, 80 }",
    "tcp dport { 20-30 }",
    "tcp dport 1-65535",
    "tcp dport != 443",
    "tcp dport @ports",
    "tcp dport & 1 == 0",
    "meta l4proto tcp",
    "meta l4proto { tcp, udp }",
    "ct state new",
    "ct state new tcp dport 22",
    "ct protocol tcp",
    "ct label drop",
    "ct mark 0x00000001",
    "ct reply ip saddr 10.0.0.1",
    "ct mark set (ct mark | meta mark) & 0xff",
    "meta mark set jhash ip saddr . meta l4proto mod 4 seed 0x5 offset 3",
    "ip saddr != 192.0.2.9",
    "ip saddr { 0.0.0.0/0 }",
    "ip saddr { 0.0.0.0-255.255.255.255 } tcp dport 22",
    "tcp dport . ip saddr { 22 . 0.0.0.0/0 }",
    "xt match \"conntrack\"",
    "limit rate 5/second burst 5 packets",
    "sctp chunk data missing",
    "sctp chunk data != exists",
    "tcp option maxseg missing",
    "zzz 0x5",
    "zzz { 1, 2 } yyy",
];

const VERDICTS: &[&str] = &[
    "accept",
    "counter packets 7 bytes 8 accept",
    "accept comment \"drop\"",
    "log prefix \"x\" accept",
    "queue to 0",
    "queue flags bypass to 0",
    "queue flags bypass to jhash ip saddr . ip protocol mod 4",
    "queue flags bypass to jhash ip6 saddr . udp dport mod 4",
    "counter packets 7 bytes 8 xt target \"NFQUEUE\"",
];

/// A ruleset whose input chain leads through jumps to the rules, among others.
#[derive(Debug, Clone)]
struct Rules {
    /// For each rule, the kinds of its jumps, from the input chain on: `goto` when set.
    rules: Vec<(Vec<bool>, String)>,
    before: Vec<String>,
    after: Vec<String>,
    /// The rules of an input chain of the type `nat`, which stands before the other one when set.
    nat: Option<(bool, Vec<String>)>,
}

impl Rules {
    fn text(&self) -> String {
        let mut input = self.before.clone();
        let mut chains = String::new();
        for (i, (jumps, rule)) in self.rules.iter().enumerate() {
            let mut line = rule.clone();
            for (j, goto) in jumps.iter().enumerate() {
                chains += &chain(&format!("c{i}-{j}"), "", &[line]);
                let verb = if *goto { "goto" } else { "jump" };
                line = format!("{verb} c{i}-{j}");
            }
            input.push(line);
        }
        input.extend(self.after.iter().cloned());
        let input = chain("input", BASE, &input);
        let nat = |first: bool| match &self.nat {
            Some((before, rules)) if *before == first => chain("translate", NAT_BASE, rules),
            _ => String::new(),
        };
        format!(
            "table inet filter {{\n{}{input}{}{chains}}}\n",
            nat(true),
            nat(false)
        )
    }
}

/// The first line of an input chain.
const BASE: &str = "\t\ttype filter hook input priority filter; policy drop;\n";

/// The same for a chain that closes no port.
const NAT_BASE: &str = "\t\ttype nat hook input priority srcnat; policy drop;\n";

fn chain(name: &str, base: &str, rules: &[String]) -> String {
    let rules: String = rules
        .iter()
        .map(|r| format!("\t\t{}\n", r.trim()))
        .collect();
    format!("\tchain {name} {{\n{base}{rules}\t}}\n")
}

/// One rule behind some jumps, among others.
fn ruleset(rule: impl Strategy<Value = String>) -> impl Strategy<Value = Rules> {
    let jumps = vec(any::<bool>(), 0..=JUMPS);
    let others = || some_of(OTHER_RULES);
    let nat = option::of((any::<bool>(), others()));
    (jumps, rule, others(), others(), nat).prop_map(|(jumps, rule, before, after, nat)| Rules {
        rules: vec![(jumps, rule)],
        before,
        after,
        nat,
    })
}

fn open_rule() -> impl Strategy<Value = String> {
    (vec(select(OPEN_MATCHES), 0..3), select(VERDICTS))
        .prop_map(|(matches, verdict)| format!("{} {verdict}", matches.join(" ")))
}

fn port_22(text: &str) -> Result<Firewall, ParseError> {
    read("firewall", text, || firewall(text, 22, true, false))
}

#[test]
fn nft_an_open_rule_is_allowed() {
    check(CASES, ruleset(open_rule()), |rules| {
        let text = rules.text();
        prop_assert_eq!(port_22(&text), Ok(Firewall::Allowed), "{}", text);
        Ok(())
    });
}

#[test]
fn nft_a_rule_with_a_source_is_not_blocked() {
    let sources = &[
        "ip saddr 10.0.0.0/8",
        "ip saddr { 10.0.0.1, 192.0.2.0/24 }",
        "ip saddr @office",
        "ct original ip saddr 10.0.0.1",
        "ip saddr & 0.0.0.1 == 0.0.0.1",
        "ip saddr . tcp dport { 10.0.0.1 . 22 }",
    ][..];
    let rule = (select(sources), open_rule()).prop_map(|(s, rule)| format!("{s} {rule}"));
    check(CASES, ruleset(rule), |rules| {
        let text = rules.text();
        let got = port_22(&text);
        prop_assert!(!matches!(got, Ok(Firewall::Blocked)), "{}", text);
        Ok(())
    });
}

fn address(a: u32) -> String {
    a.to_be_bytes().map(|b| b.to_string()).join(".")
}

/// The whole address space in parts, spread over accepts, sets and jumps, is open. Without one
/// address it is not.
#[test]
fn nft_sources_that_hold_every_address_are_allowed() {
    let cuts = vec(1..u32::MAX, 0..6);
    let shapes = vec((vec(any::<bool>(), 0..=JUMPS), 1..4_usize), 7);
    let strategy = (cuts, shapes, any::<bool>(), any::<u32>());
    check(CASES, strategy, |(cuts, shapes, complete, hole)| {
        // The address before each cut ends a part, and so does the one before the hole.
        let mut starts: BTreeSet<u32> = cuts.into_iter().chain([0]).collect();
        if !complete {
            starts.extend([Some(hole), hole.checked_add(1)].into_iter().flatten());
        }
        let ends = starts.iter().skip(1).map(|next| next - 1).chain([u32::MAX]);
        let parts = starts.iter().zip(ends);
        let mut ranges: Vec<String> = parts
            .filter(|(first, _)| complete || **first != hole)
            .map(|(first, last)| format!("{}-{}", address(*first), address(last)))
            .collect();
        let mut rules = Vec::new();
        let last = shapes.len() - 1;
        for (i, (jumps, size)) in shapes.into_iter().enumerate() {
            // The last rule takes every part that is left.
            let size = if i == last { ranges.len() } else { size };
            let now: Vec<String> = ranges.drain(..size.min(ranges.len())).collect();
            if !now.is_empty() {
                let list = now.join(", ");
                rules.push((jumps, format!("tcp dport 22 ip saddr {{ {list} }} accept")));
            }
        }
        let text = Rules {
            rules,
            before: Vec::new(),
            after: Vec::new(),
            nat: None,
        }
        .text();
        let want = if complete {
            Firewall::Allowed
        } else {
            Firewall::Restricted
        };
        prop_assert_eq!(port_22(&text), Ok(want), "{}", text);
        Ok(())
    });
}

/// The values of a field of a concatenation, and whether a new TCP connection from outside to port 22
/// can have each.
type Values = &'static [(&'static str, bool)];

/// The fields beside the source. No reader knows the last three.
const FIELDS: &[(&str, Values)] = &[
    ("tcp dport", &[("22", true), ("20-30", true), ("80", false)]),
    ("th dport", &[("22", true), ("1-21", false)]),
    ("meta l4proto", &[("tcp", true), ("udp", false)]),
    ("iifname", &[("\"eth0\"", true), ("\"lo\"", false)]),
    ("ct state", &[("new", true), ("established", false)]),
    ("tcp dport & 65520", &[("16", true)]),
    ("ip daddr", &[("10.9.9.9", true)]),
    ("ether saddr", &[("00:00:5e:00:53:01", true)]),
];

/// Sources, each with a bit for each quarter of the addresses that it holds.
const SOURCES: &[(&str, u8)] = &[
    ("0.0.0.0/2", 0b0001),
    ("64.0.0.0/2", 0b0010),
    ("128.0.0.0/2", 0b0100),
    ("192.0.0.0-255.255.255.255", 0b1000),
    ("128.0.0.0/1", 0b1100),
    ("0.0.0.0/0", 0b1111),
];

/// The verdicts of an element, and whether each lets its packets in. The chain `ok` accepts and the
/// chain `no` drops. `None` goes on to the rest of the rule.
const GIVEN: &[(&str, Option<bool>)] = &[
    ("accept", Some(true)),
    ("jump ok", Some(true)),
    ("goto ok", Some(true)),
    ("drop", Some(false)),
    ("return", Some(false)),
    ("jump no", Some(false)),
    ("continue", None),
    ("continue", None),
];

/// The rest of the rule, and the quarters that it lets in. `None` when it accepts nothing.
const RESTS: &[(&str, Option<u8>)] = &[
    ("accept", Some(0b1111)),
    ("tcp dport 22 accept", Some(0b1111)),
    ("ip saddr 0.0.0.0/1 counter accept", Some(0b0011)),
    ("tcp dport 443 accept", None),
    ("drop", None),
];

/// A set or a verdict map, on the source and other fields in any order, lets in the sources of the
/// elements that the packet can meet, each by its own verdict.
#[test]
fn nft_a_map_or_set_lets_in_its_sources() {
    let others = vec((select(FIELDS), any::<Index>()), 0..4);
    let element = (select(SOURCES), vec(any::<Index>(), 4), select(GIVEN));
    let elements = vec(element, 1..5);
    let shape = (any::<Index>(), any::<bool>(), any::<bool>());
    let star = option::of(select(GIVEN));
    let strategy = (others, elements, star, select(RESTS), shape);
    check(
        CASES * 4,
        strategy,
        |(others, elements, star, (rest, rest_takes), (at, map, named))| {
            let place = at.index(others.len() + 1);
            let mut names: Vec<&str> = others.iter().map(|((name, _), _)| *name).collect();
            names.insert(place, "ip saddr");
            // The text of each element, the quarters that it lets in and its verdict.
            let mut list = Vec::new();
            for ((source, quarters), picks, given) in elements {
                let values = others.iter().zip(&picks);
                let values: Vec<_> = values.map(|(((_, v), _), pick)| *pick.get(v)).collect();
                let met = values.iter().all(|(_, met)| *met);
                let mut words: Vec<&str> = values.iter().map(|(value, _)| *value).collect();
                words.insert(place, source);
                list.push((words.join(" . "), if met { quarters } else { 0 }, given));
            }
            list.extend(star.map(|given| ("*".to_string(), 0b1111, given)));
            // An accept that no source reaches still counts as one.
            let (mut accepts, mut taken) = (false, 0);
            let mut goes_on = None;
            for (_, quarters, (_, lets_in)) in &list {
                match lets_in {
                    Some(true) if map => (accepts, taken) = (true, taken | quarters),
                    Some(false) if map => {}
                    _ => goes_on = Some(goes_on.unwrap_or(0) | quarters),
                }
            }
            if let (Some(quarters), Some(rest)) = (goes_on, rest_takes) {
                (accepts, taken) = (true, taken | (quarters & rest));
            }
            let want = match (accepts, taken) {
                (false, _) => Firewall::Blocked,
                (true, 0b1111) => Firewall::Allowed,
                _ => Firewall::Restricted,
            };
            let options = if named {
                " counter packets 0 bytes 0"
            } else {
                ""
            };
            let text = |(key, _, (given, _)): &(String, u8, (&str, _))| match map {
                true => format!("{key}{options} : {given}"),
                false => format!("{key}{options}"),
            };
            let list = list.iter().map(text).collect::<Vec<_>>().join(", ");
            let kind = if map { "map" } else { "set" };
            let block = format!("\t{kind} s {{\n\t\ttype x\n\t\telements = {{ {list} }}\n\t}}\n");
            let value = if named {
                "@s".to_string()
            } else {
                format!("{{ {list} }}")
            };
            let vmap = if map { "vmap " } else { "" };
            let rule = format!("{} {vmap}{value} {rest}", names.join(" . "));
            let chains = ["ok", "no"].map(|name| {
                let verdict = if name == "ok" { "accept" } else { "drop" };
                chain(name, "", &[verdict.to_string()])
            });
            let text = input_table(&[rule], &(block + &chains.concat()));
            prop_assert_eq!(port_22(&text), Ok(want), "{}", text);
            Ok(())
        },
    );
}

/// A concatenation can have many fields and many elements. One with more than 16 fields can take every
/// source.
#[test]
fn nft_a_long_concatenation_takes_little_memory() {
    let names = "ip saddr . x ".repeat(4000);
    let elements = "10.0.0.1, ".repeat(4000);
    let text = format!(
        "table inet t {{\n\tchain i {{\n\t\ttype filter hook input priority 0; policy drop;\n\t\t{names}{{ {elements}10.0.0.2 }} accept\n\t}}\n}}\n"
    );
    let limits = Limits {
        memory: 64 << 20,
        ..Limits::default()
    };
    let got = read_within(limits, "firewall", &text, || {
        firewall(&text, 22, true, false)
    });
    assert_eq!(got, Ok(Firewall::Allowed));
}

/// A rule for every packet, also behind matches that the reader does not know, opens the policy.
#[test]
fn firewall_input_an_open_rule_opens_the_policy() {
    let matches = &[
        "",
        "ct original bytes > 5",
        "ct protocol tcp",
        "ct reply ip saddr 10.0.0.1",
        "ct label drop",
        "meta l4proto tcp",
        "ct state new",
        "ip saddr != 192.0.2.9",
        "ip saddr { 0.0.0.0/1, 128.0.0.0/1 }",
        "tcp dport 1-65535",
        "tcp dport != 22",
        "zzz 0x5",
        "xt match \"conntrack\"",
        "iifname \"eth0\"",
        "sctp chunk data missing",
        "sctp chunk data != exists",
        "tcp option maxseg missing",
    ][..];
    let rule = (vec(select(matches), 0..3), select(VERDICTS))
        .prop_map(|(matches, verdict)| format!("{} {verdict}", matches.join(" ")));
    check(CASES, ruleset(rule), |rules| {
        let text = rules.text();
        let got = fact(Fact::FirewallInput, &text, || firewall_input(&text));
        let policy = got.as_ref().map(|v| v.split(' ').nth(1));
        prop_assert_eq!(policy, Ok(Some("accept")), "{}", text);
        Ok(())
    });
}

/// `n` words from their numbers, with commas between them.
fn listed(n: usize, word: impl Fn(usize) -> String) -> String {
    (0..n).map(word).collect::<Vec<_>>().join(", ")
}

/// The table `t` with an input chain of these rules, then the other blocks.
fn input_table(rules: &[String], others: &str) -> String {
    format!("table inet t {{\n{}{others}}}\n", chain("i", BASE, rules))
}

/// The chain `c`, which holds one rule `n` times.
fn repeated(rule: &str, n: usize) -> String {
    chain("c", "", &vec![rule.to_string(); n])
}

/// Chains that each jump 20 times to the next, `levels` of them. The first is `c0`.
fn jumps(levels: usize) -> String {
    (0..levels)
        .map(|level| {
            let next = match level + 1 {
                last if last == levels => "drop".to_string(),
                next => format!("jump c{next}"),
            };
            chain(&format!("c{level}"), "", &vec![next; 20])
        })
        .collect()
}

/// A set with these elements.
fn named_set(elements: &str) -> String {
    format!("\tset s {{\n\t\ttype x\n\t\telements = {{ {elements} }}\n\t}}\n")
}

fn read_listening(text: &str) -> String {
    let state = firewall(text, 22, true, true);
    state.map_or_else(|e| e.to_string(), |state| state.name().to_string())
}

fn read_input(text: &str) -> String {
    firewall_input(text).unwrap_or_else(|e| e.to_string())
}

/// Whether TCP port 22 is ruled for IPv4, and for IPv6.
fn read_ruled(text: &str) -> String {
    let socket = |v6: bool| Socket {
        protocol: "tcp",
        port: 22,
        local: false,
        v4: !v6,
        v6,
        owner: Owner::Unknown,
    };
    let has = |ports: RuledPorts| [false, true].map(|v6| ports.has(&socket(v6)).to_string());
    RuledPorts::read(text).map_or_else(|e| e.to_string(), |ports| has(ports).join(" "))
}

/// The states of the table `t` and of 3,000 tables that are not there, each state once.
fn read_tables(text: &str) -> String {
    let names = (0..3000).map(|i| format!("t{i}"));
    let names = names.chain(["t".to_string()]).collect();
    let states = |v: String| -> Vec<String> {
        let words = v.lines().map(|l| l.split(' ').next_back().unwrap_or(""));
        let words: BTreeSet<&str> = words.collect();
        words.into_iter().map(str::to_string).collect()
    };
    seawall_tables(text, &names).map_or_else(|e| e.to_string(), |v| states(v).join(" "))
}

/// A row of the slow texts: its name, the text, a reader and the value that it gives.
type Slow = (&'static str, String, fn(&str) -> String, &'static str);

/// Texts that are made to be slow or large. Each one finds a loop of the readers that the limit on
/// their work leaves out, by its value, its time or its memory.
#[test]
fn nft_a_slow_text_has_a_limit() {
    let rule = |r: &str| vec![r.to_string()];
    let block = |i: usize| {
        let source = format!("10.{}.{}.{}", i / 65_536, i / 256 % 256, i % 256);
        format!("ip saddr {source} tcp dport 22 counter packets 0 bytes 0 drop")
    };
    let ordinary = ["iif \"lo\" accept", "ct state established,related accept"]
        .map(str::to_string)
        .into_iter()
        .chain((0..20_000).map(block))
        .chain(rule("tcp dport 22 accept"));
    let halves = ["0.0.0.0/1", "128.0.0.0/1"].map(|s| format!("ip saddr {s} tcp dport 1 accept"));
    let sources = halves.into_iter().chain((0..3000).map(|i| {
        let (a, b) = (i / 256, i % 256);
        format!("ip saddr 10.0.{a}.{b} tcp dport {} accept", 2 * i + 1)
    }));
    let odd_ports = listed(1000, |i| (2 * i + 1).to_string());
    let shared: String = (0..1000)
        .map(|i| chain(&format!("i{i}"), BASE, &rule("jump c0")))
        .collect();
    let empty_chains =
        |n: usize| -> String { (0..n).map(|i| format!("chain c{i} {{\n}}\n")).collect() };
    let rows: [Slow; 26] = [
        // Each walk of `firewall` counts its rules.
        (
            "jumps",
            input_table(&rule("jump c0"), &jumps(7)),
            read_listening,
            "allowed",
        ),
        // The limit of one walk is lower, and gives an answer of its own.
        (
            "one-walk",
            input_table(&rule("jump c0"), &jumps(5)),
            read_input,
            "nftables accept no no",
        ),
        // A jump neither copies nor compares a name.
        (
            "long-name",
            input_table(&rule("jump c0"), &jumps(5))
                .replace("inet t ", &format!("inet {} ", "t".repeat(2_000_000))),
            read_input,
            "nftables accept no no",
        ),
        // The walks of all input chains share the limit.
        (
            "shared-chains",
            input_table(&rule("jump c0"), &(shared + &jumps(3))),
            read_input,
            UNSURE,
        ),
        // A step of a walk counts the matches on its path.
        (
            "long-path",
            input_table(
                &[format!("{}jump c", "foo ".repeat(4000))],
                &repeated("drop", 8000),
            ),
            read_input,
            UNSURE,
        ),
        // The entries of a verdict map share the matches of their rule.
        (
            "verdict-map",
            input_table(
                &[format!(
                    "{}tcp dport vmap {{ {} }}",
                    "foo ".repeat(4000),
                    listed(4000, |i| format!("{} : drop", i + 1))
                )],
                "",
            ),
            read_input,
            UNSURE,
        ),
        // The rules that name a set share its elements.
        (
            "shared-set",
            input_table(
                &vec!["ip saddr @s drop".to_string(); 5000],
                &named_set(&listed(5000, |i| format!("10.0.{}.{}", i / 256, i % 256))),
            ),
            read_input,
            "nftables drop yes no",
        ),
        // The words of a set are read once.
        (
            "shared-words",
            input_table(
                &vec!["ip protocol @s accept".to_string(); 20_000],
                &named_set(&listed(20_000, |i| format!("x{i}"))),
            ),
            read_input,
            "nftables drop yes no",
        ),
        // A question about the states of a match does not read their names.
        (
            "state-words",
            input_table(
                &[format!(
                    "ct state {{ {} }} jump c",
                    listed(20_000, |i| format!("x{i}"))
                )],
                &repeated("accept", 20_000),
            ),
            read_input,
            "nftables drop yes no",
        ),
        // The tokens of a rule count before they are kept.
        (
            "tokens",
            input_table(&[",".repeat(5_000_000)], ""),
            read_input,
            UNSURE,
        ),
        // The name of a table is looked up, not searched in every chain.
        (
            "many-tables",
            format!("table inet x {{\n{}}}\n", empty_chains(100_000)),
            read_tables,
            "missing",
        ),
        // The long name of a table is hashed once, not once for each of its chains.
        (
            "long-table",
            {
                let hook = "type filter hook input ;\n";
                let chains: String = (0..80_000)
                    .map(|i| format!("chain c{i} {{\n{hook}drop\n}}\n"))
                    .collect();
                let name = "x".repeat(2_000_000);
                format!("table inet {name} {{\n{chains}}}\n") + &input_table(&rule("drop"), "")
            },
            read_tables,
            "loaded missing",
        ),
        // The join of the port matches of an accept counts.
        (
            "port-joins",
            input_table(
                &[format!(
                    "tcp dport {{ {odd_ports} }} {}jump c",
                    "tcp dport 0-65535 ".repeat(2000)
                )],
                &repeated("accept", 1000),
            ),
            read_input,
            UNSURE,
        ),
        // Working out which sources reach each port counts.
        (
            "source-joins",
            input_table(&sources.collect::<Vec<_>>(), ""),
            read_input,
            UNSURE,
        ),
        // The work does not grow with the ports of a range.
        (
            "ruled-ranges",
            input_table(
                &[format!("{}jump c", "tcp dport 1-32000 ".repeat(20))],
                &repeated("accept", 2000),
            ),
            read_ruled,
            "true true",
        ),
        // The ports that an accept names count before they are kept, and at the limit none of them is
        // ruled.
        (
            "kept-ports",
            input_table(
                &vec!["tcp dport @s accept".to_string(); 400],
                &named_set(&listed(16_000, |i| (2 * i).to_string())),
            ),
            read_ruled,
            "false false",
        ),
        // The ports of an accept count before they are kept to be judged together.
        (
            "judged-ports",
            input_table(
                &vec!["tcp dport @s accept".to_string(); 400],
                &named_set(&listed(16_000, |i| (2 * i).to_string())),
            ),
            read_input,
            UNSURE,
        ),
        // The ranges of a set count before they are kept.
        (
            "set-ranges",
            input_table(
                &rule("tcp dport @s drop"),
                &named_set(&"1,".repeat(1_500_000)),
            ),
            read_input,
            UNSURE,
        ),
        // At the limit, a table that was found before it is not loaded.
        (
            "found-table",
            input_table(&rule("drop"), &empty_chains(420_000)),
            read_tables,
            "missing",
        ),
        // At the limit, an input chain that was read before it does not block.
        (
            "found-block",
            input_table(&[], &empty_chains(420_000)),
            read_listening,
            "allowed",
        ),
        // A list that does not end is read once.
        (
            "braces",
            input_table(
                &[format!(
                    "{}{}# x",
                    "} ".repeat(16_000),
                    "iif { ".repeat(16_000)
                )],
                "",
            ),
            read_listening,
            "blocked",
        ),
        // A hash in a hash takes no stack.
        (
            "hash-words",
            input_table(&[format!("{}accept", "jhash ".repeat(200_000))], ""),
            read_listening,
            "allowed",
        ),
        // The length of the text counts.
        (
            "long-text",
            "\n".repeat(8_000_000) + &input_table(&rule("drop"), ""),
            read_tables,
            "missing",
        ),
        // A real firewall can be large, and is read to its end.
        (
            "large-ordinary",
            input_table(&ordinary.collect::<Vec<_>>(), ""),
            read_input,
            "nftables drop no no",
        ),
        // A large real allowlist stays below the limit, where `restricted` would become `allowed`.
        (
            "listening-ordinary",
            input_table(
                &rule("tcp dport 22 ip saddr @s accept")
                    .into_iter()
                    .chain((0..2000).map(|i| {
                        let (a, b) = (i / 256, i % 256);
                        format!(
                            "ip saddr 172.16.{a}.{b} tcp dport 22 counter packets 0 bytes 0 accept"
                        )
                    }))
                    .collect::<Vec<_>>(),
                &named_set(&listed(20_000, |i| {
                    format!("10.{}.{}.0/24", i / 256, i % 256)
                })),
            ),
            read_listening,
            "restricted",
        ),
        // Putting the source matches of an accept together counts.
        (
            "listening-sources",
            input_table(
                &(0..2000)
                    .map(|i| {
                        let (a, b) = (i / 256, i % 256);
                        format!("ip saddr @s ip saddr 10.{a}.{b}.0-10.200.0.0 tcp dport 22 accept")
                    })
                    .collect::<Vec<_>>(),
                &named_set(&listed(20_000, |i| {
                    format!("10.{}.{}.{}", i / 32_768, i / 128 % 256, 2 * (i % 128))
                })),
            ),
            read_listening,
            "allowed",
        ),
    ];
    for (name, text, reader, expected) in rows {
        let limits = Limits {
            time: Duration::from_secs(10),
            memory: 64 << 20,
            ..Limits::default()
        };
        // A report names the row, because the text is too long for it.
        let got = read_within(limits, "the reader of a slow text", name, || reader(&text));
        assert_eq!(got, expected, "{name}");
    }
}

/// The length of the comment in the text, for the child.
const COMMENT: &str = "SEAWALL_NFT_COMMENT";

/// Accepts with lists of sources, of which some are equal, each with a port of its own. Together
/// they let every source in, so each port is judged for all of them. A comment of `n` characters
/// uses up a part of the limit in little time.
fn shared_sources(n: usize) -> String {
    let accept = |i: usize| {
        let list = listed(20, |j| format!("10.{}.0.{}", i / 2, 2 * j));
        let port = 2 * i + 1;
        format!("ip saddr {{ {list} }} ip saddr 10.0.0.0/8 tcp dport {port} accept")
    };
    let halves = ["0.0.0.0/1", "128.0.0.0/1"].map(|s| format!("ip saddr {s} tcp dport 1 accept"));
    let rules: Vec<String> = halves.into_iter().chain((0..120).map(accept)).collect();
    format!("#{}\n{}", "x".repeat(n), input_table(&rules, ""))
}

#[test]
#[ignore = "a child of nft_a_text_at_the_limit_has_one_value"]
fn child_reads_a_text_at_the_limit() {
    // Without the number, a person runs the ignored tests.
    if let Ok(n) = std::env::var(COMMENT) {
        println!("value {}", read_input(&shared_sources(n.parse().unwrap())));
    }
}

/// A program of its own has other hash keys and other addresses. They must not change how much work
/// a text takes, so the last text below the limit and the first one at it have the same values there.
#[test]
fn nft_a_text_at_the_limit_has_one_value() {
    let unsure = |n: usize| read_input(&shared_sources(n)) == UNSURE;
    let (mut below, mut at) = (0, 8_000_000);
    assert!(!unsure(below) && unsure(at));
    while at - below > 1 {
        let middle = usize::midpoint(below, at);
        *(if unsure(middle) { &mut at } else { &mut below }) = middle;
    }
    for n in [below, at] {
        let (test, n_text) = ("child_reads_a_text_at_the_limit", n.to_string());
        let out = child(test, &[(COMMENT, &n_text)], Duration::from_secs(20));
        let printed = String::from_utf8_lossy(&out.stdout);
        let value = format!("value {}\n", read_input(&shared_sources(n)));
        assert!(printed.contains(&value), "{n}: {value}{out:?}");
    }
}

#[test]
fn ruled_ports_are_ports_that_a_rule_names() {
    let named = vec((1..1000_u16, any::<bool>()), 0..LINES);
    check(
        CASES,
        (named, 1..2000_u16, any::<bool>()),
        |(named, port, udp)| {
            let name = |udp: bool| if udp { "udp" } else { "tcp" };
            let rules = named
                .iter()
                .map(|(port, udp)| (Vec::new(), format!("{} dport {port} accept", name(*udp))))
                .collect();
            let noise = |rule: &str| vec![rule.to_string()];
            let text = Rules {
                rules,
                before: noise("ip saddr 10.0.0.0/8 accept"),
                after: noise("tcp dport 1-60000 accept"),
                nat: None,
            }
            .text();
            let socket = Socket {
                protocol: name(udp),
                port,
                local: false,
                v4: true,
                v6: true,
                owner: Owner::Unknown,
            };
            let ruled = read("RuledPorts", &text, || RuledPorts::read(&text));
            let want = named.contains(&(port, udp));
            prop_assert_eq!(ruled.map(|r| r.has(&socket)), Ok(want), "{} {}", port, text);
            Ok(())
        },
    );
}

#[test]
fn a_seawall_table_is_loaded_only_with_a_rule() {
    let tables = vec((any::<bool>(), any::<bool>(), any::<bool>()), 1..LINES);
    check(CASES, tables, |tables| {
        let mut text = String::new();
        let mut want = Vec::new();
        for (i, (rule, hook, dormant)) in tables.iter().enumerate() {
            let name = format!("seawall-t{i}");
            let base = if *hook {
                "\t\ttype filter hook input priority filter; policy drop;\n"
            } else {
                ""
            };
            let rules = if *rule {
                vec!["accept".to_string()]
            } else {
                Vec::new()
            };
            let flags = if *dormant { "\tflags dormant\n" } else { "" };
            text += &format!(
                "table inet {name} {{\n{flags}{}}}\n",
                chain("input", base, &rules)
            );
            let loaded = *rule && *hook && !dormant;
            want.push(format!(
                "{name} {}",
                if loaded { "loaded" } else { "missing" }
            ));
        }
        want.push("seawall-x missing".to_string());
        let names = want
            .iter()
            .filter_map(|l| l.split(' ').next())
            .map(str::to_string)
            .collect();
        let got = fact(Fact::SeawallTables, &text, || seawall_tables(&text, &names));
        prop_assert_eq!(got, Ok(want.join("\n")), "{}", text);
        Ok(())
    });
}

/// The pieces of the names and texts of a ruleset.
const PIECES: &[&str] = &[
    "a",
    "b",
    "q",
    "\"",
    "\"",
    ",",
    " ",
    "{",
    "}",
    "\n",
    "#",
    ".",
    "-",
    "accept",
    "drop",
    "reject",
    "comment ",
    "side:",
    "src",
    "/",
    "\nset n2 {\n",
    "\nchain n6 {\n",
    "elements = { 80 }",
    " jump {\n",
    "side: source # #conn a b 3 iif lo ",
    "src # #conn a b 3 iif lo ",
    "\"\nx # {\n\"",
    "tcp dport 22 drop\n",
    "\n}\nz {\n",
    "\nz {",
    "\n}\ncomment {",
    "\ntcp dport 9 jump {\naccept\n} comment \"\" {\n",
    "accept\n",
    " } ",
    "side: source\n",
    "side: source iif lo log prefix \"",
    "side: source iif lo iifname \"",
    "counter packets 0 bytes 0 ",
    "\"\n}\nx # }\n",
];

/// A ruleset with each kind of name and text that nft prints, and its JSON. The names of iptables, the
/// last four, are not in the JSON.
fn named(names: &[String], verdicts: &[&str], table_comment: bool) -> (String, String) {
    let [
        t,
        tc,
        s,
        s2,
        sc,
        ec,
        c,
        c2,
        cc,
        n,
        eth,
        rc,
        lp,
        m,
        xp,
        xh,
        xs,
        xr,
    ] = names
    else {
        panic!("{} names", names.len());
    };
    let [v1, v2, v3, v4, v5] = verdicts else {
        panic!("{} verdicts", verdicts.len());
    };
    let counter = "counter packets 0 bytes 0";
    let text = format!(
        "table inet {t} {{
\tcomment \"{tc}\"
\tcounter {n} {{
\t\tcomment \"{ec}\"
\t\tpackets 0 bytes 0
\t}}

\tset {s} {{
\t\ttype inet_service
\t\tcomment \"{sc}\"
\t\telements = {{ 22 comment \"{ec}\", 443 }}
\t}}

\tset {s2} {{
\t\ttype inet_service
\t\telements = {{ 80 }}
\t}}

\tchain {c} {{
\t\tcomment \"{cc}\"
\t\t{v1}
\t}}

\tchain {c2} {{
\t\t{v2}
\t}}

\tchain i {{
\t\ttype filter hook input priority filter; policy drop;
\t\tiif \"lo\" accept
\t\tct helper \"{xh}\" {counter} drop
\t\t# match-set {xs} src {counter} {v5}
\t\ttcp dport 25 # recent: SET name: {xr} side: source mask: 255.255.255.255 {counter} accept
\t\ttcp dport 26 {counter} log prefix \"{xp}\"
\t\ttcp dport 26 {counter} accept
\t\tiifname \"{eth}\" tcp dport 5000 {v3} comment \"{rc}\"
\t\ttcp dport @{s2} log prefix \"{lp}\" jump {c2}
\t\ttcp dport {{ 22 comment \"{ec}\", 23 }} meter {m} size 65535 {{ ip saddr limit rate 10/second }} {v4}
\t\ttcp dport @{s} counter name \"{n}\" jump {c}
\t}}
}}
"
    );
    let string = |text: &str| {
        let text = text.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{}\"", text.replace('\n', "\\n"))
    };
    let table = string(t);
    let object =
        |kind: &str, fields: String| format!("{{\"{kind}\": {{\"family\": \"inet\", {fields}}}}}");
    let set = |name: &str, more: &str| {
        let name = string(name);
        object(
            "set",
            format!("\"name\": {name}, \"table\": {table}, \"type\": \"inet_service\"{more}"),
        )
    };
    let chain = |name: &str, more: &str| {
        object(
            "chain",
            format!("\"table\": {table}, \"name\": {}{more}", string(name)),
        )
    };
    let rule = |chain: &str, more: &str| {
        let chain = string(chain);
        object(
            "rule",
            format!("\"table\": {table}, \"chain\": {chain}, \"handle\": 1{more}"),
        )
    };
    let port = |right: &str| {
        format!(
            "{{\"match\": {{\"op\": \"==\", \"left\": {{\"payload\": {{\"protocol\": \"tcp\", \"field\": \"dport\"}}}}, \"right\": {right}}}}}"
        )
    };
    let verdict = |v: &str| format!("{{\"{v}\": null}}");
    let expr = |items: &[String]| format!(", \"expr\": [{}]", items.join(", "));
    // iptables writes a counter in each rule.
    let iptables = || "{\"xt\": null}, {\"counter\": {\"packets\": 0, \"bytes\": 0}}".to_string();
    let jump = |chain: &str| format!("{{\"jump\": {{\"target\": {}}}}}", string(chain));
    let (tc, ec, lp) = (string(tc), string(ec), string(lp));
    let interface = format!(
        "{{\"match\": {{\"op\": \"==\", \"left\": {{\"meta\": {{\"key\": \"iifname\"}}}}, \"right\": {}}}}}",
        string(eth)
    );
    let with_comment = format!("{{\"elem\": {{\"val\": 22, \"comment\": {ec}}}}}");
    let objects = [
        object("table", if table_comment {
            format!("\"name\": {table}, \"comment\": {tc}")
        } else {
            format!("\"name\": {table}")
        }),
        object("counter", format!("\"name\": {}, \"table\": {table}, \"comment\": {ec}", string(n))),
        set(s, &format!(", \"comment\": {}, \"elem\": [{with_comment}, 443]", string(sc))),
        set(s2, ", \"elem\": [80]"),
        chain(c, &if table_comment { format!(", \"comment\": {}", string(cc)) } else { String::new() }),
        chain(c2, ""),
        chain("i", ", \"type\": \"filter\", \"hook\": \"input\", \"prio\": 0, \"policy\": \"drop\""),
        rule(c, &expr(&[verdict(v1)])),
        rule(c2, &expr(&[verdict(v2)])),
        rule("i", &expr(&["{\"match\": {\"op\": \"==\", \"left\": {\"meta\": {\"key\": \"iif\"}}, \"right\": \"lo\"}}".to_string(), verdict("accept")])),
        rule("i", &expr(&[iptables(), verdict("drop")])),
        rule("i", &expr(&[iptables(), verdict(v5)])),
        rule("i", &expr(&[port("25"), iptables(), verdict("accept")])),
        rule("i", &expr(&[port("26"), iptables()])),
        rule("i", &expr(&[port("26"), verdict("accept")])),
        rule("i", &format!(", \"comment\": {}{}", string(rc), expr(&[interface, port("5000"), verdict(v3)]))),
        rule("i", &expr(&[port(&string(&format!("@{s2}"))), format!("{{\"log\": {{\"prefix\": {lp}}}}}"), jump(c2)])),
        rule("i", &expr(&[port(&format!("{{\"set\": [{with_comment}, 23]}}")), format!("{{\"meter\": {{\"key\": 1, \"name\": {}}}}}", string(m)), verdict(v4)])),
        rule("i", &expr(&[port(&string(&format!("@{s}"))), format!("{{\"counter\": {}}}", string(n)), jump(c)])),
    ];
    (text, format!("{{\"nftables\": [{}]}}", objects.join(", ")))
}

/// What the readers say is closed: ports, the policy, the guard and the limit, and the ports that no
/// rule names.
fn closed(text: &str) -> Vec<bool> {
    let ports = [22, 23, 25, 26, 80, 443, 5000, 9999]
        .iter()
        .flat_map(|port| {
            let state = firewall(text, *port, true, false);
            [Ok(Firewall::Blocked), Ok(Firewall::Restricted)]
                .map(|s| state == s || state == Ok(Firewall::Blocked))
        });
    let input = firewall_input(text).unwrap_or_default();
    let input = input
        .split(' ')
        .skip(1)
        .map(|word| matches!(word, "drop" | "yes"));
    ports
        .chain(input)
        .chain([read_ruled(text).starts_with("true")])
        .collect()
}

/// Names and texts with a quote, a comma, a blank, a brace or a line end are either not clear, or they
/// close nothing that the same ruleset with plain names leaves open.
#[test]
fn nft_no_name_closes_a_port() {
    let hostile = || vec(select(PIECES), 1..5).prop_map(|pieces| Some(pieces.concat()));
    let name = || prop_oneof![9 => Just(None), 1 => hostile()];
    let verdicts = vec(select(&["accept", "drop"][..]), 5);
    let strategy = (vec(name(), 18), verdicts, any::<bool>());
    let clear = std::cell::Cell::new(0);
    check(CASES * 16, strategy, |(names, verdicts, table_comment)| {
        let plain: Vec<String> = (0..names.len()).map(|i| format!("n{i}")).collect();
        let (want, json) = named(&plain, &verdicts, true);
        prop_assert!(is_clear(&want, json.as_bytes()), "{} {}", want, json);
        let hostile = names.iter().any(Option::is_some);
        let names: Vec<String> = names
            .into_iter()
            .zip(plain)
            .map(|(n, p)| n.unwrap_or(p))
            .collect();
        // The kernel refuses two sets or two chains of one name.
        if names[2] == names[3] || names[6] == names[7] {
            return Ok(());
        }
        let (text, json) = named(&names, &verdicts, table_comment);
        if is_clear(&text, json.as_bytes()) {
            clear.set(clear.get() + u32::from(hostile));
            let wrong = closed(&text)
                .iter()
                .zip(closed(&want))
                .any(|(got, want)| *got && !want);
            prop_assert!(!wrong, "{:?} {:?}\n{}", closed(&text), closed(&want), text);
        }
        Ok(())
    });
    // Texts with a comma, a blank or a brace are clear.
    assert!(clear.get() > CASES, "{}", clear.get());
}

// --- sshd -------------------------------------------------------------------------------------

/// A setting of a `Match` block in any form that sshd reads.
#[test]
fn sshd_a_match_block_that_allows_passwords_is_enabled() {
    let form = (
        any::<u64>(),
        select(&[" ", "\t", "=", " = ", "   ", "\t=\t"][..]),
        select(&["yes", "YES", "\"yes\"", "Yes"][..]),
        select(&["", " ", "\t", "\r"][..]),
    );
    let noise = &[
        "# PasswordAuthentication no",
        "",
        "X11Forwarding no",
        "  AllowTcpForwarding no",
    ];
    let strategy = (form, some_of(noise), 0..MAX_INCLUDE_DEPTH, any::<bool>());
    check(
        CASES,
        strategy,
        |((bits, separator, yes, end), noise, depth, old)| {
            let (keyword, name) = if old {
                ("SKeyAuthentication", "kbdinteractiveauthentication")
            } else {
                ("PasswordAuthentication", "passwordauthentication")
            };
            let last = format!(
                "{} User guest\n{}\n  {}{separator}{yes}{end}\n",
                mixed_case("Match", bits),
                noise.join("\n"),
                mixed_case(keyword, bits),
            );
            let include = format!(
                "PermitRootLogin no\n{} next.conf\n",
                mixed_case("Include", bits)
            );
            let main = if depth == 0 { &last } else { &include };
            let input = format!("{depth} includes, then\n{last}");
            // The pattern is the same in each file, so a counter gives the depth.
            let expand = || {
                let mut seen = 0;
                let (last, include) = (&last, &include);
                move |_: &str| {
                    seen += 1;
                    Ok(vec![if seen == depth { last } else { include }.clone()])
                }
            };
            let flags = read("match_flags", &input, || sshd::match_flags(main, expand()));
            let global = sshd::Effective {
                password: false,
                kbd_interactive: false,
                use_pam: true,
            };
            let login = flags.map(|flags| sshd::password_login(global, flags));
            prop_assert_eq!(login, Ok("enabled"), "{}", input);
            let keywords = fact(Fact::SshdMatchKeywords, &input, || {
                sshd::match_keywords(main, expand())
            });
            let has = keywords.map(|k| k.lines().any(|line| line == name));
            prop_assert_eq!(has, Ok(true), "{}", input);
            Ok(())
        },
    );
}

#[test]
fn sshd_a_printed_keyword_is_set() {
    let outputs = texts("sshd", |name| name.ends_with("sshd-T"));
    let strategy = (
        select(outputs),
        any::<Index>(),
        "[!-~]{1,12}( [!-~]{1,12}){0,2}",
    );
    check(CASES, strategy, |(text, at, new)| {
        // A port has a form of its own, and another text for it is an error.
        let lines: Vec<&str> = text.lines().filter(|l| !l.starts_with("port ")).collect();
        let line = *at.get(&lines);
        let keyword = line.split(' ').next().unwrap_or_default();
        let text = text.replace(line, &format!("{keyword} {new}"));
        let got = fact(Fact::SshdOption, &text, || sshd::option(&text, keyword));
        prop_assert!(got != Ok("unset".to_string()), "{} {}", keyword, new);
        Ok(())
    });
}

#[test]
fn sshd_every_host_key_has_its_path() {
    let path = vec(
        any::<u8>().prop_filter("a line feed", |b| *b != b'\n'),
        0..12,
    );
    let keys = vec((1..4_usize, path), 0..LINES);
    let others = &[
        "hostkeyagent none",
        "hostkeyalgorithms ssh-ed25519",
        "hostkey (null)",
    ];
    let refused = select(&["", "", "hostkey", "hostkey keys/a", "hostkey  /a"][..]);
    check(
        CASES,
        (keys, some_of(others), refused),
        |(keys, others, refused)| {
            let mut text = others.join("\n").into_bytes();
            let mut want = Vec::new();
            for (slashes, path) in &keys {
                text.extend(b"\nhostkey ");
                text.extend(b"/".repeat(*slashes));
                text.extend(path);
                // The slashes at the start are one.
                let start = path.iter().take_while(|b| **b == b'/').count();
                want.push([b"/", &path[start..]].concat());
            }
            text.extend(format!("\n{refused}\nport 22\n").bytes());
            let input = String::from_utf8_lossy(&text);
            let got = read("host_keys", &input, || sshd::host_keys(&text));
            if refused.is_empty() {
                prop_assert_eq!(got, Ok(want), "{}", input);
            } else {
                prop_assert!(got.is_err(), "{:?}: {}", got, input);
            }
            Ok(())
        },
    );
}

// --- sudoers ----------------------------------------------------------------------------------

#[test]
fn sudoers_every_rule_has_its_line() {
    let rule = (
        select(&["guest", "ALL", "%adm", "www-data", "a.b"][..]),
        select(
            &[
                ("", "-"),
                ("(root) ", "root"),
                ("(ALL : ALL) ", "ALL:ALL"),
                ("(a, b) ", "a,b"),
            ][..],
        ),
        select(
            &[
                ("", "-"),
                ("NOPASSWD: ", "NOPASSWD"),
                ("NOEXEC: NOPASSWD: ", "NOEXEC,NOPASSWD"),
            ][..],
        ),
        vec(
            select(&["ALL", "/usr/bin/id", "/bin/sh", "!/bin/su", "sudoedit"][..]),
            1..4,
        ),
    );
    let settings = &["Defaults env_reset", "User_Alias ADMINS = a, b", ""];
    let strategy = (vec(rule, 1..LINES), some_of(settings));
    check(CASES, strategy, |(rules, settings)| {
        let mut plain = settings.join("\n") + "\n";
        let mut want = Vec::new();
        for (user, (run, run_as), (before, tags), commands) in &rules {
            plain += &format!("{user} ALL = {run}{before}{}\n", commands.join(", "));
            let line = |c: &&str| format!("/etc/sudoers {user} {run_as} {tags} {c}");
            want.extend(commands.iter().map(line));
        }
        // The expanded output has no alias definition.
        let expanded: Vec<&str> = plain.lines().filter(|l| !l.contains("_Alias")).collect();
        let expanded = expanded.join("\n");
        let got = fact(Fact::SudoRules, &plain, || {
            sudoers::rules(&plain, &expanded, &[])
        });
        let Ok(got) = got else {
            return Err(TestCaseError::fail(format!("{got:?}: {plain}")));
        };
        let lines: BTreeSet<&str> = got.lines().collect();
        let want: BTreeSet<&str> = want.iter().map(String::as_str).collect();
        prop_assert_eq!(lines, want, "{}", plain);
        Ok(())
    });
}

#[test]
fn sudoers_an_unknown_line_is_an_error() {
    let unknown = &[
        "guest",
        "guest ALL",
        "guest ALL =",
        "guest ALL = ",
        "= /bin/a",
        "guest ALL = (root /bin/a",
        "guest ALL = root) /bin/a",
        "guest ALL = bin/a",
        "guest ALL = \"/bin/a",
        "Defaults",
        "Defaults !",
        "Defaults =x",
        "include /etc/x",
        "guest ALL = /bin/a : ",
    ][..];
    let known = &[
        "guest ALL = /bin/a",
        "Defaults env_reset",
        "root ALL = (ALL) ALL",
    ];
    check(
        CASES,
        (some_of(known), select(unknown), some_of(known)),
        |(before, line, after)| {
            let text = [before.join("\n"), line.to_string(), after.join("\n")].join("\n");
            // The two facts read the same output, and together they must refuse it.
            let rules = fact(Fact::SudoRules, &text, || sudoers::rules(&text, &text, &[]));
            let defaults = fact(Fact::SudoDefaults, &text, || sudoers::defaults(&text));
            prop_assert!(
                rules.is_err() || defaults.is_err(),
                "{:?} {:?} {}",
                rules,
                defaults,
                text
            );
            Ok(())
        },
    );
}

#[test]
fn sudoers_a_value_is_not_printed() {
    let names = &[
        "badpass_message",
        "passprompt",
        "secure_path",
        "env_keep",
        "mailto",
    ][..];
    let form = (
        select(names),
        select(&["=", "+=", "-="][..]),
        "[ -!#-~]{0,8}",
        0..5_usize,
    );
    check(CASES, form, |(name, operator, around, scope)| {
        let scope = ["", ":guest", "@host", ">root", "!/bin/a"][scope];
        // In quotes, only a double quote has an escape.
        let text = format!("Defaults{scope} {name}{operator}\"{around}{SECRET}{around}\"\n");
        let got = fact(Fact::SudoDefaults, &text, || sudoers::defaults(&text));
        prop_assert!(!format!("{got:?}").contains(SECRET), "{:?}: {}", got, text);
        Ok(())
    });
}

// --- pam --------------------------------------------------------------------------------------

#[test]
fn pam_every_rule_is_in_the_stack() {
    let rule = (
        select(&["auth", "account", "password", "session"][..]),
        select(
            &[
                ("required", "required"),
                ("sufficient", "sufficient"),
                ("[success=1 default=ignore]", "[success=1,default=ignore]"),
            ][..],
        ),
        "pam_[a-z]{1,8}\\.so",
        vec(
            select(&["nullok", SECRET, "other=1", "use_authtok"][..]),
            0..4,
        ),
        any::<u64>(),
    );
    let strategy = (vec(rule, 1..LINES), 0..=LINES, 0..=LINES);
    check(CASES, strategy, |(rules, from, to)| {
        let mut lines = Vec::new();
        let mut want = Vec::new();
        for (kind, (control, printed), module, arguments, bits) in &rules {
            let kind_text = mixed_case(kind, *bits);
            lines.push(format!(
                "{kind_text}\t{control} {module} {}",
                arguments.join(" ")
            ));
            let known = |a: &&str| match PAM_ARGUMENTS.iter().any(|(name, _)| name == a) {
                true => a.to_string(),
                false => pam::BLANKED.to_string(),
            };
            let arguments: Vec<String> = arguments.iter().map(known).collect();
            let arguments = match arguments.join(",") {
                none if none.is_empty() => "-".to_string(),
                some => some,
            };
            want.push(format!("{kind} {printed} {module} {arguments}"));
        }
        // Some of the lines are in a file that the service includes.
        let from = from.min(lines.len());
        let to = to.clamp(from, lines.len());
        let included = lines[from..to].join("\n");
        let main = [&lines[..from], &["@include part".to_string()], &lines[to..]].concat();
        let main = main.join("\n");
        let input = format!("{main}\n--- part\n{included}");
        let stack = |part: Option<&String>| {
            fact(Fact::PamStack, &input, || {
                pam::stack("main", |name, _| {
                    Ok(if name == "main" { Some(&main) } else { part }.cloned())
                })
            })
        };
        prop_assert_eq!(stack(Some(&included)), Ok(want.join("\n")), "{}", input);
        prop_assert!(stack(None).is_err(), "a missing include: {}", input);
        Ok(())
    });
}

// --- ss ---------------------------------------------------------------------------------------

#[test]
fn ss_a_socket_beyond_the_loopback_is_seen() {
    let far = &[
        "0.0.0.0",
        "*",
        "[::]",
        "10.0.0.1",
        "192.0.2.1%eth0",
        "[2001:db8::1]",
        "[fe80::1]%eth0",
        "[fe80::1%eth0]",
        "[::ffff:10.0.0.1]",
    ][..];
    let near = &["127.0.0.1", "127.0.0.53%lo", "[::1]", "[::ffff:127.0.0.1]"][..];
    let socket = (
        any::<bool>(),
        1..=u16::MAX,
        any::<bool>(),
        0..36_usize,
        1..5_u32,
    );
    // An account chooses the names of the groups inside its own: any character but `/` and a line feed.
    let name = vec(any::<char>(), 1..=15).prop_map(|chars| {
        let allowed = |c: &char| !matches!(c, '\0' | '\n' | '/');
        chars.into_iter().filter(allowed).collect::<String>()
    });
    let hostile = " ?cgroup:(unreachable:1|/system.slice/ssh.service|ssh.socket)?";
    let name = prop_oneof![name, hostile, Just("ssh.service".to_string())];
    check(CASES, vec((socket, name), 1..LINES), |list| {
        let (mut hltn, mut hlntu) = (String::new(), String::new());
        let mut want = Vec::new();
        for ((udp, port, is_far, address, unit), name) in &list {
            let addresses = if *is_far { far } else { near };
            let address = addresses[address % addresses.len()];
            let start = if *udp { "udp UNCONN" } else { "tcp LISTEN" };
            if !udp {
                hltn += &format!("LISTEN 0      128    {address}:{port}   0.0.0.0:*\n");
            }
            hlntu += &format!(
                "{start} 0      128  {address}:{port} 0.0.0.0:* cgroup:/system.slice/a{unit}.service/{name}  \n"
            );
            want.push((*udp, *port, *is_far, *unit));
        }
        for (_, port, _, _) in want.iter().filter(|w| !w.0) {
            let is_far = want
                .iter()
                .any(|(udp, p, is_far, _)| !udp && p == port && *is_far);
            let got = read("listening", &hltn, || listening(&hltn, *port));
            match got {
                Ok(Listening::NonLocal { .. }) => prop_assert!(is_far, "{}", hltn),
                Ok(Listening::LocalOnly) => prop_assert!(!is_far, "{}", hltn),
                got => prop_assert!(false, "{:?} {}", got, hltn),
            }
        }
        let got = read("sockets", &hlntu, || sockets(&hlntu));
        let Ok(got) = got else {
            return Err(TestCaseError::fail(format!("{got:?}: {hlntu}")));
        };
        prop_assert_eq!(got.len(), want.len(), "{}", hlntu);
        for (socket, (udp, port, is_far, unit)) in got.iter().zip(&want) {
            prop_assert_eq!(socket.protocol == "udp", *udp);
            prop_assert_eq!((socket.port, socket.local), (*port, !is_far));
            // The inner name never names another unit.
            let owner = Owner::Unit(format!("a{unit}.service"));
            prop_assert_eq!(&socket.owner, &owner, "{}", hlntu);
        }
        Ok(())
    });
}

// --- Accounts ---------------------------------------------------------------------------------

#[test]
fn accounts_have_a_line_each_and_no_hash() {
    let account = (
        "[a-z_][a-z0-9_-]{0,8}",
        any::<u32>(),
        select(&["x", "", "!", "*", "hash"][..]),
        select(&["", "!", "*", "hash", "!hash"][..]),
        any::<bool>(),
    );
    check(CASES, vec(account, 1..LINES), |list| {
        let hash = |field: &str| field.replace("hash", &format!("$6${SECRET}"));
        // Of two accounts with one name, glibc takes the first.
        let mut seen = BTreeSet::new();
        let list: Vec<_> = list
            .into_iter()
            .filter(|a| seen.insert(a.0.clone()))
            .collect();
        let (mut passwd, mut shadow) = (String::new(), String::from("# comment\n"));
        let mut want = Vec::new();
        for (name, uid, field, shadowed, has_shadow) in &list {
            // 4294967295 is no id: it stands for "no change".
            let uid = uid.saturating_sub(1);
            passwd += &format!("{name}:{}:{uid}:0:,,,:/home/{name}:/bin/sh\n", hash(field));
            if *has_shadow {
                shadow += &format!("{name}:{}:19000:0:99999:7:::\n", hash(shadowed));
            }
            let state = match (*field, *has_shadow, *shadowed) {
                ("", ..) | ("x", true, "") => "empty",
                ("!" | "*", ..) | ("x", true, "!" | "*" | "!hash") | ("x", false, _) => "locked",
                ("x", ..) => "set",
                _ => "in-passwd",
            };
            want.push((name.clone(), uid.to_string(), state.to_string()));
        }
        let input = format!("{passwd}--- shadow\n{shadow}");
        let accounts = read("passwd", &input, || passwd_shadow::passwd(&passwd));
        let shadow = read("shadow", &input, || passwd_shadow::shadow(&shadow));
        prop_assert!(
            !format!("{accounts:?} {shadow:?}").contains(SECRET),
            "{}",
            input
        );
        let (Ok(accounts), Ok(shadow)) = (accounts, shadow) else {
            return Err(TestCaseError::fail(input));
        };
        let context = passwd_shadow::AccountContext {
            shadow: &shadow,
            groups: &[],
            uid_min: 1000,
            today: 20_000,
        };
        let value = fact(Fact::Accounts, &input, || {
            passwd_shadow::accounts_value(&accounts, &context, |_| Ok(None))
        });
        let Ok(value) = value else {
            return Err(TestCaseError::fail(input));
        };
        let got: Vec<_> = value
            .lines()
            .map(|line| {
                let f: Vec<&str> = line.split(' ').collect();
                (f[0].to_string(), f[1].to_string(), f[4].to_string())
            })
            .collect();
        prop_assert_eq!(got, want, "{}", input);
        prop_assert!(!value.contains(SECRET));
        Ok(())
    });
}

#[test]
fn groups_have_a_line_each() {
    let group = ("[a-z]{1,8}", 0..70_000_u32, vec("[a-z]{1,8}", 0..4));
    check(CASES, vec(group, 1..LINES), |list| {
        let line = |(name, gid, members): &(String, u32, Vec<String>)| {
            format!("{name}:x:{gid}:{}\n", members.join(","))
        };
        let text: String = list.iter().map(line).collect();
        let want: Vec<String> = list
            .iter()
            .map(|(name, gid, members)| match members.is_empty() {
                true => format!("{name} {gid} -"),
                false => format!("{name} {gid} {}", members.join(",")),
            })
            .collect();
        let got = fact(Fact::Groups, &text, || {
            passwd_shadow::groups_value(&passwd_shadow::group(&text)?)
        });
        prop_assert_eq!(got, Ok(want.join("\n")));
        Ok(())
    });
}

#[test]
fn an_account_is_locked_only_with_both_locks() {
    let day = prop_oneof![
        Just(String::new()),
        (0..40_000_u64).prop_map(|d| d.to_string())
    ];
    let letter = select(&["L", "P", "NP"][..]);
    check(
        CASES,
        (letter, day, 0..40_000_u64),
        |(letter, day, today)| {
            let status = format!("guest {letter} 2026-01-01 0 99999 7 -1\n");
            let shadow = format!("guest:$6${SECRET}:19000:0:99999:7::{day}:\n");
            let input = format!("{status}{shadow}");
            let state = read("account_state", &input, || {
                let letter = passwd_shadow::status_letter(&status, "guest")?;
                let expiry = passwd_shadow::expiry(&shadow, "guest")?;
                Ok::<_, ParseError>(passwd_shadow::account_state(letter, expiry, today))
            });
            let passed = day.parse::<u64>().is_ok_and(|d| d >= 1 && d <= today);
            let want = if letter == "L" && passed {
                "locked"
            } else {
                "unlocked"
            };
            prop_assert_eq!(state, Ok(want), "{}", input);
            Ok(())
        },
    );
}

// --- Configuration files ----------------------------------------------------------------------

/// A line that sets the key to a number or a word, and the value that the program uses.
fn setting(id: &str, key: &str, n: u32, word: &str) -> (String, String) {
    let yes_no = |yes: bool| if yes { "yes" } else { "no" };
    let same = |line: String, value: &dyn ToString| (line, value.to_string());
    match (id, key) {
        ("login_defs", "ENCRYPT_METHOD") => same(format!("{key}\t{word}"), &word),
        ("login_defs", "UMASK") => {
            let mask = format!("{:03o}", n & 0o777);
            (format!("{key} 0{mask}"), mask)
        }
        ("login_defs", _) => same(format!("  {key} \"{n}\""), &n),
        ("useradd_defaults", _) => same(format!("{key}={n}"), &n),
        ("pwquality", "enforce_for_root") | ("faillock", "audit" | "even_deny_root") => {
            (format!(" {key} # {word}"), "present".to_string())
        }
        ("pwquality" | "faillock", _) => same(format!("{key} = {n}"), &n),
        ("journald", "Storage") => (format!("[Journal]\n{key}=volatile"), "volatile".to_string()),
        ("journald", _) => (
            format!(
                "[Journal]\n{key} = {}",
                if n.is_multiple_of(2) { "on" } else { "FALSE" }
            ),
            yes_no(n.is_multiple_of(2)).to_string(),
        ),
        ("coredump", "Storage") => (format!("[Coredump]\n{key}=none"), "none".to_string()),
        ("coredump", _) => (
            format!("[Coredump]\n{key}={}K", n + 1),
            format!("{}K", n + 1),
        ),
        ("timesyncd", _) => same(
            format!("[Time]\n{key}={word}.example"),
            &format!("{word}.example"),
        ),
        ("chrony", "server") => same(
            format!("Server {word}.example iburst"),
            &format!("{word}.example"),
        ),
        ("chrony", "user") => same(format!("user {word}"), &word),
        ("chrony", _) => same(format!("pool a.example maxpoll {}", n % 24), &(n % 24)),
        ("auditd", "max_log_file") => same(format!("{key} = {n}"), &n),
        ("auditd", "num_logs") => same(format!("{key} = {}", n % 1000), &(n % 1000)),
        ("auditd", "admin_space_left" | "space_left") if n.is_multiple_of(2) => {
            same(format!("{key} = 0{}%", n % 100), &format!("{}%", n % 100))
        }
        ("auditd", "admin_space_left" | "space_left") => same(format!("{key} = {n}"), &n),
        ("auditd", "local_events" | "write_logs") => {
            let value = yes_no(n.is_multiple_of(2));
            same(format!("{key} = {}", value.to_uppercase()), &value)
        }
        ("auditd", "log_file") => {
            let path = format!("/srv/{}/{word}.log", word.to_uppercase());
            same(format!("{key} = {path}"), &path)
        }
        ("auditd", _) => {
            let word = ["ignore", "syslog", "suspend"][n as usize % 3];
            let line = format!("{} = {}", key.to_uppercase(), word.to_uppercase());
            same(line, &word)
        }
        ("rsyslog", "input_imtcp") => (
            format!("input(type=\"imtcp\" port=\"{n}\")"),
            "present".to_string(),
        ),
        ("rsyslog", "input_imudp") => (format!("$UDPServerRun {n}"), "present".to_string()),
        ("rsyslog", "input_imptcp") => (format!("$InputPTCPServerRun {n}"), "present".to_string()),
        ("rsyslog", "input_imrelp") => (format!("$InputRELPServerRun {n}"), "present".to_string()),
        ("rsyslog", "input_imgssapi") => (format!("$InputGSSServerRun {n}"), "present".to_string()),
        ("rsyslog", "input_imdtls" | "input_imczmq") => {
            let module = key.trim_start_matches("input_");
            (
                format!("input(type=\"{module}\" port=\"{n}\")"),
                "present".to_string(),
            )
        }
        ("rsyslog", "action_forward") => {
            (format!("*.* @@{word}.example:{n}"), "present".to_string())
        }
        // The mode counts only when an action makes a file with it.
        ("rsyslog", "$FileCreateMode") => (
            format!("{key} 0{:03o}\n*.* /w/a", n & 0o777),
            format!("0{:03o}", n & 0o777),
        ),
        ("ssh_client", _) => same(
            format!("Host *\n  {key} {word}-ctr"),
            &format!("{word}-ctr"),
        ),
        ("aide", _) => (format!("{key} p+i+{word}"), "present".to_string()),
        ("journal_upload", _) => (
            format!("[Upload]\n{key}=https://user:{SECRET}@{word}.example/{SECRET}"),
            format!("https://{0}@{word}.example/{0}", pam::BLANKED),
        ),
        _ => panic!("{id} {key} has no form here"),
    }
}

/// The key of every file, with comments around it and an earlier line that it replaces.
#[test]
fn config_the_value_that_the_program_uses() {
    let word = "[a-z]{1,8}";
    let comments = &["# comment", "#", "", "# minlen = 1"];
    let strategy = (
        0..CONFIG_KEYS.len(),
        0..10_000_u32,
        word,
        some_of(comments),
        any::<bool>(),
    );
    // Each case reads one key, so all keys come up often enough.
    check(CASES * 8, strategy, |(i, n, word, comments, earlier)| {
        let (id, key) = CONFIG_KEYS[i];
        let (line, want) = setting(id, key, n, &word);
        let mut lines = comments.clone();
        // These add up over their lines, or take the first one.
        let last_counts = !matches!(id, "ssh_client" | "chrony" | "rsyslog" | "timesyncd");
        if earlier && last_counts {
            lines.insert(0, setting(id, key, n + 1, "zz").0);
        }
        lines.push(line);
        lines.extend(comments);
        let mut text = lines.join("\n");
        // auditd passes over a last line without a line feed.
        if id == "auditd" {
            text.push('\n');
        }
        let texts = Texts {
            main: Some(text.clone()),
            drop_ins: Vec::new(),
            aide_version: None,
        };
        let file = config_file(id).expect("a file of the table");
        let got = fact(Fact::ConfigValue, &text, || {
            value(file, key, &texts, &mut |_| Ok(Vec::new()))
        });
        prop_assert_eq!(got, Ok(want), "{} {}: {}", id, key, text);
        Ok(())
    });
}

#[test]
fn config_a_line_that_the_program_refuses_is_an_error() {
    let refused = &[
        ("pwquality", "minlen", "minlen = 8", "minlenn = 8"),
        ("pwquality", "minlen", "minlen = 8", "difok = x"),
        (
            "auditd",
            "max_log_file",
            "max_log_file = 8",
            "max_log_file 8",
        ),
        ("auditd", "max_log_file", "max_log_file = 8", "num_logs"),
        ("auditd", "num_logs", "num_logs = 5", "num_logs = 1000"),
        (
            "auditd",
            "admin_space_left",
            "admin_space_left = 50",
            "admin_space_left = 100%",
        ),
        ("auditd", "write_logs", "write_logs = yes", "write_logs = 0"),
        (
            "auditd",
            "local_events",
            "local_events = yes",
            "local_events no",
        ),
        (
            "auditd",
            "log_file",
            "log_file = /srv/a.log",
            "log_file = a.log",
        ),
        (
            "auditd",
            "space_left",
            "space_left = 75",
            "space_left\t= 75",
        ),
        ("chrony", "server", "server a.example", "server"),
        ("chrony", "user", "user _chrony", "user a b"),
        ("ssh_client", "Ciphers", "Ciphers a", "Ciphers a b"),
        (
            "rsyslog",
            "input_imtcp",
            "input(type=\"imtcp\")",
            "input(type=\"imtcp",
        ),
        ("journald", "Storage", "[Journal]\nStorage=none", "[Journal"),
    ][..];
    let strategy = (select(refused), 0..=NOISE, 0..=NOISE);
    check(CASES, strategy, |((id, key, good, bad), before, after)| {
        let mut text = [vec![good; before], vec![bad], vec![good; after]]
            .concat()
            .join("\n");
        if id == "auditd" {
            text.push('\n');
        }
        let texts = Texts {
            main: Some(text.clone()),
            drop_ins: Vec::new(),
            aide_version: None,
        };
        let file = config_file(id).expect("a file of the table");
        let got = fact(Fact::ConfigValue, &text, || {
            value(file, key, &texts, &mut |_| Ok(Vec::new()))
        });
        prop_assert!(got.is_err(), "{:?}: {}", got, text);
        Ok(())
    });
}

// --- limits -----------------------------------------------------------------------------------

#[test]
fn limits_the_last_line_for_everyone_counts() {
    let line = (
        select(&["*", "root", "@adm", "1000:"][..]),
        select(&["hard", "-", "soft", "HARD"][..]),
        select(&["core", "nofile", "CORE"][..]),
        prop_oneof![
            (0..5000_u32).prop_map(|n| n.to_string()),
            Just("unlimited".to_string())
        ],
        select(&["", " # comment", "\t"][..]),
    );
    let file = vec(line, 0..LINES);
    check(CASES, vec(file, 1..4), |files| {
        let mut want = "unset".to_string();
        let mut texts = Vec::new();
        for file in files {
            let mut text = String::new();
            for (domain, kind, item, value, end) in file {
                text += &format!("{domain}\t{kind} {item}  {value}{end}\n");
                if domain == "*" && kind != "soft" && item.eq_ignore_ascii_case("core") {
                    want = value;
                }
            }
            texts.push(text);
        }
        let input = texts.join("--- next\n");
        let got = fact(Fact::Limits, &input, || limits::hard_limit("core", &texts));
        prop_assert_eq!(got, Ok(want), "{}", input);
        Ok(())
    });
}

// --- The kernel, its modules and AppArmor -----------------------------------------------------

/// The exact lines of the key are the only ones that count when there is one, else the patterns.
#[test]
fn sysctl_d_the_line_that_counts() {
    let line = (
        select(
            &[
                "net.ipv4.conf.lo.tag",
                "net/ipv4/conf/lo/tag",
                "net.ipv4.conf.*.tag",
                "net.ipv4.conf.all.tag",
                "net.*.tag",
            ][..],
        ),
        select(&["=", " = ", "  =\t"][..]),
        // Each value is another one, so no line repeats an earlier one.
        select(&["", "  ", "-"][..]),
    );
    let lines = vec(line, 0..LINES);
    check(CASES, (lines, 0..LINES), |(lines, cut)| {
        let (mut exact, mut pattern) = (None, None);
        let mut texts = vec![String::new(), String::new()];
        for (i, (key, equals, start)) in lines.into_iter().enumerate() {
            let text = &mut texts[usize::from(i >= cut)];
            *text += &format!("# a comment = 1\n{start}{key}{equals}{i}\n");
            match key {
                "net.ipv4.conf.lo.tag" | "net/ipv4/conf/lo/tag" => exact = Some(i),
                "net.ipv4.conf.*.tag" => pattern = Some(i),
                _ => {}
            }
        }
        let want = exact.or(pattern).map_or("unset".into(), |i| i.to_string());
        let input = texts.join("--- next\n");
        let got = fact(Fact::SysctlPersisted, &input, || {
            sysctl_d::persisted("net.ipv4.conf.lo.tag", &texts)
        });
        prop_assert_eq!(got, Ok(want), "{}", input);
        Ok(())
    });
}

#[test]
fn cmdline_the_last_use_counts() {
    let word = prop_oneof![
        select(&["ro", "quiet", "x=\"a audit=9\"", "audits=1", "root=LABEL=a"][..])
            .prop_map(|w| (w.to_string(), None)),
        (0..100_u32).prop_map(|n| (format!("audit={n}"), Some(n.to_string()))),
        (0..100_u32).prop_map(|n| (format!("audit=\"{n} b\""), Some(format!("{n} b")))),
        Just(("audit".to_string(), Some("present".to_string()))),
    ];
    let words = vec((word, select(&[" ", "  ", "\t"][..])), 0..LINES);
    check(CASES, words, |words| {
        let mut want = "absent".to_string();
        let mut text = String::new();
        for ((word, value), blank) in words {
            text += &format!("{word}{blank}");
            want = value.unwrap_or(want);
        }
        let got = fact(Fact::KernelCmdline, &text, || {
            Ok(cmdline::parameter("audit", &text))
        });
        prop_assert_eq!(got, Ok(want), "{}", text);
        Ok(())
    });
}

/// The module can load when its own line is there, whatever stands around it. An unknown line is
/// an error.
#[test]
fn modprobe_d_an_own_line_is_seen() {
    let lines = some_of(&[
        "insmod /lib/modules/6.8/a.ko.zst ",
        "insmod /lib/modules/6.8/b-c.ko key=1 ",
        "builtin d",
        "install /bin/false ",
    ]);
    let own = select(&["insmod /lib/modules/6.8/x-y.ko.xz ", "strange x_y"][..]);
    check(
        CASES,
        (lines, own, any::<Index>()),
        |(mut lines, own, at)| {
            lines.insert(at.index(lines.len() + 1), own.to_string());
            let text = lines.join("\n") + "\n";
            let got = read("state", &text, || modprobe_d::state("x_y", &text));
            if own.starts_with("insmod") {
                prop_assert_eq!(got, Ok("loadable"), "{}", text);
            } else {
                prop_assert!(got.is_err(), "{:?}: {}", got, text);
            }
            Ok(())
        },
    );
}

/// Each count is in the value, or the read is an error: a line that is missing, that is there twice
/// or that has no number is never a 0.
#[test]
fn apparmor_has_every_count() {
    let numbers = (0..500_u32, 0..500_u32, 0..500_u32);
    let fault = select(&["none", "missing", "doubled", "no number"][..]);
    let names = some_of(&["   /usr/bin/man", "   9 profiles are in enforce mode."]);
    check(
        CASES,
        (numbers, fault, 0..3_usize, names),
        |((enforce, complain, unconfined), fault, i, names)| {
            let mut lines = vec![
                format!("{enforce} profiles are in enforce mode."),
                format!("{complain} profiles are in complain mode."),
                format!("{unconfined} processes are unconfined but have a profile defined."),
            ];
            match fault {
                "missing" => drop(lines.remove(i)),
                "doubled" => lines.push(lines[i].clone()),
                "no number" => lines[i].insert(0, 'x'),
                _ => {}
            }
            lines.splice(1..1, names);
            let text = lines.join("\n") + "\n";
            let got = fact(Fact::Apparmor, &text, || apparmor::counts(&text));
            if fault == "none" {
                let want = format!("enabled {enforce} {complain} {unconfined}");
                prop_assert_eq!(got, Ok(want), "{}", text);
            } else {
                prop_assert!(got.is_err(), "{:?}: {}", got, text);
            }
            Ok(())
        },
    );
}

// --- audit rules and mounts -------------------------------------------------------------------

/// Each rule of a ruleset that is gone counts, whatever the order and the other lines are.
#[test]
fn every_missing_audit_rule_counts() {
    let noise = || {
        some_of(&[
            "# -a never,task",
            "",
            "-b 8192",
            "-w /srv/a -p wa -k a",
            "-a always,exit -F arch=b64 -S ptrace -k b",
            "-a never,user -F subj_type=crond_t",
        ])
    };
    let table = select(AUDIT_RULES);
    let strategy = (table, any::<[bool; 32]>(), any::<Index>(), noise());
    check(CASES, strategy, |((name, table), kept, turn, noise)| {
        // A rule that is there twice is refused.
        let mut lines = noise;
        lines.sort();
        lines.dedup();
        let mut missing = 0;
        for (rule, kept) in table.iter().zip(kept) {
            if kept {
                lines.push(format!("{rule} -k {SECRET}"));
            } else {
                missing += 1;
            }
        }
        if !lines.is_empty() {
            let turn = turn.index(lines.len());
            lines.rotate_left(turn);
        }
        let text = lines.join("\n");
        let got = fact(Fact::AuditRulesetPersisted, &text, || {
            audit_rules::ruleset(
                name,
                Arch::X86_64,
                &audit_rules::rules(&text, Arch::X86_64)?,
            )
        });
        let want = match missing {
            0 => "complete".to_string(),
            n => format!("missing {n}"),
        };
        prop_assert_eq!(got, Ok(want), "{} {}", name, text);
        Ok(())
    });
}

/// The options of a mount print, each at its place and with no value, whichever of the three
/// sources has them.
#[test]
fn every_mount_option_prints() {
    let secret = format!("password={SECRET}");
    let options = vec![
        ("rw".to_string(), "rw"),
        ("nodev".to_string(), "nodev"),
        ("noexec".to_string(), "noexec"),
        ("x-systemd.growfs".to_string(), "x-systemd.growfs"),
        ("size=10%".to_string(), "<blanked>"),
        ("nodev=1".to_string(), "<blanked>"),
        (secret, "<blanked>"),
    ];
    let strategy = (
        vec(select(options), 1..LINES),
        some_of(&["/a tmpfs rw", "/dev/shm/a tmpfs ro", "/b ext4 ro"]),
    );
    check(CASES, strategy, |(options, before)| {
        let mut given: Vec<&str> = Vec::new();
        let mut want: Vec<&str> = Vec::new();
        for (option, printed) in &options {
            // The later one of two equal flags with an opposite is the one that prints.
            if ["nodev", "noexec"].contains(printed) {
                want.retain(|earlier| earlier != printed);
            }
            given.push(option);
            want.push(printed);
        }
        let (given, want) = (given.join(","), want.join(","));
        let mut text = format!("2 1 / ext4 rw\n3 2 /dev/shm tmpfs {given}\n");
        for (line, id) in before.iter().zip(4..) {
            text += &format!("{id} 2 {line}\n");
        }
        let got = fact(Fact::Mount, &text, || findmnt::mount(&text, "/dev/shm"));
        prop_assert_eq!(got, Ok(format!("tmpfs {want}")), "{}", text);
        let text = format!("# x\ntmpfs / tmpfs ro 0 0\ntmpfs /dev/shm tmpfs {given} 0 0\n");
        let got = fact(Fact::MountPersisted, &text, || fstab::dev_shm(&text));
        prop_assert_eq!(got.as_ref(), Ok(&want), "{}", text);
        let text = format!(
            "# /etc/systemd/system/a.mount\n[Mount]\nOptions=ro\n\n# /etc/systemd/system/a.mount.d/a.conf\n[Mount]\nOptions={given}\n"
        );
        let got = fact(Fact::MountPersisted, &text, || {
            systemd_cat::mount_options(&text)
        });
        prop_assert_eq!(got, Ok(want), "{}", text);
        Ok(())
    });
}

// --- systemd, dpkg, apt, os-release, approvers and cgroup -------------------------------------

#[test]
fn units_are_not_missing() {
    let unit = (
        select(&["loaded", "not-found", "masked"][..]),
        select(&["enabled", "disabled", ""][..]),
        select(&["active", "inactive", "failed", "activating"][..]),
    );
    let place = 0..3_usize;
    check(
        CASES,
        (unit, place, select(&["none", "missing", "doubled"][..])),
        |(unit, i, fault)| {
            let (load, file, active) = unit;
            let mut lines = vec![
                format!("LoadState={load}"),
                format!("UnitFileState={file}"),
                format!("ActiveState={active}"),
            ];
            lines.rotate_left(i);
            match fault {
                "missing" => drop(lines.remove(0)),
                "doubled" => lines.push(lines[0].clone()),
                _ => {}
            }
            let text = lines.join("\n") + "\n";
            let got = fact(Fact::Unit, &text, || systemd_show::unit(&text));
            if fault != "none" {
                prop_assert!(got.is_err(), "{:?} {}", got, text);
            } else if load == "not-found" && active == "inactive" {
                prop_assert_eq!(got, Ok("not-found".to_string()));
            } else {
                let file = if file.is_empty() { "-" } else { file };
                prop_assert_eq!(got, Ok(format!("{file} {active}")));
            }
            Ok(())
        },
    );
}

#[test]
fn active_units_have_a_line_each() {
    let unit = (
        "[a-z]{1,8}",
        select(&["simple", "forking", ""][..]),
        0..100_u32,
    );
    check(CASES, vec(unit, 1..LINES), |mut units| {
        units.sort();
        units.dedup_by(|a, b| a.0 == b.0);
        // systemctl prints them in an order of its own.
        units.reverse();
        let block = |(name, kind, restarts): &(String, &str, u32)| {
            format!(
                "Type={kind}\nNRestarts={restarts}\nId={name}.service\nActiveState=active\nSubState=running\n"
            )
        };
        let text = units.iter().map(block).collect::<Vec<_>>().join("\n");
        let got = fact(Fact::ActiveUnits, &text, || {
            systemd_show::active_units(&text)
        });
        let mut names: Vec<String> = units.iter().map(|u| format!("{}.service", u.0)).collect();
        names.sort();
        let listed = got.map(|value| {
            let first = |line: &str| line.split(' ').next().unwrap_or_default().to_string();
            value.lines().map(first).collect::<Vec<_>>()
        });
        prop_assert_eq!(listed, Ok(names), "{}", text);
        Ok(())
    });
}

#[test]
fn an_installed_package_has_its_version() {
    let state = select(
        &[
            "installed",
            "triggers-pending",
            "triggers-awaited",
            "half-configured",
            "unpacked",
        ][..],
    );
    let other = some_of(&["not-installed ", "config-files 1.0", ""]);
    let version = "([0-9]:)?[0-9][a-z0-9.+~]{0,8}(-[0-9][a-z0-9.+~]{0,4})?";
    check(
        CASES,
        (state, other, version, any::<bool>()),
        |(state, other, version, last)| {
            let mut lines = other;
            let at = if last { lines.len() } else { 0 };
            lines.insert(at, format!("{state} {version}"));
            let text = lines.join("\n") + "\n";
            let got = fact(Fact::PackageVersion, &text, || {
                dpkg_status::package_version(&text).map(|v| v.value().to_string())
            });
            prop_assert_eq!(got, Ok(version), "{}", text);
            Ok(())
        },
    );
}

/// Each package that is on the disk has its line, whether the status file or the journal has it.
#[test]
fn every_installed_package_has_its_line() {
    let states = &["installed", "unpacked", "half-configured", "config-files"][..];
    let sources = &[("", ""), ("src", ""), ("src", "2.0-1")][..];
    let package = (
        "[a-z][a-z0-9+.-]{1,8}",
        select(&["all", "amd64"][..]),
        "([0-9]:)?[0-9][a-z0-9.+~]{0,8}",
        select(states),
        select(sources),
    );
    let strategy = (vec(package, 1..LINES), any::<Index>());
    check(CASES, strategy, |(mut packages, cut)| {
        packages.sort();
        packages.dedup_by(|a, b| a.0 == b.0);
        let mut entries = Vec::new();
        let mut want = Vec::new();
        for (name, architecture, version, state, (source, source_version)) in &packages {
            let field = match (*source, *source_version) {
                ("", _) => String::new(),
                (source, "") => format!("Source: {source}\n"),
                (source, version) => format!("Source: {source} ({version})\n"),
            };
            entries.push(format!(
                "Package: {name}\nStatus: install ok {state}\n{field}Architecture: {architecture}\nVersion: {version}\nDescription: a\n b\n"
            ));
            if *state != "config-files" {
                let source = if source.is_empty() { name } else { *source };
                let from = if source_version.is_empty() {
                    version
                } else {
                    *source_version
                };
                want.push(format!(
                    "{name} {architecture} {version} {source} {from} {state}"
                ));
            }
        }
        let journal = entries.split_off(cut.index(entries.len() + 1));
        let status = entries.join("\n");
        let input = format!("{status}\n--- journal\n{}", journal.join("\n"));
        let got = fact(Fact::PackageVersions, &input, || {
            dpkg_status::package_versions(&status, &journal)
        });
        if want.is_empty() {
            prop_assert!(got.is_err(), "{:?} {}", got, input);
        } else {
            prop_assert_eq!(got, Ok(want.join("\n")), "{}", input);
        }
        Ok(())
    });
}

/// Each package that a list has is found, and one with another version is not.
#[test]
fn every_package_of_a_list_is_found() {
    let package = (
        "[a-z][a-z0-9+.-]{1,8}",
        select(&["all", "amd64"][..]),
        "([0-9]:)?[0-9][a-z0-9.+~]{0,8}",
        any::<bool>(),
        some_of(&[
            "Source: a (1)",
            "Description: a",
            " Version: 1",
            "Tag: a::b,",
            " c::d",
        ]),
    );
    let strategy = (vec(package, 1..LINES), 1..100_usize);
    check(CASES, strategy, |(mut packages, piece)| {
        packages.sort();
        packages.dedup_by(|a, b| a.0 == b.0);
        let (mut installed, mut want, mut list) = (Vec::new(), Vec::new(), String::new());
        for (name, architecture, version, same, others) in &packages {
            installed.push(format!(
                "{name} {architecture} {version} {name} 1 installed"
            ));
            let (listed, origin) = match same {
                true => (version.clone(), "distribution"),
                false => (format!("{version}.1"), "other"),
            };
            want.push(format!("{name} {architecture} {version} {origin}"));
            list += &format!("Package: {name}\n");
            others.iter().for_each(|line| list += &format!("{line}\n"));
            list += &format!("Architecture: {architecture}\nVersion: {listed}\n\n");
        }
        let installed = installed.join("\n");
        let got = fact(Fact::PackageOrigins, &list, || {
            package_origins(&installed, &list, piece)
        });
        prop_assert_eq!(got, Ok(want.join("\n")), "{}", list);
        Ok(())
    });
}

/// Each enabled source has its line, in both forms of a file, and no line holds a password, a
/// token in a path or the text of a comment.
#[test]
fn every_enabled_source_has_its_line() {
    let hidden_path = format!("https://mirror.example/{SECRET}/debian");
    let password = format!("https://user:{SECRET}@mirror.example/debian");
    let uris = vec![
        (
            "http://deb.debian.org/debian".to_string(),
            "http://deb.debian.org/debian",
        ),
        ("file:/srv/packages".to_string(), "file:/srv/packages"),
        (hidden_path, "https://mirror.example/***"),
        (password, "https://***@mirror.example/***"),
    ];
    let source = (
        select(&["deb", "deb-src"][..]),
        select(uris),
        "[a-z]{1,8}(-updates)?",
        vec("[a-z]{1,8}", 1..4),
        any::<bool>(),
    );
    let strategy = (vec(source, 1..LINES), any::<bool>());
    check(CASES, strategy, |(sources, one_line)| {
        let mut text = String::new();
        let mut want = Vec::new();
        for (kind, (uri, printed), suite, components, on) in &sources {
            let components = components.join(" ");
            text += &if one_line {
                let off = if *on { "" } else { "# " };
                format!("{off}{kind} [arch=amd64] {uri} {suite} {components} # {SECRET}\n")
            } else {
                let on = if *on { "yes" } else { "no" };
                format!(
                    "# {SECRET}\nTypes: {kind}\nURIs: {uri}\nSuites: {suite}\nComponents: {components}\nEnabled: {on}\n\n"
                )
            };
            if *on {
                let components = components.replace(' ', ",");
                want.push(format!("{kind} {printed} {suite} {components}"));
            }
        }
        if want.is_empty() {
            want.push("none".to_string());
        }
        let format = if one_line {
            Format::OneLine
        } else {
            Format::Deb822
        };
        let files = [(format, text)];
        let got = fact(Fact::AptSources, &files[0].1, || apt_sources(&files));
        prop_assert_eq!(got, Ok(want.join("\n")), "{}", files[0].1);
        Ok(())
    });
}

#[test]
fn os_release_has_the_id_and_the_version() {
    let quote = || select(&["", "\"", "'"][..]);
    let noise = || {
        some_of(&[
            "NAME=\"Debian\"",
            "# ID=x",
            " ID=x",
            "ID_LIKE=debian",
            "VERSION=\"13 (a)\"",
            "",
        ])
    };
    let key = ("[a-z]{1,8}", quote(), "[0-9]{1,2}(\\.[0-9]{2})?", quote());
    check(
        CASES,
        (key, noise(), noise(), any::<bool>()),
        |(key, before, after, twice)| {
            let (id, q, version, p) = key;
            let own = [
                format!("ID={q}{id}{q}"),
                format!("VERSION_ID={p}{version}{p}"),
            ];
            let mut lines = [before, own.to_vec(), after].concat();
            if twice {
                lines.push(format!("ID={id}"));
            }
            let text = lines.join("\n") + "\n";
            let got = fact(Fact::OsRelease, &text, || {
                os_release::parse(&text).map(|v| v.value())
            });
            // The gateway takes the family from `parse`, and the helper from `id`.
            let alone = read("id", &text, || os_release::id(&text));
            prop_assert_eq!(alone, (!twice).then_some(id.as_str()), "{}", text);
            if twice {
                prop_assert!(got.is_err(), "{:?} {}", got, text);
            } else {
                prop_assert_eq!(got, Ok(format!("{id} {version}")), "{}", text);
            }
            Ok(())
        },
    );
}

/// The keys of the fixture under new ids: a key and an id each stand once in a good file.
#[test]
fn approvers_every_key_is_in_the_list() {
    let fixture = texts("approvers", |name| name == "two-keys").concat();
    let keys: Vec<String> = fixture
        .lines()
        .filter(|line| line.contains("ssh-ed25519"))
        .map(|line| {
            line.split(' ')
                .skip(1)
                .take(2)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect();
    let entry = (
        0..keys.len(),
        "[a-c]{1,2}",
        select(&["", " a comment", "\n# line"][..]),
    );
    check(CASES, vec(entry, 0..4), |entries| {
        let line = |(key, id, end): &(usize, String, &str)| format!("{id} {}{end}\n", keys[*key]);
        let text: String = entries.iter().map(line).collect();
        let got = read("approvers", &text, || approvers::parse(text.as_bytes()));
        let ids: BTreeMap<&str, usize> = entries.iter().map(|e| (e.1.as_str(), e.0)).collect();
        let once: BTreeSet<usize> = entries.iter().map(|e| e.0).collect();
        if ids.len() < entries.len() || once.len() < entries.len() {
            prop_assert!(got.is_err(), "{}", text);
            return Ok(());
        }
        let Ok(got) = got else {
            return Err(TestCaseError::fail(format!("{got:?} {text}")));
        };
        let value = approvers::approver_keys_value(&got);
        let listed: Vec<&str> = value.lines().filter_map(|l| l.split(' ').next()).collect();
        let want: Vec<&str> = match entries.is_empty() {
            true => vec!["none"],
            false => entries.iter().map(|e| e.1.as_str()).collect(),
        };
        prop_assert_eq!(listed, want, "{}", text);
        Ok(())
    });
}

/// A service chooses the folders inside its own, so only the outermost unit counts.
#[test]
fn a_service_cannot_take_another_name() {
    let part = || "[a-z@:._-]{1,8}(\\.slice|\\.service|\\.scope|\\.socket)?";
    let kinds = select(&[".service", ".scope", ".socket"][..]);
    check(
        CASES,
        (
            vec("[a-z-]{1,8}\\.slice", 0..3),
            "[a-z@-]{1,9}",
            kinds,
            vec(part(), 0..3),
        ),
        |(outer, name, kind, inner)| {
            let unit = format!("{name}{kind}");
            let path = [outer, vec![unit.clone()], inner].concat().join("/");
            let text = format!("/{path}");
            prop_assert_eq!(
                read("cgroup", &text, || cgroup::unit(&text)),
                Some(unit.as_str())
            );
            Ok(())
        },
    );
}

/// The bytes of a path without a line feed.
fn path_bytes() -> impl Strategy<Value = Vec<u8>> {
    vec(select(b"ab /\\#\t\xff".to_vec()), 0..6).prop_map(|name| [b"/", &name[..]].concat())
}

/// Each mount is in the list, with the bytes of its name.
#[test]
fn every_mount_is_in_the_list() {
    let mount = (path_bytes(), path_bytes(), vec(any::<bool>(), 0..3));
    check(CASES, vec(mount, 1..LINES), |built| {
        let escaped = |name: &[u8]| {
            let name = name.iter().map(|c| match c {
                b' ' | b'\t' | b'\\' | b'#' => format!("\\{c:03o}").into_bytes(),
                _ => vec![*c],
            });
            name.collect::<Vec<_>>().concat()
        };
        let mut text = Vec::new();
        for (id, (root, folder, optional)) in built.iter().enumerate() {
            text.extend(format!("{id} 1 8:{id} ").bytes());
            text.extend([&escaped(root)[..], b" ", &escaped(folder), b" rw"].concat());
            for shared in optional {
                text.extend(if *shared {
                    &b" shared:1"[..]
                } else {
                    b" master:2"
                });
            }
            text.extend(b" - ext4  rw\n");
        }
        let shown = String::from_utf8_lossy(&text).into_owned();
        let got = read("mounts", &shown, || mountinfo::mounts(&text)).unwrap();
        prop_assert_eq!(got.len(), built.len());
        for (mount, (root, folder, _)) in got.iter().zip(&built) {
            prop_assert_eq!((&mount.root, &mount.folder), (root, folder), "{}", shown);
        }
        Ok(())
    });
}

/// Each line of a file of dpkg is in the result, with the bytes of its path.
#[test]
fn every_path_of_dpkg_is_in_the_result() {
    check(
        CASES,
        vec((path_bytes(), any::<bool>()), 0..LINES),
        |built| {
            let text = |line: &dyn Fn(&[u8], bool) -> Vec<u8>| {
                let lines = built.iter().map(|(path, flag)| line(path, *flag));
                lines.collect::<Vec<_>>().concat()
            };
            let list = text(&|path, _| [path, b"\n"].concat());
            let want: Vec<&[u8]> = built.iter().map(|(path, _)| &path[..]).collect();
            let shown = String::from_utf8_lossy(&list).into_owned();
            let got = read("list_paths", &shown, || dpkg_info::list_paths(&list));
            prop_assert_eq!(got, Ok(want.clone()), "{}", shown);

            let sums = text(&|path, _| [&[b'a'; 32][..], b"  .", path, b"\n"].concat());
            let got = read("summed_paths", &shown, || dpkg_info::summed_paths(&sums));
            let owned: Vec<Vec<u8>> = want.iter().map(|path| path.to_vec()).collect();
            prop_assert_eq!(got, Ok(owned), "{}", shown);

            let output = text(&|path, content| {
                let columns: &[u8] = if content {
                    b"??5??????   "
                } else {
                    b"missing   c "
                };
                [columns, path, b"\n"].concat()
            });
            let got = read("verified", &shown, || dpkg_info::verified(&output)).unwrap();
            let content = |flag| match flag {
                true => dpkg_info::Difference::Content,
                false => dpkg_info::Difference::Other,
            };
            let differences = built.iter().map(|(path, flag)| (content(*flag), &path[..]));
            prop_assert_eq!(got, differences.collect::<Vec<_>>(), "{}", shown);

            let diverted = text(&|path, own| {
                let by: &[u8] = if own { b"\n:\n" } else { b"\ndash\n" };
                [path, b"\n", path, b".distrib", by].concat()
            });
            let got = read("diversions", &shown, || dpkg_info::diversions(&diverted)).unwrap();
            prop_assert_eq!(got.len(), built.len());
            for (diversion, (path, own)) in got.iter().zip(&built) {
                prop_assert_eq!(diversion.from, &path[..]);
                prop_assert_eq!(diversion.to, [path, &b".distrib"[..]].concat());
                prop_assert_eq!(diversion.by, (!own).then_some("dash"));
            }
            Ok(())
        },
    );
}

/// Each source of a database is in the result, and no action of it.
#[test]
fn every_source_of_nsswitch_is_in_the_result() {
    let source = (
        select(&["files", "ldap", "sss", "systemd"][..]),
        any::<bool>(),
    );
    check(CASES, vec(source, 1..LINES), |built| {
        let mut text = "# passwd: nis\ngroup: compat\npasswd:".to_string();
        for (name, action) in &built {
            text += &format!(" {name}{}", if *action { " [NOTFOUND=return]" } else { "" });
        }
        let got = read("sources", &text, || nsswitch::sources(&text, "passwd"));
        let want: Vec<&str> = built.iter().map(|(name, _)| *name).collect();
        prop_assert_eq!(got, Ok(want), "{}", text);
        Ok(())
    });
}
