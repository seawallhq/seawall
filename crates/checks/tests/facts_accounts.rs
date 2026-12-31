//! The checks of `accounts`, on values of their facts.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use checks::{Class, Fact, NoPlan, PlanInputs, ReadKey, State};
use protocol::parse::{FileMeta, config, login_shell, passwd_shadow, shell_settings};
use protocol::tables::{
    CHECK_ACCOUNT, FILES_ACCOUNT, FIX_FIREWALL_ACCOUNT, NEVER_NOLOGIN, READ_FIREWALL_ACCOUNT,
    READ_SSH_ACCOUNT,
};

use common::{
    NO_LOGIN_SHELLS, RELEASES, accounts::ACCOUNT_CHECKS, built_in, get, item, key, repo, state_of,
    state_of_value,
};

/// The rows of checks-library/accounts.toml by id, for the parts that the library API does not give.
fn accounts_file() -> BTreeMap<String, toml::Table> {
    let text = fs::read_to_string(repo().join("checks-library/accounts.toml")).unwrap();
    let area: toml::Table = toml::from_str(&text).unwrap();
    let rows = area["check"].as_array().unwrap().iter();
    rows.map(|row| row.as_table().unwrap().clone())
        .map(|row| (row["id"].as_str().unwrap().to_string(), row))
        .collect()
}

#[test]
fn the_account_checks_match_their_table() {
    let library = built_in();
    let rows = accounts_file();
    for (id, exposure, baseline, fix, read) in ACCOUNT_CHECKS {
        let check = get(&library, id);
        assert_eq!(check.area(), "accounts", "{id}");
        assert_eq!(check.exposure(), exposure, "{id}");
        let profiles: &[&str] = if baseline {
            &["baseline", "strict"]
        } else {
            &["strict"]
        };
        assert_eq!(check.profiles(), profiles, "{id}");
        assert_eq!(check.distributions(), RELEASES, "{id}");
        assert!(check.requires().is_empty(), "{id}");
        assert_eq!(check.retest(), "findings", "{id}");
        let reads: Vec<String> = check
            .needed_reads()
            .iter()
            .map(|k| {
                [&[k.fact.name().to_string()], &k.words[..]]
                    .concat()
                    .join(" ")
            })
            .collect();
        assert_eq!(reads.join(", "), read, "{id}");
        // No check becomes a plan: a person makes the change.
        let (class, refusal) = match fix {
            Some(_) => (Class::Reversible, NoPlan::NotYetAvailable),
            None => (Class::HumanOnly, NoPlan::HumanOnly),
        };
        assert_eq!(check.class(), class, "{id}");
        let step = rows[id].get("fix").and_then(|f| f["step"].as_str());
        assert_eq!(step, fix.map(|f| f.0.name()), "{id}");
        assert_eq!(check.setting(), fix.and_then(|f| f.1), "{id}");
        assert_eq!(check.no_plan(), Some(refusal), "{id}");
        assert_eq!(
            check.plan(&item("root", &["root"]), &PlanInputs::default()),
            Err(refusal),
            "{id}"
        );
    }
}

/// The states of the account checks on the files of the pinned image of each distribution, with the
/// two accounts of helper/install.md and the default account of cloud-init, are those of
/// checks-library/expected.
#[test]
fn the_account_checks_on_the_files_of_each_image() {
    let library = built_in();
    for name in RELEASES {
        let distribution = name.replace(' ', "-");
        let raw = |file: &str| {
            let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/range");
            fs::read_to_string(folder.join(format!("cat-{file}.clean.{distribution}"))).unwrap()
        };
        // cloud-init makes the default account of the image with useradd and locks its password.
        let user = name.split(' ').next().unwrap();
        let passwd = format!(
            "{}{user}:x:1000:1000::/home/{user}:/bin/bash\n",
            raw("passwd")
        );
        let shadow = format!("{}{user}:!:20809:0:99999:7:::\n", raw("shadow"));
        let accounts = passwd_shadow::passwd(&passwd).unwrap();
        let groups = passwd_shadow::group(&format!("{}{user}:x:1000:\n", raw("group"))).unwrap();
        let login_defs = raw("login-defs");
        // The mode that useradd gives a home folder: HOME_MODE, or without it 0777 less UMASK.
        let octal = |key: &str| {
            login_defs
                .lines()
                .filter_map(|line| line.strip_prefix(key))
                .find_map(|value| u32::from_str_radix(value.trim(), 8).ok())
        };
        let user_mode = octal("HOME_MODE").unwrap_or_else(|| 0o777 & !octal("UMASK").unwrap());
        let folder = |mode, uid, gid| FileMeta {
            kind: "directory",
            mode,
            uid,
            gid,
        };
        // The captured passwd files have the login folders of an earlier install guide, below
        // /var/lib. The stub gives them the owner and the mode that helper/install.md gives the login
        // folders now: root and 0750. The home of root is private. Every other home but that of the
        // default account is a folder of root, and /nonexistent is absent.
        let home = |path: &str| -> Result<Option<FileMeta>, passwd_shadow::HomeError> {
            Ok(match path {
                "/nonexistent" => None,
                "/root" => Some(folder(0o700, 0, 0)),
                _ if path == format!("/home/{user}") => Some(folder(user_mode, 1000, 1000)),
                _ if path.starts_with("/var/lib/seawall-") => Some(folder(0o750, 0, 0)),
                _ => Some(folder(0o755, 0, 0)),
            })
        };
        let accounts_value = passwd_shadow::accounts_value(
            &accounts,
            &passwd_shadow::AccountContext {
                shadow: &passwd_shadow::shadow(&shadow).unwrap(),
                groups: &groups,
                uid_min: shell_settings::uid_min(&login_defs).unwrap(),
                today: 20_900,
            },
            home,
        )
        .unwrap();
        for account in ["seawall-read", "seawall-write", user] {
            assert!(
                accounts_value.contains(&format!("\n{account} ")),
                "{name}: {account}"
            );
        }
        let root_path = shell_settings::root_path_value(
            &shell_settings::root_folders(&login_defs, &raw("etc-environment")).unwrap(),
            // Only the image of Ubuntu 22.04 has /snap/bin, and / belongs to root.
            |path| {
                let present = path != "/snap/bin" || name == "ubuntu 22.04";
                let kind = if present { "directory" } else { "absent" };
                Ok::<_, ()>((kind, folder(0o755, 0, 0)))
            },
            |uid| passwd_shadow::owner_name(&accounts, uid),
            |gid| passwd_shadow::group_name(&groups, gid),
        )
        .unwrap();
        // The fixture has a line "==> <path> <==" before each file.
        let mut files: BTreeMap<String, String> = raw("profile-d")
            .split("==> ")
            .skip(1)
            .map(|part| part.split_once(" <==\n").unwrap())
            .map(|(file, text)| (file.to_string(), text.to_string()))
            .collect();
        for (path, part) in [
            ("/etc/profile", "etc-profile"),
            ("/etc/bash.bashrc", "etc-bash-bashrc"),
            ("/root/.profile", "root-profile"),
            ("/root/.bashrc", "root-bashrc"),
        ] {
            files.insert(path.to_string(), raw(part));
        }
        let shell_settings_value = login_shell::shell_settings(&mut files).unwrap();
        let config_value = |id: &str, key: &str| {
            let texts = config::Texts {
                main: Some(match id {
                    "login_defs" => login_defs.clone(),
                    "useradd_defaults" => raw("useradd-defaults"),
                    _ => panic!("{id}"),
                }),
                ..config::Texts::default()
            };
            let file = protocol::tables::config_file(id).unwrap();
            config::value(file, key, &texts, &mut |_| panic!("an include")).unwrap()
        };
        let value = |key: &ReadKey| match key.fact {
            Fact::Accounts => accounts_value.clone(),
            Fact::Groups => passwd_shadow::groups_value(&groups).unwrap(),
            Fact::Shells => shell_settings::shells(&raw("etc-shells")),
            Fact::RootPath => root_path.clone(),
            Fact::ShellSettings => shell_settings_value.clone(),
            Fact::ConfigValue => config_value(&key.words[0], &key.words[1]),
            fact => panic!("{fact:?}"),
        };
        let expected =
            fs::read_to_string(repo().join(format!("checks-library/expected/{distribution}.toml")))
                .unwrap();
        let expected: toml::Table = toml::from_str(&expected).unwrap();
        for (id, ..) in ACCOUNT_CHECKS {
            let check = get(&library, id);
            let values: Vec<(ReadKey, String)> = check
                .needed_reads()
                .into_iter()
                .map(|read| {
                    let value = value(&read);
                    assert!(read.fact.can_print(&value), "{id}: {value}");
                    (read, value)
                })
                .collect();
            let values: Vec<(ReadKey, &str)> = values
                .iter()
                .map(|(read, value)| (read.clone(), value.as_str()))
                .collect();
            let (state, reason, items) = state_of(&check, name, &values);
            assert_eq!(reason, None, "{name} {id}");
            assert_eq!(
                Some(state.as_str()),
                expected["expected"][id].as_str(),
                "{name} {id}: {items:?}"
            );
        }
    }
}

/// The accounts that accounts-system-no-shell leaves out are those that `account_nologin` never
/// changes, by their whole name. The accounts of the services have no login shell, so a shell of one
/// is a finding.
#[test]
fn the_exceptions_of_the_system_accounts() {
    let check = &accounts_file()["accounts-system-no-shell"];
    let line = &check["read"][0]["finding_when"]["any_line"];
    let names: Vec<&str> = line["1"]["not_in"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    let mut never = NEVER_NOLOGIN.to_vec();
    // The accounts of the services have no shell.
    let services = [
        CHECK_ACCOUNT,
        FILES_ACCOUNT,
        READ_SSH_ACCOUNT,
        READ_FIREWALL_ACCOUNT,
        FIX_FIREWALL_ACCOUNT,
    ];
    never.retain(|name| !services.contains(name));
    assert_eq!(names, never);

    let line =
        |name: &str| format!("{name} 990 990 /bin/sh locked -1 -1 -1 -1 -1 no yes 0700 yes yes");
    let state = |value: &str| state_of_value("accounts-system-no-shell", Fact::Accounts, value);
    for name in names {
        assert_eq!(state(&line(name)), (State::Clean, vec![]), "{name}");
    }
    assert_eq!(
        state(&format!(
            "{}\n{}\n{}",
            line("seawall-files"),
            line("seawall-read"),
            line("seawall-read2")
        )),
        (
            State::Finding,
            vec!["seawall-files".to_string(), "seawall-read2".to_string()]
        )
    );
}

/// The login folders of Seawall's accounts belong to root. The fault: they are a finding on every
/// target, a folder of a third account or of the account itself is none, or a mode that opens one
/// of them to others is none.
#[test]
fn the_login_folders_of_seawall_belong_to_root() {
    for (name, home, finding) in [
        ("seawall-write", "0750 yes no", true),
        ("seawall-read", "0750 yes root", false),
        ("seawall-write", "0750 yes root", false),
        ("seawall-read", "0755 yes root", true),
        ("seawall-write", "0770 yes root", true),
        ("seawall-read", "0750 yes yes", true),
        ("seawall-write", "0750 yes yes", true),
        ("seawall-read", "unreadable yes -", true),
        ("seawall-read2", "0750 yes root", true),
    ] {
        let line = format!("{name} 990 990 /bin/sh locked -1 -1 -1 -1 -1 no yes {home}");
        let want = if finding {
            (State::Finding, vec![name.to_string()])
        } else {
            (State::Clean, vec![])
        };
        let got = state_of_value("accounts-home-owner-mode", Fact::Accounts, &line);
        assert_eq!(got, want, "{name} {home}");
    }
}

#[test]
fn every_spelling_of_no_login_shell() {
    // Each list of shells in the file is the same one.
    let rows = accounts_file();
    let mut lists = 0;
    for (id, row) in &rows {
        for read in row["read"].as_array().unwrap() {
            let shell = read["finding_when"]
                .get("any_line")
                .filter(|_| read["fact"].as_str() == Some("accounts"))
                .and_then(|line| line.get("4"));
            let Some(shell) = shell else { continue };
            let list = shell.get("in").or(shell.get("not_in")).unwrap();
            let list: Vec<&str> = list
                .as_array()
                .unwrap()
                .iter()
                .map(|shell| shell.as_str().unwrap())
                .collect();
            assert_eq!(list, NO_LOGIN_SHELLS, "{id}");
            lists += 1;
        }
    }
    assert_eq!(lists, 9);

    let finding = |name: &str| (State::Finding, vec![name.to_string()]);
    let clean = (State::Clean, vec![]);
    for shell in NO_LOGIN_SHELLS
        .into_iter()
        .chain(["/bin/sh", "/opt/nologin"])
    {
        let login = !NO_LOGIN_SHELLS.contains(&shell);
        // A system account with a password, whose home folder has the given mode and owner.
        let state = |id: &str, home: &str| {
            let line = format!("svc 990 990 {shell} set 1 365 7 30 -1 no yes {home}");
            state_of_value(id, Fact::Accounts, &line)
        };
        for (id, home) in [
            ("accounts-home-exists", "absent yes -"),
            ("accounts-home-exists", "unreadable yes -"),
            ("accounts-home-owner-mode", "0700 yes no"),
            ("accounts-home-owner-mode", "0777 yes yes"),
            ("accounts-home-owner-mode", "unreadable yes -"),
            ("accounts-system-no-shell", "0700 yes yes"),
        ] {
            let want = if login { finding("svc") } else { clean.clone() };
            assert_eq!(state(id, home), want, "{id} {shell} {home}");
        }
        let want = if login { clean.clone() } else { finding("svc") };
        let id = "accounts-invalid-shell-locked";
        assert_eq!(state(id, "0700 yes yes"), want, "{id} {shell}");
        let want = if shell.ends_with("nologin") && !login {
            finding(shell)
        } else {
            clean.clone()
        };
        let value = format!("/bin/bash\n{shell}");
        let id = "accounts-nologin-not-in-shells";
        assert_eq!(state_of_value(id, Fact::Shells, &value), want, "{shell}");
    }
    // The check service cannot look at a home in a closed folder, so nothing is known to be wrong.
    let closed = "svc 990 990 /bin/sh set 1 365 7 30 -1 no yes closed yes -";
    for id in ["accounts-home-exists", "accounts-home-owner-mode"] {
        assert_eq!(state_of_value(id, Fact::Accounts, closed), clean, "{id}");
    }
    let id = "accounts-nologin-not-in-shells";
    assert_eq!(state_of_value(id, Fact::Shells, "none"), clean);
}

/// The faults: a home folder behind an automount that is not mounted counts as a wrong one or as a right one,
/// or it hides the wrong one of another account.
#[test]
fn a_home_that_is_not_mounted_is_neither_a_finding_nor_clean() {
    let line = |name: &str, shell: &str, home: &str| {
        format!("{name} 1000 1000 {shell} set 1 365 7 30 -1 no yes {home}")
    };
    let idle = line("ann", "/bin/sh", "not-mounted no -");
    for (id, bad) in [
        ("accounts-home-exists", "absent no -"),
        ("accounts-home-owner-mode", "0777 no yes"),
    ] {
        let state = |lines: &[&String]| {
            let value = lines.iter().map(|l| l.as_str()).collect::<Vec<_>>();
            let reads = [(key(Fact::Accounts, &[]), &*value.join("\n"))];
            state_of(&get(&built_in(), id), "debian 13", &reads)
        };
        let unknown = (State::CheckFailed, Some("cannot_tell".to_string()), vec![]);
        assert_eq!(state(&[&idle]), unknown, "{id}");
        let good = line("eve", "/bin/sh", "0700 no yes");
        assert_eq!(state(&[&good, &idle]), unknown, "{id}");
        let no_login = line("svc", "/usr/sbin/nologin", "not-mounted no -");
        let clean = (State::Clean, None, vec![]);
        assert_eq!(state(&[&no_login, &good]), clean, "{id}");
        let finding = (State::Finding, None, vec!["bob".to_string()]);
        assert_eq!(
            state(&[&idle, &line("bob", "/bin/sh", bad)]),
            finding,
            "{id}"
        );
    }
}

#[test]
fn members_and_primary_users_of_the_shadow_group() {
    let check = get(&built_in(), "accounts-shadow-group-empty");
    let ann = |uid: u32, gid: u32| {
        format!("ann {uid} {gid} /bin/bash set 1 365 7 30 -1 no yes 0700 no yes")
    };
    for (members, account, want) in [
        ("-", ann(1000, 1000), &[][..]),
        // The user id 42 is not the group.
        ("-", ann(42, 1000), &[]),
        ("-", ann(1000, 42), &["ann"]),
        ("ann", ann(1000, 1000), &["shadow"]),
        ("bob", ann(1000, 42), &["shadow", "ann"]),
    ] {
        let groups = format!("root 0 -\nshadow 42 {members}");
        let (state, reason, items) = state_of(
            &check,
            "debian 13",
            &[
                (key(Fact::Groups, &[]), &groups),
                (key(Fact::Accounts, &[]), &account),
            ],
        );
        let finding = if want.is_empty() {
            State::Clean
        } else {
            State::Finding
        };
        assert_eq!((state, reason), (finding, None), "{members} {account}");
        assert_eq!(items, want, "{members} {account}");
    }
}

/// An entry that is no folder has the mode and the owner of the folder where a user can make or
/// replace it.
#[test]
fn an_entry_of_the_root_path_that_is_no_folder() {
    for (parent, state) in [
        ("0755 root root", State::Clean),
        ("0700 root staff", State::Clean),
        ("1777 root root", State::Finding),
        ("0775 root staff", State::Finding),
        ("0755 ann ann", State::Finding),
    ] {
        for kind in ["absent", "file", "fifo", "socket", "char-device"] {
            let value = format!("/usr/bin directory 0755 root root\n/gone/bin {kind} {parent}");
            let items = if state == State::Finding {
                vec!["/gone/bin".to_string()]
            } else {
                vec![]
            };
            assert_eq!(
                state_of_value("accounts-root-path", Fact::RootPath, &value),
                (state, items),
                "{kind} {parent}"
            );
        }
    }
}

#[test]
fn the_edge_values_of_the_account_checks() {
    // root counts as each account with a password does.
    let root = "root 0 0 /bin/bash set 0 99999 7 -1 -1 no yes 0700 yes yes";
    for id in [
        "accounts-existing-inactive",
        "accounts-existing-max-age",
        "accounts-existing-min-age",
    ] {
        assert_eq!(
            state_of_value(id, Fact::Accounts, root),
            (State::Finding, vec!["root".to_string()]),
            "{id}"
        );
        let locked = root.replace(" set ", " locked ");
        assert_eq!(
            state_of_value(id, Fact::Accounts, &locked).0,
            State::Clean,
            "{id}"
        );
    }
    let settings = |root: &str, tmout: &str| {
        format!("umask_system unset -\numask_root {root} -\ntmout {tmout}")
    };
    for (root, tmout, umask_state, tmout_state) in [
        (
            "unset",
            "unset not-readonly",
            State::Finding,
            State::Finding,
        ),
        ("027", "900 readonly", State::Clean, State::Clean),
        ("077", "901 readonly", State::Clean, State::Finding),
        ("022", "900 not-readonly", State::Finding, State::Finding),
        // A helper of the previous release prints `other`.
        ("other", "other readonly", State::Finding, State::Finding),
    ] {
        let value = settings(root, tmout);
        for (id, state) in [
            ("accounts-root-umask", umask_state),
            ("accounts-shell-timeout", tmout_state),
        ] {
            assert_eq!(
                state_of_value(id, Fact::ShellSettings, &value).0,
                state,
                "{id} {value}"
            );
        }
    }
    let library = built_in();
    for (id, clean, finding) in [
        (
            "accounts-pass-max-days",
            &["365", "1"][..],
            &["-1", "366", "unset"][..],
        ),
        ("accounts-pass-min-days", &["1", "7"], &["0", "-1", "unset"]),
        (
            "accounts-pass-warn-age",
            &["7", "14"],
            &["6", "-1", "unset"],
        ),
        ("accounts-inactive", &["45", "0"], &["-1", "46", "unset"]),
        (
            "accounts-umask-login-defs",
            &["027", "077"],
            &["022", "unset"],
        ),
        (
            "accounts-encrypt-method",
            &["YESCRYPT", "SHA512"],
            &["MD5", "SHA256", "unset"],
        ),
    ] {
        let check = get(&library, id);
        let read = check.needed_reads().remove(0);
        for (values, want) in [(clean, State::Clean), (finding, State::Finding)] {
            for value in values {
                assert_eq!(
                    state_of(&check, "debian 13", &[(read.clone(), value)]),
                    (
                        want,
                        None,
                        if want == State::Finding {
                            vec![read.words.join(" ")]
                        } else {
                            vec![]
                        }
                    ),
                    "{id} {value}"
                );
            }
        }
    }
}
