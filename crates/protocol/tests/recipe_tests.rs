//! The recipes of the three fixes, compared with literal programs, words, texts, files and modes. The
//! helper's own tests compare what it does on a machine with the list of the code before the recipes.

use protocol::parse::passwd_shadow::Letter;
use protocol::plan_block::{Finding, PlanBlock};
use protocol::recipe::{
    Account, Action, Call, Check, Expiry, Folder, Guard, Place, PlanId, Prior, Recipe, Ruleset,
    Table, TableText, UndoTimer, checksum_of, firewall_rules, judge_boot_unit, judge_drop_ins,
    judge_expiry, judge_letter, judge_mounts, judge_password_login, judge_port, table_undo_reason,
};
use protocol::release::Family;
use protocol::steps::StepType;

const PLAN: &str = "p1";
const FILE: &str = "/etc/seawall-target/nftables/seawall-p1.nft";
const MARK: &str = "/etc/seawall-target/nftables/seawall-p1.mark";
const DROP_IN: &str = "/etc/ssh/sshd_config.d/00-seawall.conf";

fn ssh() -> Recipe {
    Recipe::new(StepType::SshDisablePasswordLogin, &[], PLAN, Family::Debian).expect("a recipe")
}

fn account() -> Recipe {
    Recipe::new(StepType::AccountLock, &["guest"], PLAN, Family::Debian).expect("a recipe")
}

fn firewall(port: &str, addresses: &str) -> Recipe {
    let words = [port, addresses];
    Recipe::new(StepType::FirewallRestrictPort, &words, PLAN, Family::Debian).expect("a recipe")
}

/// One line for each action: what the runner does, in words that this test spells out.
fn lines(actions: &[Action]) -> Vec<String> {
    let call = |call: &Call| {
        let mut line = call.program().name().to_string();
        for word in call.words() {
            line.push(' ');
            line.push_str(&word);
        }
        if let Some(input) = call.input() {
            line.push_str(&format!(" < {}", String::from_utf8_lossy(input)));
        }
        line
    };
    actions
        .iter()
        .map(|action| match action {
            Action::Write(place, text) => {
                format!("write {} {:o} {text}", place.path(), place.mode())
            }
            Action::Remove(place) => format!("remove {}", place.path()),
            Action::PutBack(place) => format!("put back {} {:o}", place.path(), place.mode()),
            Action::Run(what, reason) => format!("{} || {reason}", call(what)),
            Action::Repeat(what, check) => format!("{} until {check:?}", call(what)),
            Action::MakeFolder(folder) => format!("make {}", folder.path()),
            Action::SyncFolder(folder) => format!("sync {}", folder.path()),
            Action::Fail(reason) => format!("fail: {reason}"),
            Action::Check(check) => format!("check {check:?}"),
            Action::Keep(keep) => format!("keep {keep:?}"),
            Action::StartTimer(timer, delay) => {
                format!("start {} {delay}", timer.unit(Guard::Timer))
            }
            Action::Stop(timer, guard) => format!("stop {}", timer.unit(*guard)),
        })
        .collect()
}

#[test]
fn the_recipe_of_the_ssh_fix() {
    let recipe = ssh();
    assert_eq!(lines(&recipe.before), ["check DropInFolder"]);
    assert!(recipe.first.is_empty());
    assert_eq!(lines(&recipe.save), ["keep DropIn"]);
    assert_eq!(
        lines(&recipe.change),
        [
            "write /etc/ssh/sshd_config.d/00-seawall.conf 600 PasswordAuthentication no\n\
             KbdInteractiveAuthentication no\nChallengeResponseAuthentication no\n",
            "sshd -t || sshd -t refused the configuration",
            "check PasswordLoginOff",
            "systemctl try-reload-or-restart ssh.service || systemctl try-reload-or-restart \
             ssh.service failed",
        ]
    );
    assert!(recipe.keep.is_empty() && recipe.take_back.is_empty());
    assert_eq!(recipe.mark("confirmed"), None);
    let undo = recipe.undo(&Prior::default());
    assert!(!undo.goes_on);
    assert_eq!(
        lines(&undo.actions),
        [
            "put back /etc/ssh/sshd_config.d/00-seawall.conf 600",
            "sshd -t || sshd -t refused the restored configuration",
            "systemctl try-reload-or-restart ssh.service || systemctl try-reload-or-restart \
             ssh.service failed",
        ]
    );
}

#[test]
fn the_recipe_of_the_account_fix() {
    let recipe = account();
    assert_eq!(
        lines(&recipe.before),
        ["check AccountExists(Account(\"guest\"))"]
    );
    assert!(recipe.first.is_empty());
    assert_eq!(lines(&recipe.save), ["keep Account(Account(\"guest\"))"]);
    assert_eq!(
        lines(&recipe.change),
        [
            "usermod -L -e 1 guest || usermod -L -e 1 failed",
            "check AccountLocked(Account(\"guest\"))",
            "sync /etc",
        ]
    );
    assert!(recipe.keep.is_empty() && recipe.take_back.is_empty());
    assert_eq!(recipe.mark("confirmed"), None);
}

/// The undo of the account for each saved letter and each saved expiry date.
#[test]
fn the_undo_of_the_account_fix() {
    let unlocks = [
        ("L", "L", None),
        ("P", "P", Some("usermod -U guest || usermod -U failed")),
        ("NP", "Np", Some("passwd -d guest || passwd -d failed")),
    ];
    let dates = [
        (None, None),
        (Some(""), Some("-1")),
        (Some("20000"), Some("20000")),
    ];
    for (status, letter, unlock) in unlocks {
        for (expire, word) in dates {
            let prior = Prior {
                status: status.to_string(),
                expire: expire.map(str::to_string),
            };
            let mut want: Vec<String> = unlock.map(str::to_string).into_iter().collect();
            let mut date = "None".to_string();
            if let (Some(text), Some(word)) = (expire, word) {
                want.push(format!("chage -E {word} guest || chage -E failed"));
                date = format!("Some(Expiry({text:?}))");
            }
            want.push(format!(
                "check AccountAsSaved(Account(\"guest\"), {letter}, {date})"
            ));
            want.push("sync /etc".to_string());
            let undo = account().undo(&prior);
            assert!(!undo.goes_on);
            assert_eq!(lines(&undo.actions), want, "{prior:?}");
        }
        // A damaged date fails after the unlock, so that the password works again.
        let prior = Prior {
            status: status.to_string(),
            expire: Some("x".to_string()),
        };
        let mut want: Vec<String> = unlock.map(str::to_string).into_iter().collect();
        want.push("fail: the saved expiry date is not empty or a number of days".to_string());
        assert_eq!(lines(&account().undo(&prior).actions), want);
    }
    for status in ["", "LK", "p"] {
        let prior = Prior {
            status: status.to_string(),
            expire: Some(String::new()),
        };
        assert_eq!(
            lines(&account().undo(&prior).actions),
            ["fail: the saved status letter is not L, P or NP"]
        );
    }
}

/// The rules in full. `other` is the ranges of all other ports, and `accepts` the lines of the addresses.
fn rules(other: &str, accepts: &str) -> String {
    format!(
        "table inet seawall-p1 {{\n\
         \tchain input {{\n\
         \t\ttype filter hook input priority -10; policy drop;\n\
         \t\tiif \"lo\" accept\n\
         \t\tct state established,related accept\n\
         \t\tmeta l4proto {{ 0-5, 7-255 }} accept\n\
         \t\ttcp dport {{ {other} }} accept\n\
         {accepts}\
         \t}}\n\
         }}\n"
    )
}

#[test]
fn the_recipe_of_the_firewall_fix() {
    for (port, other) in [
        (1, "0, 2-65535"),
        (22, "0-21, 23-65535"),
        (65535, "0-65534"),
    ] {
        let v4 = format!("\t\ttcp dport {port} ip saddr {{ 10.0.0.0/8, 192.0.2.1 }} accept\n");
        let v6 = format!("\t\ttcp dport {port} ip6 saddr {{ 2001:db8::/32, fd00::1 }} accept\n");
        for (addresses, accepts) in [
            ("10.0.0.0/8,192.0.2.1", v4.clone()),
            ("2001:db8::/32,fd00::1", v6.clone()),
            ("10.0.0.0/8,2001:db8::/32,192.0.2.1,fd00::1", v4 + &v6),
        ] {
            let text = rules(other, &accepts);
            assert_eq!(firewall_rules("seawall-p1", port, addresses), text);
            let recipe = firewall(&port.to_string(), addresses);
            assert_eq!(
                lines(&recipe.change),
                [
                    format!("nft -f - < {text} || nft -f refused the table"),
                    "check TableLoaded(Table(\"seawall-p1\"))".to_string(),
                    format!("check PortRestricted({port})"),
                ]
            );
            assert_eq!(
                lines(&recipe.keep),
                [
                    "check TableLasts".to_string(),
                    "make /etc/seawall-target/nftables".to_string(),
                    format!(
                        "write {FILE} 644 table inet seawall-p1\ndelete table inet seawall-p1\n{text}"
                    ),
                ]
            );
        }
    }
    let recipe = firewall("22", "10.0.0.1");
    assert_eq!(
        lines(&recipe.before),
        [
            "check TableAbsent(Table(\"seawall-p1\"))",
            "check TableLasts",
            "check TableFolder",
            "check NoFile(TableFile(Table(\"seawall-p1\")))",
            "check NoFile(TableMark(Table(\"seawall-p1\")))",
        ]
    );
    assert_eq!(lines(&recipe.first), ["make /etc/seawall-target/nftables"]);
    assert_eq!(lines(&recipe.save), ["keep Table(Table(\"seawall-p1\"))"]);
    let mark = recipe.mark("confirmed").expect("a mark");
    assert_eq!(lines(&[mark]), [format!("write {MARK} 644 confirmed")]);
    let take_back = [format!("remove {MARK}"), format!("remove {FILE}")];
    assert_eq!(lines(&recipe.take_back), take_back);
    let undo = recipe.undo(&Prior::default());
    assert!(undo.goes_on);
    assert_eq!(lines(&undo.actions[..2]), take_back);
    assert_eq!(
        lines(&undo.actions[2..]),
        ["nft delete table inet seawall-p1 until TableRemoved(Table(\"seawall-p1\"))"]
    );
}

/// The calls that no list of a recipe holds: the reads, the timer and the table commands.
#[test]
fn the_words_of_the_other_calls() {
    let plan = || PlanId::new(PLAN).expect("a plan id");
    let timer = || UndoTimer::Transient(plan());
    let account_name = || Account::new("guest").expect("an account");
    let table = || Table::of_plan(&plan());
    for (call, want) in [
        (
            Call::StartTimer(timer(), 600),
            "systemd-run --unit=seawall-reverse-p1 --on-active=600s \
             --timer-property=AccuracySec=1s --timer-property=RemainAfterElapse=no --collect \
             /usr/local/sbin/seawall-helper reverse p1",
        ),
        (
            Call::StartTimer(UndoTimer::Firewall(plan()), 600),
            "systemd-run --unit=seawall-undo-firewall@p1.service --on-active=600s \
             --timer-property=AccuracySec=1s --timer-property=RemainAfterElapse=no --collect",
        ),
        (
            Call::StartTimer(UndoTimer::Ssh(plan()), 600),
            "systemd-run --unit=seawall-undo-ssh@p1.service --on-active=600s \
             --timer-property=AccuracySec=1s --timer-property=RemainAfterElapse=no --collect",
        ),
        (
            Call::StopUnit(UndoTimer::Firewall(plan()), Guard::Timer),
            "systemctl stop seawall-undo-firewall@p1.timer",
        ),
        (
            Call::StopUnit(timer(), Guard::Timer),
            "systemctl stop seawall-reverse-p1.timer",
        ),
        (
            Call::StopUnit(timer(), Guard::Service),
            "systemctl stop seawall-reverse-p1.service",
        ),
        (
            Call::ReadLoadState(timer(), Guard::Timer),
            "systemctl show -p LoadState --value seawall-reverse-p1.timer",
        ),
        (
            Call::ReadLoadState(timer(), Guard::Service),
            "systemctl show -p LoadState --value seawall-reverse-p1.service",
        ),
        (
            Call::ReadMainPid(timer()),
            "systemctl show -p MainPID --value seawall-reverse-p1.service",
        ),
        (
            Call::ReadBootUnit,
            "systemctl is-enabled seawall-firewall.service",
        ),
        (
            Call::ReadDropIns,
            "systemctl show -p DropInPaths --value nftables.service",
        ),
        (Call::FindAccount(account_name()), "getent passwd guest"),
        (Call::ReadExpiry(account_name()), "getent shadow guest"),
        (Call::ReadPasswordStatus(account_name()), "passwd -S guest"),
        (Call::FindTable(table()), "nft list table inet seawall-p1"),
        (Call::ListTables, "nft list tables"),
        (
            Call::DeleteTable(table()),
            "nft delete table inet seawall-p1",
        ),
    ] {
        let words = call.words().join(" ");
        assert_eq!(format!("{} {words}", call.program().name()), want);
        assert_eq!(call.input(), None);
        assert_sentence(&call.sentence());
    }
    let test = Call::TestRules(Ruleset::with_operator_file(None, &[]));
    assert_sentence(&test.sentence());
    assert_eq!(
        lines(&[Action::Run(test, "a")]),
        ["nft -c -f - < flush ruleset\n || a"]
    );
}

#[test]
fn the_places() {
    let table = Table::named("seawall-p1").expect("a table");
    for (place, folder, path, mode) in [
        (Place::SshDropIn, Folder::DropIns, DROP_IN, 0o600),
        (Place::TableFile(table.clone()), Folder::Tables, FILE, 0o644),
        (Place::TableMark(table), Folder::Tables, MARK, 0o644),
    ] {
        assert_eq!(place.folder(), folder);
        assert_eq!(place.path(), path);
        assert_eq!(place.mode(), mode);
    }
    assert_eq!(Folder::Accounts.path(), "/etc");
}

/// Root loads the files of the account of the firewall fix, so a text that no recipe writes must never
/// get through.
#[test]
fn only_a_text_of_a_recipe_is_the_text_of_a_table_file() {
    // The bytes that are on the targets. When the recipe gets another text, this one must still pass.
    const TEXT: &str = "table inet seawall-p1\ndelete table inet seawall-p1\n\
        table inet seawall-p1 {\n\tchain input {\n\
        \t\ttype filter hook input priority -10; policy drop;\n\
        \t\tiif \"lo\" accept\n\
        \t\tct state established,related accept\n\
        \t\tmeta l4proto { 0-5, 7-255 } accept\n\
        \t\ttcp dport { 0-21, 23-65535 } accept\n\
        \t\ttcp dport 22 ip saddr { 10.0.0.0/8, 192.0.2.1 } accept\n\
        \t\ttcp dport 22 ip6 saddr { fd00::1 } accept\n\
        \t}\n}\n";
    let table = Table::named("seawall-p1").expect("a table");
    let read = |text: &str| TableText::new(&table, text.as_bytes());
    let text = read(TEXT).expect("a text of the recipe");
    assert_eq!(
        Call::LoadRules(Ruleset::as_written(&text)).input(),
        Some(TEXT.as_bytes())
    );
    for (port, addresses) in [("1", "10.0.0.1"), ("65535", "fd00::/8")] {
        let keep = firewall(port, addresses).keep;
        let written = keep.iter().find_map(|action| match action {
            Action::Write(_, text) => Some(text),
            _ => None,
        });
        assert!(written.is_some_and(|text| read(text).is_some()), "{port}");
    }

    let end = TEXT.rfind("\t}\n").expect("the end of the chain");
    for (old, new) in [
        (
            "table inet seawall-p1 {\n",
            "include \"/etc/x\"\ntable inet seawall-p1 {\n",
        ),
        ("\n}\n", "\n}\ninclude \"/etc/x\"\n"),
        ("\n}\n", "\n}\nflush ruleset\n"),
        ("\n}\n", "\n}"),
        ("\t\tiif", "\t\taccept\n\t\tiif"),
        ("0-21, 23-65535", "0-65535"),
        ("tcp dport 22 ip saddr", "tcp dport 23 ip saddr"),
        ("dport 22", "dport 022"),
        ("10.0.0.0/8, 192.0.2.1", "0.0.0.0/0"),
        ("10.0.0.0/8", "10.0.0.0/8, @set"),
        ("10.0.0.0/8, 192.0.2.1", "192.0.2.1,10.0.0.0/8"),
        ("seawall-p1", "seawall-p2"),
        ("delete table", "flush table"),
        ("fd00::1", "fd00::1 } accept # {"),
    ] {
        assert!(TEXT.contains(old), "{old:?}");
        assert_eq!(read(&TEXT.replace(old, new)), None, "{new:?}");
    }
    for cut in [0, 1, end, TEXT.len() - 1] {
        assert_eq!(read(&TEXT[..cut]), None, "{cut}");
    }
    assert_eq!(
        TableText::new(&table, &[TEXT.as_bytes(), b"\xff"].concat()),
        None
    );
}

#[test]
fn other_step_types_and_refused_words_have_no_recipe() {
    let own = [
        StepType::SshDisablePasswordLogin,
        StepType::AccountLock,
        StepType::FirewallRestrictPort,
    ];
    for step in StepType::ALL {
        if !own.contains(&step) {
            for words in [&[][..], &["guest"], &["22", "10.0.0.1"]] {
                assert_eq!(
                    Recipe::new(step, words, PLAN, Family::Debian),
                    None,
                    "{step:?}"
                );
            }
        }
    }
    for (step, words) in [
        (own[0], &["guest"][..]),
        (own[1], &[]),
        (own[1], &["root"]),
        (own[1], &["alice"]),
        (own[1], &["-x"]),
        (own[1], &["guest", "pi"]),
        (own[2], &["22"]),
        (own[2], &["0", "10.0.0.1"]),
        (own[2], &["65536", "10.0.0.1"]),
        (own[2], &["022", "10.0.0.1"]),
        (own[2], &["22", ""]),
        (own[2], &["22", "10.0.0.1; drop"]),
    ] {
        assert_eq!(
            Recipe::new(step, words, PLAN, Family::Debian),
            None,
            "{step:?} {words:?}"
        );
    }
    for plan in ["", "a b", "../x", "a/b", "p1\n"] {
        assert_eq!(
            Recipe::new(own[0], &[], plan, Family::Debian),
            None,
            "{plan:?}"
        );
    }
    assert_eq!(Account::new("root"), None);
    assert_eq!(Table::named("other"), None);
    assert_eq!(Expiry::new("-1"), None);
}

/// One sentence: a capital first, one full stop at the end, and one line.
fn assert_sentence(text: &str) {
    assert!(text.ends_with('.') && !text.ends_with(".."), "{text}");
    assert!(!text.contains(". ") && !text.contains('\n'), "{text}");
    assert!(text.starts_with(|c: char| c.is_ascii_uppercase()), "{text}");
}

#[test]
fn each_part_says_what_it_does_in_one_sentence() {
    let priors = [
        ("L", None),
        ("P", Some("")),
        ("NP", Some("20000")),
        ("P", Some("x")),
        ("", None),
    ];
    for recipe in [ssh(), account(), firewall("22", "10.0.0.1")] {
        assert_sentence(recipe.why);
        assert_sentence(recipe.rights.sentence);
        assert_sentence(recipe.rights.today);
        assert_sentence(&recipe.prepare);
        recipe.effect.iter().for_each(|text| assert_sentence(text));
        let undo = recipe.undo_sentences(&PlanId::new(PLAN).expect("a plan id"));
        undo.iter().for_each(|text| assert_sentence(text));
        let mut actions = [
            recipe.before.clone(),
            recipe.first.clone(),
            recipe.save.clone(),
            recipe.change.clone(),
            recipe.keep.clone(),
            recipe.take_back.clone(),
            recipe.mark("confirmed").into_iter().collect(),
        ]
        .concat();
        for (status, expire) in priors {
            let prior = Prior {
                status: status.to_string(),
                expire: expire.map(str::to_string),
            };
            actions.extend(recipe.undo(&prior).actions);
        }
        for action in actions {
            assert_sentence(&action.sentence());
        }
    }
    let plan = PlanId::new(PLAN).expect("a plan id");
    let timer = UndoTimer::Transient(plan);
    assert_sentence(&Action::StartTimer(timer.clone(), 600).sentence());
    assert_sentence(&Action::Stop(timer, Guard::Timer).sentence());
}

/// Two recipes that differ in one part, or in one value of one action, have two checksums. Many of the
/// actions differ in a value that their sentence leaves out.
#[test]
fn each_part_of_a_recipe_is_in_its_checksum() {
    let plan = PlanId::new(PLAN).expect("a plan id");
    let guest = || Account::new("guest").expect("an account");
    let date = |text: &str| Expiry::new(text).expect("a date");
    let table = Table::of_plan(&plan);
    let file = Place::TableFile(table.clone());
    let write = |place: &Place, text: &str| Action::Write(place.clone(), text.to_string());
    let load = |file| {
        let rules = Ruleset::with_operator_file(Some(file), &[]);
        Action::Run(Call::LoadRules(rules), "a")
    };
    let expire = |text, reason| Action::Run(Call::SetExpiry(guest(), date(text)), reason);
    let saved = |letter, date| Action::Check(Check::AccountAsSaved(guest(), letter, date));

    let parts: [fn(&mut Recipe); 15] = [
        |r| r.title = "x".into(),
        |r| r.effect = vec!["x".into()],
        |r| r.prepare = "x".into(),
        |r| r.rights.today = "x",
        |r| r.why = "x",
        |r| r.worst_effect = "x",
        |r| r.rights.folders = &["/x"],
        |r| r.rights.capabilities = &["x"],
        |r| r.rights.sentence = "x",
        |r| r.before.push(Action::Fail("x")),
        |r| r.first.push(Action::Fail("x")),
        |r| r.save.push(Action::Fail("x")),
        |r| r.change.push(Action::Fail("x")),
        |r| r.keep.push(Action::Fail("x")),
        |r| r.take_back.push(Action::Fail("x")),
    ];
    let actions = [
        write(&Place::SshDropIn, "a"),
        write(&Place::SshDropIn, "b"),
        write(&file, "a"),
        load("a"),
        load("b"),
        expire("1", "a"),
        expire("1", "b"),
        expire("2", "a"),
        Action::Repeat(Call::SetExpiry(guest(), date("1")), Check::DropInFolder),
        saved(Letter::L, None),
        saved(Letter::P, None),
        saved(Letter::L, Some(date(""))),
        saved(Letter::L, Some(date("1"))),
        Action::Check(Check::NoFile(file)),
        Action::Check(Check::TableLoaded(table)),
    ];

    let mut recipes = vec![ssh()];
    for change in parts {
        let mut recipe = ssh();
        change(&mut recipe);
        recipes.push(recipe);
    }
    for action in actions {
        let mut recipe = ssh();
        recipe.before = vec![action];
        recipes.push(recipe);
    }
    let sums: Vec<String> = recipes.iter().map(|r| r.checksum(&plan, None)).collect();
    for (i, sum) in sums.iter().enumerate() {
        for (j, other) in sums.iter().enumerate().skip(i + 1) {
            assert_ne!(sum, other, "{:?} and {:?}", recipes[i], recipes[j]);
        }
    }
    // The sentences of the undo are no field. They name the plan, which nothing else in this text does.
    let other = PlanId::new("p2").expect("a plan id");
    assert_ne!(ssh().text(&plan, None), ssh().text(&other, None));
}

/// The parts of the text that no public list of a recipe holds: the undo for each saved state, the
/// marks and the undo timer.
#[test]
fn the_text_of_a_recipe_holds_the_undo_the_marks_and_the_timer() {
    let plan = PlanId::new(PLAN).expect("a plan id");
    let firewall = firewall("22", "10.0.0.1");
    // The lines with one of the names, for each undo in the text.
    let undos = |recipe: &Recipe, names: &[&str]| -> Vec<Vec<String>> {
        let text = recipe.text(&plan, None);
        let named = |line: &&str| names.contains(&line.split(' ').next().unwrap_or(""));
        text.split("list \"undo\"\n")
            .skip(1)
            .map(|undo| undo.lines().filter(named).map(str::to_string).collect())
            .collect()
    };

    let mut want = Vec::new();
    for (status, change, letter) in [
        ("L", &[][..], "L"),
        ("P", &["-U", "guest"], "P"),
        ("NP", &["-d", "guest"], "NP"),
        ("damaged", &[], ""),
    ] {
        for (saved, set, checked) in [
            ("no-saved-date \"\"", None, None),
            ("saved-date \"\"", Some("-1"), Some("")),
            ("saved-date \"20000\"", Some("20000"), Some("20000")),
            ("saved-date \"damaged\"", None, None),
        ] {
            let mut lines: Vec<String> = Vec::new();
            if status == "damaged" {
                lines.push("reason \"the saved status letter is not L, P or NP\"".to_string());
            } else {
                let set = set.map(|date| ["-E", date, "guest"]);
                lines.extend(change.iter().map(|word| format!("word \"{word}\"")));
                match status {
                    "P" => lines.push("reason \"usermod -U failed\"".to_string()),
                    "NP" => lines.push("reason \"passwd -d failed\"".to_string()),
                    _ => {}
                }
                lines.extend(set.iter().flatten().map(|word| format!("word \"{word}\"")));
                if set.is_some() {
                    lines.push("reason \"chage -E failed\"".to_string());
                }
                if saved == "saved-date \"damaged\"" {
                    let why = "the saved expiry date is not empty or a number of days";
                    lines.push(format!("reason \"{why}\""));
                } else {
                    lines.push(format!("letter \"{letter}\""));
                    lines.extend(checked.map(|date| format!("date \"{date}\"")));
                }
            }
            lines.push(format!("saved-status \"{status}\""));
            lines.push(saved.to_string());
            lines.push("goes-on \"no\"".to_string());
            want.push(lines);
        }
    }
    let names = [
        "word",
        "reason",
        "letter",
        "date",
        "saved-status",
        "saved-date",
        "no-saved-date",
        "goes-on",
    ];
    assert_eq!(undos(&account(), &names), want);
    for undo in undos(&ssh(), &["action", "path", "goes-on"]) {
        let put_back = format!("path \"{DROP_IN}\"");
        let runs = ["action \"run\"", "action \"run\"", "goes-on \"no\""];
        assert_eq!(undo[..2], ["action \"put-back\"".to_string(), put_back]);
        assert_eq!(undo[2..], runs);
    }
    for undo in undos(&firewall, &["action", "path", "word", "check", "goes-on"]) {
        assert_eq!(
            undo,
            [
                "action \"remove\"",
                &format!("path \"{MARK}\""),
                "action \"remove\"",
                &format!("path \"{FILE}\""),
                "action \"repeat\"",
                "word \"delete\"",
                "word \"table\"",
                "word \"inet\"",
                "word \"seawall-p1\"",
                "check \"table-removed\"",
                "goes-on \"yes\"",
            ]
        );
    }

    let text = firewall.text(&plan, None);
    for word in ["stopping-timer", "confirmed"] {
        let mark = format!(
            "list \"mark\"\naction \"write\"\nsentence \"Writes the file {MARK}.\"\n\
             path \"{MARK}\"\nmode \"644\"\ncontent \"{word}\"\n"
        );
        assert!(text.contains(&mark), "{text}");
    }
    // A line feed in a value does not start a line.
    let loads = "input \"table inet seawall-p1 {\\n\\tchain input {\\n";
    assert!(text.contains(loads), "{text}");

    // The undo services of these two fixes have their command in the unit, so the timer names none.
    let reverse = "word \"/usr/local/sbin/seawall-helper\"\nword \"reverse\"\nword \"p1\"\n";
    for (recipe, unit, service, command) in [
        (
            ssh(),
            "seawall-undo-ssh@p1",
            "seawall-undo-ssh@p1.service",
            "",
        ),
        (
            account(),
            "seawall-reverse-p1",
            "seawall-reverse-p1",
            reverse,
        ),
        (
            firewall,
            "seawall-undo-firewall@p1",
            "seawall-undo-firewall@p1.service",
            "",
        ),
    ] {
        let guarded = recipe.text(&plan, Some(300));
        let timer = guarded.strip_prefix(&recipe.text(&plan, None));
        assert_eq!(
            timer.expect("the timer comes last"),
            format!(
                "list \"timer\"\naction \"start-timer\"\n\
                 sentence \"Starts a timer that undoes plan p1 after 300 seconds.\"\n\
                 program \"/usr/bin/systemd-run\"\nword \"--unit={service}\"\n\
                 word \"--on-active=300s\"\nword \"--timer-property=AccuracySec=1s\"\n\
                 word \"--timer-property=RemainAfterElapse=no\"\nword \"--collect\"\n{command}\
                 action \"stop\"\nsentence \"Stops the undo timer of plan p1.\"\n\
                 program \"/bin/systemctl\"\nword \"stop\"\nword \"{unit}.timer\"\n\
                 action \"stop\"\nsentence \"Stops the undo service of plan p1.\"\n\
                 program \"/bin/systemctl\"\nword \"stop\"\nword \"{unit}.service\"\n"
            )
        );
    }
    // The checksum of a plan block is the one of the recipe with the delay of the block.
    let lock = |guard| {
        checksum_of(
            StepType::AccountLock,
            &["guest".to_string()],
            PLAN,
            guard,
            Family::Debian,
        )
    };
    assert_eq!(lock(None), Some(account().checksum(&plan, None)));
    assert_eq!(lock(Some(300)), Some(account().checksum(&plan, Some(300))));
    assert_ne!(lock(Some(300)), lock(Some(301)));
}

/// The faults: the change or the undo in the Red Hat family reloads a unit that is not there, or the
/// approver reads the recipe of the other family than the one that the helper carries out.
#[test]
fn a_recipe_reloads_the_ssh_unit_of_its_family() {
    let step = StepType::SshDisablePasswordLogin;
    for (family, unit) in [
        (Family::Debian, "ssh.service"),
        (Family::RedHat, "sshd.service"),
    ] {
        let block = PlanBlock {
            target: "web-1".into(),
            host_key: format!("SHA256:{}", "A".repeat(43)),
            plan_id: PLAN.into(),
            finding: Finding {
                check: "ssh-password-login".into(),
                item: None,
            },
            step,
            args: vec![],
            guard: Some(300),
            recipe: checksum_of(step, &[], PLAN, Some(300), family).unwrap(),
            not_after: 1_798_000_000,
            nonce: "0".repeat(32),
        };
        let recipe = Recipe::of_block(&block).expect("a recipe");
        assert_eq!(Some(&recipe), Recipe::new(step, &[], PLAN, family).as_ref());
        let undo = recipe.undo(&Prior::default()).actions;
        for actions in [&recipe.change, &undo] {
            let Some(Action::Run(call, reason)) = actions.last() else {
                panic!("the reload is not the last action: {actions:?}");
            };
            assert_eq!(call.words(), ["try-reload-or-restart", unit]);
            let failed = format!("systemctl try-reload-or-restart {unit} failed");
            assert_eq!(*reason, failed);
        }
        let other = PlanBlock {
            recipe: "0".repeat(64),
            ..block
        };
        assert_eq!(Recipe::of_block(&other), None);
    }
}

#[test]
fn the_rights_and_the_worst_effect() {
    for (recipe, step, words, folders, capabilities) in [
        (
            ssh(),
            StepType::SshDisablePasswordLogin,
            &[][..],
            &["/etc/ssh/sshd_config.d"][..],
            &["CAP_BLOCK_SUSPEND"][..],
        ),
        (
            account(),
            StepType::AccountLock,
            &["guest"],
            &["/etc"],
            &["CAP_CHOWN"],
        ),
        (
            firewall("22", "10.0.0.1"),
            StepType::FirewallRestrictPort,
            &["22", "10.0.0.1"],
            &["/etc/seawall-target/nftables"],
            &["CAP_NET_ADMIN"],
        ),
    ] {
        assert_eq!(recipe.rights.folders, folders);
        assert_eq!(recipe.rights.capabilities, capabilities);
        assert_eq!(Some(recipe.worst_effect), step.worst_effect(words));
    }
    // Who controls one of these two fixes has the whole machine, so the text must say so.
    for recipe in [ssh(), account()] {
        assert!(recipe.rights.sentence.contains("as strong as root"));
    }
    // The limits of its service must not read as a promise.
    assert!(ssh().rights.today.contains("as strong as root"));
}

/// The judgements that the helper's own tests reach on Linux only.
#[test]
fn the_judgement_of_a_read() {
    assert_eq!(judge_password_login("disabled"), Ok(()));
    assert_eq!(
        judge_password_login(""),
        Err("ssh_password_login is unreadable after the step, not disabled".to_string())
    );
    let never = Expiry::new("").expect("never");
    assert_eq!(judge_expiry(Some(&never), &never, "x"), Ok(()));
    assert_eq!(
        judge_expiry(None, &never, "the restore"),
        Err("the expiry date is not never after the restore".to_string())
    );
    assert_eq!(
        judge_letter(
            None,
            protocol::parse::passwd_shadow::Letter::Np,
            "the restore"
        ),
        Err("passwd -S does not give NP after the restore".to_string())
    );
    for value in [
        "non-local firewall=restricted",
        "non-local firewall=blocked",
        "local",
        "none",
    ] {
        assert_eq!(judge_port(value, 22), Ok(()), "{value}");
    }
    for value in ["", "non-local", "non-local firewall=open"] {
        assert!(judge_port(value, 22).is_err(), "{value}");
    }
    assert_eq!(judge_boot_unit(Some("enabled")), Ok(()));
    for output in [None, Some(""), Some("enabled-runtime"), Some("disabled")] {
        assert!(judge_boot_unit(output).is_err(), "{output:?}");
    }
    let drop_in = "/etc/systemd/system/nftables.service.d/seawall.conf";
    assert_eq!(judge_drop_ins(Some(&format!("/a.conf {drop_in}"))), Ok(()));
    for output in [None, Some(""), Some("/a.conf")] {
        assert!(judge_drop_ins(output).is_err(), "{output:?}");
    }
    let mount = |at: &str| format!("22 1 8:1 / {at} rw - ext4 /dev/sda1 rw\n");
    for at in ["/", "/usr", "/etc", "/home"] {
        assert_eq!(judge_mounts(Some(&mount(at))), Ok(()), "{at}");
    }
    for at in ["/usr/local", "/etc/seawall-target"] {
        let why = judge_mounts(Some(&mount(at))).expect_err("a mount of its own");
        assert!(
            why.starts_with(&format!("{at} is a mount of its own")),
            "{why}"
        );
    }
    assert!(judge_mounts(None).is_err());
}

#[test]
fn the_reason_of_the_undo_of_a_table() {
    let (one, two) = (["a".to_string()], ["a".to_string(), "b".to_string()]);
    for (files, table, want) in [
        (&[][..], None, None),
        (&[], Some("t"), Some("t")),
        (&one, Some("t"), Some("a, and t")),
        (&two, Some("t"), Some("a, and b, and t")),
        (
            &one,
            None,
            Some("a. The table is removed, and no restart loads it"),
        ),
        (
            &two,
            None,
            Some("a, and b, so a restart can load the table again. The table is removed"),
        ),
    ] {
        assert_eq!(table_undo_reason(files, table).as_deref(), want);
    }
}
