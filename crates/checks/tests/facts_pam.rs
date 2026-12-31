//! The checks of `pam`, on values of their facts.

use crate::common;

use checks::{Class, Fact, Library, NoPlan, ReadKey, ReadOutcome, RequirementState, State};

use common::{built_in, complete, evaluate, get, key, pam::PAM_CHECKS, pam_stack, partial};

/// The state of a check of `pam` on a target where its required check is clean. A setting that
/// `values` does not name is `unset`, and a stack has no rule.
fn pam_state(library: &Library, id: &str, values: &[(&str, &str)]) -> (State, Option<String>) {
    let check = get(library, id);
    let reads: Vec<(ReadKey, ReadOutcome)> = check
        .needed_reads()
        .into_iter()
        .map(|k| {
            let words = k.words.join(" ");
            let value = values.iter().find(|(w, _)| *w == words);
            let default = match k.fact {
                Fact::PamStack => "none",
                _ => "unset",
            };
            (k, complete(value.map_or(default, |v| v.1)))
        })
        .collect();
    let named = |w: &str| check.needed_reads().iter().any(|k| k.words.join(" ") == w);
    assert!(values.iter().all(|(w, _)| named(w)), "{id}: {values:?}");
    let clean = check.requires().iter();
    let clean: Vec<(&str, RequirementState)> = clean
        .map(|r| (r.as_str(), RequirementState::Clean))
        .collect();
    let e = evaluate(&check, Some("debian 13"), &reads, &clean);
    (e.state, e.reason)
}

#[test]
fn the_pam_checks_match_their_table() {
    let library = built_in();
    for (id, exposure, baseline, setting) in PAM_CHECKS {
        let check = get(&library, id);
        assert_eq!(check.area(), "pam", "{id}");
        assert_eq!(check.exposure(), exposure, "{id}");
        assert_eq!(check.profiles().len(), 1 + usize::from(baseline), "{id}");
        assert_eq!(check.retest(), "findings", "{id}");
        assert_eq!(check.setting(), setting, "{id}");
        // Only a person makes the change: the helper does not perform config_set yet.
        let (class, refusal) = match setting {
            Some(_) => (Class::Reversible, NoPlan::NotYetAvailable),
            None => (Class::HumanOnly, NoPlan::HumanOnly),
        };
        assert_eq!(check.class(), class, "{id}");
        assert_eq!(check.no_plan(), Some(refusal), "{id}");
        // A setting has no effect without its module.
        let required = match setting.and_then(|s| s.split_once(' ')) {
            Some(("faillock", _)) => &["pam-faillock-present"][..],
            Some(("pwquality", _)) => &["pam-pwquality-present"],
            _ => &[],
        };
        assert_eq!(check.requires(), required, "{id}");
        for name in required {
            let finding = RequirementState::NotClean {
                state: State::Finding,
                reason: None,
            };
            let reads: Vec<_> = check
                .needed_reads()
                .into_iter()
                .map(|k| (k, complete("0")))
                .collect();
            let e = evaluate(&check, Some("debian 13"), &reads, &[(name, finding)]);
            assert_eq!(e.state, State::NotChecked, "{id}");
            assert_eq!(e.reason.as_deref(), Some("requirement_not_met"), "{id}");
            assert_eq!(e.requirement.as_deref(), Some(*name), "{id}");
        }
    }
}

/// The settings of the modules at the bounds of their checks.
#[test]
fn the_edge_values_of_the_pam_settings() {
    let library = built_in();
    for (id, read, clean, finding) in [
        (
            "pam-faillock-audit",
            "faillock audit",
            &["present"][..],
            &["unset"][..],
        ),
        (
            "pam-faillock-deny",
            "faillock deny",
            // Without a number, the module locks after 3 failed logins.
            &["1", "5", "unset"],
            &["0", "6"],
        ),
        (
            "pam-faillock-interval",
            "faillock fail_interval",
            &["900", "unset"],
            &["0", "899"],
        ),
        (
            "pam-faillock-root",
            "faillock even_deny_root",
            &["present"],
            &["unset"],
        ),
        // 0 never unlocks the account.
        (
            "pam-faillock-unlock-time",
            "faillock unlock_time",
            &["0", "900"],
            &["1", "899", "unset"],
        ),
        (
            "pam-pwquality-dictcheck",
            "pwquality dictcheck",
            &["1", "unset"],
            &["0"],
        ),
        (
            "pam-pwquality-difok",
            "pwquality difok",
            &["8"],
            &["7", "unset"],
        ),
        (
            "pam-pwquality-enforcing",
            "pwquality enforcing",
            &["1", "unset"],
            &["0"],
        ),
        (
            "pam-pwquality-maxrepeat",
            "pwquality maxrepeat",
            &["1", "3"],
            &["0", "4", "unset"],
        ),
        (
            "pam-pwquality-maxsequence",
            "pwquality maxsequence",
            &["1", "3"],
            &["0", "4", "unset"],
        ),
        (
            "pam-pwquality-minlen",
            "pwquality minlen",
            &["14"],
            &["13", "unset"],
        ),
        (
            "pam-pwquality-root",
            "pwquality enforce_for_root",
            &["present"],
            &["unset"],
        ),
    ] {
        for (values, state) in [(clean, State::Clean), (finding, State::Finding)] {
            for value in values {
                let got = pam_state(&library, id, &[(read, value)]);
                assert_eq!(got, (state, None), "{id} {value}");
            }
        }
    }
    // Four classes, or one credit of -1 for each class.
    let classes = |minclass: &str, credits: [&str; 4]| {
        let values = [
            ("pwquality minclass", minclass),
            ("pwquality dcredit", credits[0]),
            ("pwquality ucredit", credits[1]),
            ("pwquality lcredit", credits[2]),
            ("pwquality ocredit", credits[3]),
        ];
        pam_state(&library, "pam-pwquality-classes", &values).0
    };
    assert_eq!(classes("4", ["unset"; 4]), State::Clean);
    for minclass in ["3", "unset"] {
        assert_eq!(classes(minclass, ["-1"; 4]), State::Clean);
        assert_eq!(classes(minclass, ["-2", "-1", "-1", "-1"]), State::Clean);
        for other in ["0", "1", "unset"] {
            assert_eq!(classes(minclass, ["-1", "-1", "-1", other]), State::Finding);
        }
    }
}

/// The rules of the login stack: the stock stacks of the four releases, a stack that is not there,
/// and single rules at the bounds of the checks.
#[test]
fn the_pam_checks_on_stacks() {
    let library = built_in();
    let state = |id: &str, service: &str, stack: &str| pam_state(&library, id, &[(service, stack)]);
    let (auth, password) = ("common-auth", "common-password");
    let (clean, finding) = ((State::Clean, None), (State::Finding, None));
    let checks = [
        ("pam-faildelay", "login", true),
        ("pam-faillock-present", auth, true),
        ("pam-lastlog", "login", true),
        ("pam-nullok-off", auth, false),
        ("pam-pwhistory-present", password, true),
        ("pam-pwquality-present", password, true),
        ("pam-unix-present", auth, true),
        ("pam-unix-strong-hash", password, false),
    ];
    for (id, service, needs_module) in checks {
        for value in ["absent", "none"] {
            let want = if needs_module { &finding } else { &clean };
            assert_eq!(state(id, service, value), *want, "{id} {value}");
        }
        for machine in ["debian-13", "ubuntu-24.04", "debian-12", "ubuntu-22.04"] {
            let stock_is_clean = matches!(id, "pam-unix-present" | "pam-unix-strong-hash");
            let want = if stock_is_clean { &clean } else { &finding };
            let stack = pam_stack(machine, service);
            assert_eq!(state(id, service, &stack), *want, "{id} {machine}");
        }
    }
    let over = format!("auth optional pam_faildelay.so delay={}", "9".repeat(40));
    let unexpected = (State::CheckFailed, Some("unexpected_value".to_string()));
    for (id, service, rule, want) in [
        (
            "pam-faildelay",
            "login",
            "auth optional pam_faildelay.so delay=3999999",
            &finding,
        ),
        (
            "pam-faildelay",
            "login",
            "auth optional pam_faildelay.so delay=4000000",
            &clean,
        ),
        (
            "pam-faildelay",
            "login",
            "auth optional pam_faildelay.so -",
            &finding,
        ),
        ("pam-faildelay", "login", over.as_str(), &unexpected),
        // Only authfail counts a failure, and only another line refuses a login after it.
        (
            "pam-faillock-present",
            auth,
            "auth requisite pam_faillock.so preauth",
            &finding,
        ),
        (
            "pam-faillock-present",
            auth,
            "auth [default=die] pam_faillock.so authfail",
            &finding,
        ),
        (
            "pam-faillock-present",
            auth,
            "auth requisite pam_faillock.so preauth\nauth [default=die] pam_faillock.so authfail",
            &clean,
        ),
        (
            "pam-faillock-present",
            auth,
            "auth [default=die] pam_faillock.so authfail\nauth required pam_faillock.so authsucc",
            &clean,
        ),
        (
            "pam-lastlog",
            "login",
            "session optional pam_lastlog.so -",
            &finding,
        ),
        (
            "pam-lastlog",
            "login",
            "session optional pam_lastlog.so showfailed",
            &clean,
        ),
        (
            "pam-lastlog",
            "login",
            "session optional pam_lastlog2.so -",
            &clean,
        ),
        (
            "pam-nullok-off",
            auth,
            "auth required pam_unix.so -",
            &clean,
        ),
        (
            "pam-pwquality-present",
            password,
            "password requisite pam_pwquality.so retry=3",
            &clean,
        ),
        (
            "pam-unix-present",
            auth,
            "auth required pam_deny.so -",
            &finding,
        ),
        (
            "pam-unix-strong-hash",
            password,
            "password required pam_unix.so sha512",
            &clean,
        ),
        (
            "pam-unix-strong-hash",
            password,
            "password required pam_unix.so obscure,yescrypt",
            &clean,
        ),
        (
            "pam-unix-strong-hash",
            password,
            "password required pam_unix.so md5",
            &finding,
        ),
        (
            "pam-unix-strong-hash",
            password,
            "password required pam_unix.so -",
            &finding,
        ),
        (
            "pam-unix-strong-hash",
            password,
            "password required pam_unix.so yescrypt,remember=5",
            &finding,
        ),
    ] {
        assert_eq!(state(id, service, rule), *want, "{id} {rule}");
        // A module given by path is the same module.
        let by_path = rule.replace(" pam_", " /usr/lib/x86_64-linux-gnu/security/pam_");
        assert_eq!(state(id, service, &by_path), *want, "{id} {by_path}");
    }
    // The module keeps the last hash word, so a weak one beside a strong one is a finding.
    for weak in [
        "bigcrypt",
        "blowfish",
        "des",
        "gost_yescrypt",
        "md5",
        "sha256",
    ] {
        for words in [format!("yescrypt,{weak}"), format!("{weak},sha512")] {
            let rule = format!("password required pam_unix.so obscure,{words}");
            assert_eq!(
                state("pam-unix-strong-hash", password, &rule),
                finding,
                "{rule}"
            );
        }
    }
    // The words as they stand in the file, through the parser of the helper.
    for (words, want) in [
        ("yescrypt", &clean),
        ("obscure yescryptX", &clean),
        ("yescrypt des", &finding),
        ("yescrypt desX", &finding),
        ("yescrypt md5_x", &finding),
        ("des yescrypt", &finding),
        ("yescrypt remember=5x", &finding),
        ("yescrypt remember=x", &finding),
        ("yescrypt [remember= 5]", &finding),
        ("yescrypt remember=-1x", &clean),
        ("yescrypt remember=5x remember=-1", &clean),
    ] {
        let text = format!("password required pam_unix.so {words}");
        let stack = protocol::parse::pam::stack("s", |_, _| Ok(Some(text.clone()))).unwrap();
        assert_eq!(
            state("pam-unix-strong-hash", password, &stack),
            *want,
            "{words}"
        );
    }
    let history = |arguments: &str| {
        let rule = format!("password requisite pam_pwhistory.so {arguments}");
        state("pam-pwhistory-present", password, &rule)
    };
    assert_eq!(history("remember=24,enforce_for_root,use_authtok"), clean);
    for arguments in [
        "remember=23,enforce_for_root,use_authtok",
        "enforce_for_root,use_authtok",
        "remember=24,use_authtok",
        "remember=24,enforce_for_root",
        "-",
    ] {
        assert_eq!(history(arguments), finding, "{arguments}");
    }
    // A complete line of a cut stack proves only a finding of any_line.
    let cut = |id: &str, service: &str, lines: &str| {
        let reads = [(key(Fact::PamStack, &[service]), partial(lines))];
        evaluate(&get(&library, id), Some("debian 13"), &reads, &[]).state
    };
    let weak = "password required pam_unix.so md5\npassword re";
    assert_eq!(cut("pam-unix-strong-hash", password, weak), State::Finding);
    let weak = "password required pam_unix.so md5";
    assert_eq!(
        cut("pam-unix-strong-hash", password, weak),
        State::CheckFailed
    );
    let kept = "password required pam_unix.so yescrypt,remember=5\npassword re";
    assert_eq!(cut("pam-unix-strong-hash", password, kept), State::Finding);
    let slow = "auth optional pam_faildelay.so delay=1\nauth re";
    assert_eq!(cut("pam-faildelay", "login", slow), State::CheckFailed);
}

/// An argument on the line of a module beats the file of the module, in both directions.
#[test]
fn the_arguments_of_a_module_beat_its_file() {
    let library = built_in();
    let auth = |arguments: &str| {
        format!(
            "auth requisite pam_faillock.so preauth{arguments}\n\
             auth [default=die] pam_faillock.so authfail{arguments}"
        )
    };
    let password =
        |arguments: &str| format!("password requisite pam_pwquality.so retry=3{arguments}");
    // The id, the setting, and a weak and a strong value of it.
    for (id, setting, weak, strong) in [
        ("pam-faillock-deny", "faillock deny", "100", "5"),
        ("pam-faillock-deny", "faillock deny", "0", "3"),
        (
            "pam-faillock-interval",
            "faillock fail_interval",
            "60",
            "900",
        ),
        (
            "pam-faillock-unlock-time",
            "faillock unlock_time",
            "60",
            "0",
        ),
        ("pam-pwquality-minlen", "pwquality minlen", "8", "14"),
        ("pam-pwquality-difok", "pwquality difok", "1", "8"),
        ("pam-pwquality-classes", "pwquality minclass", "1", "4"),
    ] {
        let (file, name) = setting.split_once(' ').unwrap();
        let (service, stack): (&str, &dyn Fn(&str) -> String) = match file {
            "faillock" => ("common-auth", &auth),
            _ => ("common-password", &password),
        };
        let state = |file: &str, arguments: &str| {
            let stack = stack(arguments);
            pam_state(&library, id, &[(setting, file), (service, &stack)]).0
        };
        let set = |value: &str| format!(",{name}={value}");
        assert_eq!(state(strong, ""), State::Clean, "{id}");
        assert_eq!(state(weak, ""), State::Finding, "{id}");
        assert_eq!(state(strong, &set(weak)), State::Finding, "{id}");
        assert_eq!(state(weak, &set(strong)), State::Clean, "{id}");
        assert_eq!(state("unset", &set(strong)), State::Clean, "{id}");
        // The last of a repeated argument counts, and a value that is not printed leaves the file.
        let twice = format!("{}{}", set(strong), set(weak));
        assert_eq!(state(strong, &twice), State::Finding, "{id}");
        assert_eq!(state(weak, ",<blanked>"), State::Finding, "{id}");
    }
    for (id, setting, service, stack) in [
        (
            "pam-faillock-audit",
            "faillock audit",
            "common-auth",
            auth(",audit"),
        ),
        (
            "pam-faillock-root",
            "faillock even_deny_root",
            "common-auth",
            auth(",even_deny_root"),
        ),
        (
            "pam-pwquality-root",
            "pwquality enforce_for_root",
            "common-password",
            password(",enforce_for_root"),
        ),
    ] {
        let state =
            |stack: &str| pam_state(&library, id, &[(setting, "unset"), (service, stack)]).0;
        assert_eq!(state(&stack), State::Clean, "{id}");
        // One line without the word leaves the file for that line.
        let module = stack.split(' ').nth(2).unwrap();
        let other = format!("{stack}\nauth required {module} -");
        assert_eq!(state(&other), State::Finding, "{id}");
    }
    // A credit on the line takes away the class that the file asks for.
    let credits = |stack: &str| {
        let values = [
            ("pwquality dcredit", "-1"),
            ("pwquality ucredit", "-1"),
            ("pwquality lcredit", "-1"),
            ("pwquality ocredit", "-1"),
            ("common-password", stack),
        ];
        pam_state(&library, "pam-pwquality-classes", &values).0
    };
    assert_eq!(credits(&password("")), State::Clean);
    assert_eq!(credits(&password(",dcredit=0")), State::Finding);
    assert_eq!(credits(&password(",dcredit=0,minclass=4")), State::Clean);
}
