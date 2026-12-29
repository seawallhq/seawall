//! The checks of `audit`, on values of their facts.

mod common;

use checks::{Class, NoPlan, PlanInputs, ReadKey, ReadOutcome, RequirementState, State};

use common::{RELEASES, audit::AUDIT_CHECKS, built_in, complete, evaluate, get, item};

/// The one check that a release leaves out: the package of Ubuntu 22.04 has no timer.
const NO_TIMER: (&str, &str) = ("audit-aide-scheduled", "ubuntu 22.04");

fn releases(id: &str) -> Vec<&'static str> {
    let mut releases = RELEASES.to_vec();
    releases.retain(|release| (id, *release) != NO_TIMER);
    releases
}

#[test]
fn the_audit_checks_match_their_table() {
    let library = built_in();
    for (id, reversible, requires, reads) in AUDIT_CHECKS {
        let check = get(&library, id);
        assert_eq!(check.area(), "audit", "{id}");
        assert_eq!(check.exposure(), "detection", "{id}");
        assert_eq!(check.profiles(), ["strict"], "{id}");
        assert_eq!(check.distributions(), releases(id), "{id}");
        let required: Vec<&str> = check.requires().iter().map(String::as_str).collect();
        assert_eq!(required, Vec::from_iter(requires), "{id}");
        assert_eq!(check.retest(), "findings", "{id}");
        let needed: Vec<String> = check
            .needed_reads()
            .iter()
            .map(|k| {
                let line = format!("{} {}", k.fact.name(), k.words.join(" "));
                line.trim_end().to_string()
            })
            .collect();
        assert_eq!(needed, reads, "{id}");
        // The helper performs no step for the area, so a finding gives the advice and no plan.
        let (class, refusal) = if reversible {
            (Class::Reversible, NoPlan::NotYetAvailable)
        } else {
            (Class::HumanOnly, NoPlan::HumanOnly)
        };
        assert_eq!(check.class(), class, "{id}");
        assert_eq!(check.no_plan(), Some(refusal), "{id}");
        assert_eq!(
            check.plan(&item(reads[0], &["x"]), &PlanInputs::default()),
            Err(refusal),
            "{id}"
        );
    }
}

/// The state of a check on every release that has it, with one value for each read. The required
/// check is clean.
fn state(id: &str, values: &[&str]) -> State {
    let check = get(&built_in(), id);
    let keys = check.needed_reads();
    assert_eq!(keys.len(), values.len(), "{id}");
    let reads: Vec<(ReadKey, ReadOutcome)> = keys
        .into_iter()
        .zip(values.iter().map(|value| complete(value)))
        .collect();
    let met: Vec<(&str, RequirementState)> = check
        .requires()
        .iter()
        .map(|id| (id.as_str(), RequirementState::Clean))
        .collect();
    let mut states = releases(id).into_iter().map(|release| {
        let e = evaluate(&check, Some(release), &reads, &met);
        assert_eq!(e.reason, None, "{id} {release} {values:?}");
        e.state
    });
    let first = states.next().unwrap();
    assert!(states.all(|state| state == first), "{id} {values:?}");
    first
}

/// The values of each check that reads no set of rules, clean and finding, with one value for each of
/// its reads. The values on the range are in `range/plants.toml`, and these are the edges beside them.
#[test]
fn the_edge_values_of_the_audit_checks() {
    type Values = &'static [&'static [&'static str]];
    const LOG: &str = "/var/log/audit/audit.log";
    const MAIL: &str = "link 0777 root root";
    let cases: [(&str, Values, Values); 18] = [
        (
            "audit-installed",
            &[&["0 1 8192"], &["2 1 8192"]],
            &[&["not-installed"]],
        ),
        (
            "audit-active",
            &[
                &["enabled active", "1 1 8192", "yes", "enriched", "yes"],
                &["enabled active", "2 1 8192", "unset", "raw", "unset"],
                &["enabled active", "1 1 8192", "yes", "unset", "yes"],
            ],
            &[
                &["disabled active", "1 1 8192", "yes", "raw", "yes"],
                &["enabled inactive", "1 1 8192", "yes", "raw", "yes"],
                &["enabled failed", "1 1 8192", "yes", "raw", "yes"],
                &["masked inactive", "1 1 8192", "yes", "raw", "yes"],
                &["not-found", "not-installed", "unset", "unset", "unset"],
                // The service runs, and the kernel or auditd drops each event.
                &["enabled active", "0 1 8192", "yes", "raw", "yes"],
                &["enabled active", "1 1 8192", "no", "raw", "yes"],
                &["enabled active", "1 1 8192", "yes", "nolog", "yes"],
                &["enabled active", "1 1 8192", "yes", "raw", "no"],
            ],
        ),
        (
            "audit-rules-immutable",
            &[&["2 0 64"]],
            &[&["1 2 8192"], &["0 1 8192"]],
        ),
        (
            "audit-space-left-action",
            &[
                &["email", MAIL],
                &["exec", "absent"],
                &["single", "absent"],
                &["halt", "absent"],
            ],
            &[
                &["ignore", MAIL],
                &["syslog", MAIL],
                &["rotate", MAIL],
                &["suspend", MAIL],
                &["unset", MAIL],
                // Without a mail program, auditd only writes a line to the log.
                &["email", "absent"],
            ],
        ),
        (
            "audit-admin-space-left-action",
            &[
                &["email", "50"],
                &["exec", "1"],
                &["single", "1%"],
                &["halt", "50"],
            ],
            &[
                &["ignore", "50"],
                &["syslog", "50"],
                &["rotate", "50"],
                &["suspend", "50"],
                &["unset", "50"],
                // auditd never reaches the limit, so the action does nothing.
                &["halt", "0"],
                &["halt", "0%"],
                &["halt", "unset"],
            ],
        ),
        (
            "audit-disk-full-action",
            &[&["exec"], &["single"], &["halt"]],
            &[
                &["ignore"],
                &["syslog"],
                &["rotate"],
                &["suspend"],
                &["unset"],
            ],
        ),
        (
            "audit-disk-error-action",
            &[&["exec"], &["single"], &["halt"]],
            &[&["ignore"], &["syslog"], &["suspend"], &["unset"]],
        ),
        (
            "audit-max-log-file",
            &[&["8"], &["32"]],
            &[&["7"], &["0"], &["unset"]],
        ),
        (
            "audit-max-log-file-action",
            &[
                &["keep_logs", "unset"],
                &["keep_logs", "0"],
                &["rotate", "2"],
            ],
            &[
                &["ignore", "5"],
                &["syslog", "5"],
                &["suspend", "5"],
                &["unset", "5"],
                // auditd rotates only between two files or more.
                &["rotate", "1"],
                &["rotate", "0"],
                &["rotate", "unset"],
            ],
        ),
        (
            "audit-boot-enabled",
            &[&["1"], &["on"]],
            &[&["0"], &["off"], &["absent"]],
        ),
        (
            "audit-backlog-limit",
            &[&["8192"], &["16384"]],
            &[&["8191"], &["absent"]],
        ),
        (
            "audit-conf-perms",
            &[
                &[
                    "/etc/audit directory 0750 root root\n/etc/audit/auditd.conf file 0600 root root",
                ],
                &["absent"],
            ],
            &[
                &["/etc/audit/auditd.conf file 0641 root root"],
                &["/etc/audit/auditd.conf file 0750 root root"],
                &["/etc/audit/auditd.conf file 0640 adm root"],
                &["/etc/audit/auditd.conf file 0640 root adm"],
                &[
                    "/etc/audit/auditd.conf file 0640 root root\n/etc/audit/rules.d/a.rules file 0644 root root",
                ],
                // Who can write to a folder can replace each file in it.
                &["/etc/audit/rules.d directory 0770 root root"],
                &["/etc/audit directory 0755 root root"],
                &["/etc/audit directory 0750 root adm"],
            ],
        ),
        (
            "audit-log-dir-perms",
            &[&["directory 0700 root root", LOG], &["absent", "unset"]],
            &[
                &["directory 0751 root adm", LOG],
                &["directory 0750 adm adm", LOG],
                // The records are in another folder, which no read of the check looks at.
                &["directory 0750 root adm", "/srv/audit/audit.log"],
                &["absent", "/srv/audit/audit.log"],
            ],
        ),
        (
            "audit-log-files-perms",
            &[
                &["/var/log/audit/audit.log file 0400 root root", LOG],
                &["absent", "unset"],
            ],
            &[
                &["/var/log/audit/audit.log file 0640 root adm", LOG],
                &["/var/log/audit/audit.log file 0600 adm adm", LOG],
                &["/var/log/audit/audit.log file 0600 root users", LOG],
                &["absent", "/srv/audit/audit.log"],
            ],
        ),
        (
            "audit-tools-perms",
            &[&["/sbin/auditctl file 0750 root adm"], &["absent"]],
            &[
                &["/sbin/auditctl file 0775 root root"],
                &["/sbin/auditctl file 0755 adm root"],
                &["/sbin/auditctl file 4755 root root"],
            ],
        ),
        (
            "audit-aide-installed",
            &[&["0.17.4-1ubuntu0.2"]],
            &[&["not-installed"]],
        ),
        (
            "audit-aide-scheduled",
            &[&["enabled active", "file 0600 _aide root"]],
            &[
                &["enabled inactive", "file 0600 _aide root"],
                &["not-found", "file 0600 _aide root"],
                // The timer runs only until the next start.
                &["disabled active", "file 0600 _aide root"],
                // Each run of AIDE fails.
                &["enabled active", "absent"],
            ],
        ),
        ("audit-aide-audit-tools", &[&["present"]], &[&["unset"]]),
    ];
    for (id, clean, finding) in cases {
        for values in clean {
            assert_eq!(state(id, values), State::Clean, "{id} {values:?}");
        }
        for values in finding {
            assert_eq!(state(id, values), State::Finding, "{id} {values:?}");
        }
    }
    let sets = AUDIT_CHECKS
        .iter()
        .filter(|row| row.3[0].starts_with("audit_ruleset "));
    assert_eq!(cases.len() + sets.count(), AUDIT_CHECKS.len());
}

/// A set of rules must be loaded now and be there after the next start.
#[test]
fn a_set_of_rules_needs_both_reads() {
    let mut sets = 0;
    for (id, _, _, reads) in AUDIT_CHECKS {
        let Some(set) = reads[0].strip_prefix("audit_ruleset ") else {
            continue;
        };
        sets += 1;
        assert_eq!(id, format!("audit-rules-{set}"));
        for (loaded, stored, expected) in [
            ("complete", "complete", State::Clean),
            ("complete", "missing 1", State::Finding),
            ("missing 1", "complete", State::Finding),
        ] {
            assert_eq!(
                state(id, &[loaded, stored]),
                expected,
                "{id} {loaded} {stored}"
            );
        }
    }
    assert_eq!(sets, 17);
}

/// Without auditd or aide, a check that needs it is no second finding: nothing is known.
#[test]
fn a_check_waits_for_the_check_that_it_requires() {
    let library = built_in();
    for (id, _, requires, _) in AUDIT_CHECKS {
        let Some(required) = requires else {
            continue;
        };
        let check = get(&library, id);
        let not_clean = RequirementState::NotClean {
            state: State::Finding,
            reason: None,
        };
        let e = evaluate(&check, Some("debian 13"), &[], &[(required, not_clean)]);
        assert_eq!(e.state, State::NotChecked, "{id}");
        assert_eq!(e.reason.as_deref(), Some("requirement_not_met"), "{id}");
    }
}
