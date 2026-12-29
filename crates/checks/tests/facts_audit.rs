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

/// The values of each check that reads one thing, clean and finding. The values on the range are in
/// `range/plants.toml`, and these are the edges beside them.
#[test]
fn the_edge_values_of_the_audit_checks() {
    type Case = (
        &'static str,
        &'static [&'static str],
        &'static [&'static str],
    );
    const WEAK: &[&str] = &["ignore", "syslog", "suspend", "unset"];
    let cases: [Case; 18] = [
        (
            "audit-installed",
            &["0 1 8192", "2 1 8192"],
            &["not-installed"],
        ),
        (
            "audit-active",
            &["enabled active"],
            &[
                "disabled active",
                "enabled inactive",
                "enabled failed",
                "masked inactive",
                "not-found",
            ],
        ),
        (
            "audit-rules-immutable",
            &["2 0 64"],
            &["1 2 8192", "0 1 8192"],
        ),
        (
            "audit-space-left-action",
            &["email", "exec", "single", "halt"],
            WEAK,
        ),
        (
            "audit-admin-space-left-action",
            &["email", "exec", "single", "halt"],
            WEAK,
        ),
        ("audit-disk-full-action", &["exec", "single", "halt"], WEAK),
        ("audit-disk-error-action", &["exec", "single", "halt"], WEAK),
        ("audit-max-log-file", &["8", "32"], &["7", "0", "unset"]),
        (
            "audit-max-log-file-action",
            &["keep_logs", "rotate"],
            &["ignore", "syslog", "suspend", "unset"],
        ),
        ("audit-boot-enabled", &["1", "on"], &["0", "off", "absent"]),
        (
            "audit-backlog-limit",
            &["8192", "16384"],
            &["8191", "absent"],
        ),
        (
            "audit-conf-perms",
            &["/etc/audit/auditd.conf file 0600 root root", "absent"],
            &[
                "/etc/audit/auditd.conf file 0641 root root",
                "/etc/audit/auditd.conf file 0640 adm root",
                "/etc/audit/auditd.conf file 0640 root adm",
                "/etc/audit/auditd.conf file 0640 root root\n/etc/audit/rules.d/a.rules file 0644 root root",
            ],
        ),
        (
            "audit-log-dir-perms",
            &["directory 0700 root root", "absent"],
            &["directory 0751 root adm", "directory 0750 adm adm"],
        ),
        (
            "audit-log-files-perms",
            &["/var/log/audit/audit.log file 0400 root root", "absent"],
            &[
                "/var/log/audit/audit.log file 0640 root adm",
                "/var/log/audit/audit.log file 0600 adm adm",
                "/var/log/audit/audit.log file 0600 root users",
            ],
        ),
        (
            "audit-tools-perms",
            &["/sbin/auditctl file 0750 root adm", "absent"],
            &[
                "/sbin/auditctl file 0775 root root",
                "/sbin/auditctl file 0755 adm root",
                "/sbin/auditctl file 4755 root root",
            ],
        ),
        (
            "audit-aide-installed",
            &["0.17.4-1ubuntu0.2"],
            &["not-installed"],
        ),
        (
            "audit-aide-scheduled",
            &["enabled active", "disabled active"],
            &["enabled inactive", "not-found"],
        ),
        ("audit-aide-audit-tools", &["present"], &["unset"]),
    ];
    for (id, clean, finding) in cases {
        for value in clean {
            assert_eq!(state(id, &[value]), State::Clean, "{id} {value:?}");
        }
        for value in finding {
            assert_eq!(state(id, &[value]), State::Finding, "{id} {value:?}");
        }
    }
    let one_read = |row: &&(&str, bool, Option<&str>, &[&str])| row.3.len() == 1;
    assert_eq!(cases.len(), AUDIT_CHECKS.iter().filter(one_read).count());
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
