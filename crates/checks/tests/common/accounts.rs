//! The checks of `facts_accounts.rs` with their table.

use checks::StepType;

/// The checks of `accounts` that read a fact of the account and login files, or a key of a
/// configuration file: the id, the exposure, whether `baseline` has the check, the step type of its
/// fix with the setting (`None` for a check that gives advice only) and its reads. The helper
/// performs none of the step types.
pub type AccountRow = (
    &'static str,
    &'static str,
    bool,
    Option<(StepType, Option<&'static str>)>,
    &'static str,
);

#[rustfmt::skip]
pub const ACCOUNT_CHECKS: [AccountRow; 31] = [
    ("accounts-duplicate-name", "privilege-escalation", true, None, "accounts"),
    ("accounts-duplicate-uid", "privilege-escalation", true, None, "accounts"),
    ("accounts-empty-password", "initial-access", true, Some((StepType::AccountLockEmpty, None)), "accounts"),
    ("accounts-encrypt-method", "privilege-escalation", true, Some((StepType::ConfigSet, Some("login_defs ENCRYPT_METHOD-YESCRYPT"))), "config_value login_defs ENCRYPT_METHOD"),
    ("accounts-existing-inactive", "hardening", false, None, "accounts"),
    ("accounts-existing-max-age", "hardening", false, None, "accounts"),
    ("accounts-existing-min-age", "hardening", false, None, "accounts"),
    ("accounts-gid-exists", "hardening", true, None, "accounts"),
    ("accounts-home-exists", "hardening", true, None, "accounts"),
    ("accounts-home-owner-mode", "privilege-escalation", true, None, "accounts"),
    ("accounts-inactive", "hardening", false, Some((StepType::ConfigSet, Some("useradd_defaults INACTIVE-45"))), "config_value useradd_defaults INACTIVE"),
    ("accounts-invalid-shell-locked", "privilege-escalation", false, None, "accounts"),
    ("accounts-last-change-past", "hardening", true, None, "accounts"),
    ("accounts-nologin-not-in-shells", "hardening", false, None, "shells"),
    ("accounts-pass-max-days", "hardening", false, Some((StepType::ConfigSet, Some("login_defs PASS_MAX_DAYS-365"))), "config_value login_defs PASS_MAX_DAYS"),
    ("accounts-pass-min-days", "hardening", false, Some((StepType::ConfigSet, Some("login_defs PASS_MIN_DAYS-1"))), "config_value login_defs PASS_MIN_DAYS"),
    ("accounts-pass-warn-age", "hardening", true, Some((StepType::ConfigSet, Some("login_defs PASS_WARN_AGE-7"))), "config_value login_defs PASS_WARN_AGE"),
    ("accounts-password-shadowed", "initial-access", true, None, "accounts"),
    ("accounts-root-gid0", "privilege-escalation", true, None, "accounts"),
    ("accounts-root-locked", "initial-access", false, None, "accounts"),
    ("accounts-root-locked-or-set", "initial-access", true, None, "accounts"),
    ("accounts-root-path", "privilege-escalation", true, None, "root_path"),
    ("accounts-root-umask", "hardening", false, None, "shell_settings"),
    ("accounts-shadow-group-empty", "privilege-escalation", true, None, "groups, accounts"),
    ("accounts-shell-timeout", "hardening", false, None, "shell_settings"),
    ("accounts-system-no-shell", "privilege-escalation", false, Some((StepType::AccountNologin, None)), "accounts"),
    ("accounts-uid0-only-root", "privilege-escalation", true, None, "accounts"),
    ("accounts-umask-login-defs", "hardening", false, Some((StepType::ConfigSet, Some("login_defs UMASK-027"))), "config_value login_defs UMASK"),
    ("groups-duplicate-gid", "hardening", true, None, "groups"),
    ("groups-duplicate-name", "hardening", true, None, "groups"),
    ("groups-gid0-only-root", "privilege-escalation", true, None, "groups"),
];
