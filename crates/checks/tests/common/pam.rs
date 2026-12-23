//! The checks of `facts_pam.rs` with their table.

/// The checks of `pam`: the id, the exposure, whether `baseline` has the check, and the setting of its
/// `config_set` step (`None` for a check that gives advice only).
#[rustfmt::skip]
pub const PAM_CHECKS: [(&str, &str, bool, Option<&str>); 21] = [
    ("pam-faildelay", "hardening", false, None),
    ("pam-faillock-audit", "detection", false, Some("faillock audit")),
    ("pam-faillock-deny", "initial-access", true, Some("faillock deny-5")),
    ("pam-faillock-interval", "hardening", false, Some("faillock fail_interval-900")),
    ("pam-faillock-present", "initial-access", true, None),
    ("pam-faillock-root", "hardening", false, Some("faillock even_deny_root")),
    ("pam-faillock-unlock-time", "hardening", true, Some("faillock unlock_time-900")),
    ("pam-lastlog", "detection", false, None),
    ("pam-nullok-off", "initial-access", true, None),
    ("pam-pwhistory-present", "hardening", false, None),
    ("pam-pwquality-classes", "hardening", false, Some("pwquality minclass-4")),
    ("pam-pwquality-dictcheck", "hardening", true, Some("pwquality dictcheck-1")),
    ("pam-pwquality-difok", "hardening", false, Some("pwquality difok-8")),
    ("pam-pwquality-enforcing", "hardening", true, Some("pwquality enforcing-1")),
    ("pam-pwquality-maxrepeat", "hardening", false, Some("pwquality maxrepeat-3")),
    ("pam-pwquality-maxsequence", "hardening", false, Some("pwquality maxsequence-3")),
    ("pam-pwquality-minlen", "hardening", true, Some("pwquality minlen-14")),
    ("pam-pwquality-present", "privilege-escalation", true, None),
    ("pam-pwquality-root", "hardening", false, Some("pwquality enforce_for_root")),
    ("pam-unix-present", "initial-access", true, None),
    ("pam-unix-strong-hash", "privilege-escalation", true, None),
];
