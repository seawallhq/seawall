//! The checks of `facts_sshd.rs` with their table.

/// The checks of `ssh` that read `sshd_option` or `sshd_match_keywords`: the id, the exposure,
/// whether `baseline` has the check, the setting of its `sshd_set` step (`None` for a check that
/// gives advice only) and the keywords that it reads. The one check with no keyword reads
/// `sshd_match_keywords`.
pub type SshRow = (
    &'static str,
    &'static str,
    bool,
    Option<&'static str>,
    &'static [&'static str],
);

#[rustfmt::skip]
pub const SSHD_CHECKS: [SshRow; 27] = [
    ("ssh-access-limited", "initial-access", true, None, &["allowusers", "allowgroups", "denyusers", "denygroups"]),
    ("ssh-banner", "hardening", true, Some("banner-issue-net"), &["banner"]),
    ("ssh-ciphers-fips", "initial-access", false, Some("ciphers-fips"), &["ciphers"]),
    ("ssh-ciphers-no-weak", "initial-access", true, Some("ciphers-no-weak"), &["ciphers"]),
    ("ssh-client-alive-count", "hardening", false, Some("clientalivecountmax-1"), &["clientalivecountmax"]),
    ("ssh-client-alive-interval", "hardening", true, Some("clientaliveinterval-300"), &["clientaliveinterval"]),
    ("ssh-empty-passwords-off", "initial-access", true, Some("permitemptypasswords-no"), &["permitemptypasswords"]),
    ("ssh-gssapi-off", "initial-access", false, Some("gssapiauthentication-no"), &["gssapiauthentication"]),
    ("ssh-hostbased-off", "initial-access", true, Some("hostbasedauthentication-no"), &["hostbasedauthentication"]),
    ("ssh-ignore-rhosts", "initial-access", true, Some("ignorerhosts-yes"), &["ignorerhosts"]),
    ("ssh-kex-fips", "initial-access", false, Some("kexalgorithms-fips"), &["kexalgorithms"]),
    ("ssh-kex-no-weak", "initial-access", true, Some("kexalgorithms-no-weak"), &["kexalgorithms"]),
    ("ssh-log-level", "detection", true, Some("loglevel-verbose"), &["loglevel"]),
    ("ssh-login-grace-time", "initial-access", true, Some("logingracetime-60"), &["logingracetime"]),
    ("ssh-macs-fips", "initial-access", false, Some("macs-fips"), &["macs"]),
    ("ssh-macs-no-weak", "initial-access", true, Some("macs-no-weak"), &["macs"]),
    ("ssh-match-overrides", "initial-access", false, None, &[]),
    ("ssh-max-auth-tries", "initial-access", true, Some("maxauthtries-4"), &["maxauthtries"]),
    ("ssh-max-sessions", "hardening", true, Some("maxsessions-10"), &["maxsessions"]),
    ("ssh-max-startups", "initial-access", true, Some("maxstartups-10-30-60"), &["maxstartups"]),
    ("ssh-pubkey-auth", "initial-access", true, Some("pubkeyauthentication-yes"), &["pubkeyauthentication"]),
    ("ssh-root-login-off", "initial-access", true, Some("permitrootlogin-no"), &["permitrootlogin"]),
    ("ssh-tcp-forwarding-off", "initial-access", false, Some("allowtcpforwarding-no"), &["allowtcpforwarding", "disableforwarding"]),
    ("ssh-use-pam", "initial-access", true, Some("usepam-yes"), &["usepam"]),
    ("ssh-user-environment-off", "privilege-escalation", true, Some("permituserenvironment-no"), &["permituserenvironment"]),
    ("ssh-x11-forwarding-off", "initial-access", true, Some("x11forwarding-no"), &["x11forwarding", "disableforwarding"]),
    ("ssh-x11-localhost", "hardening", false, Some("x11uselocalhost-yes"), &["x11uselocalhost"]),
];
