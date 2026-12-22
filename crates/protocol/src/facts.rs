//! The facts of the helper's `inspect`, with the forms of their arguments and of their values.

use crate::args::{
    ArgError, valid_account_name, valid_distribution, valid_package_name, valid_plan_id,
    valid_port, valid_seawall_table, valid_sshd_keyword,
};
use crate::debver::valid_debian_version;
use crate::parse::approvers::{MAX_APPROVERS, REASONS};
use crate::parse::cgroup::valid_unit;
use crate::sshsig::{valid_fingerprint, valid_key_id};
use crate::tables::LISTENING_VALUES;

/// The facts that the helper's `inspect` prints, in the order of "Closed lists".
pub const FACTS: [&str; 13] = [
    "ssh_password_login",
    "account_state",
    "listening",
    "package_version",
    "helper_checksum",
    "pending",
    "os_release",
    APPROVER_KEYS,
    "sshd_option",
    "sshd_match_keywords",
    "listening_ports",
    "firewall_input",
    "seawall_tables",
];

/// The name of the fact `approver_keys`, whose value has the form [`ValueForm::ApproverKeys`]: the
/// keys of the target's approvers file.
pub const APPROVER_KEYS: &str = "approver_keys";

/// The most bytes that one `inspect` prints: [`Fact::max_output`] of every fact of [`FACTS`] but
/// `listening_ports`. The tool treats a longer output as `helper_failed`.
pub const MAX_OUTPUT: usize = 64 * 1024;

/// The most bytes of the facts with many lines: [`Fact::max_output`] of `listening_ports`.
pub const MAX_LONG_OUTPUT: usize = 256 * 1024;

/// The form of the argument word of a fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgForm {
    /// An account name: [`valid_account_name`].
    AccountName,
    /// A port: [`valid_port`].
    Port,
    /// A package name: [`valid_package_name`].
    PackageName,
    /// A keyword of the SSH server: [`valid_sshd_keyword`].
    SshdKeyword,
}

impl ArgForm {
    /// Whether the word has this form.
    pub fn check(self, word: &str) -> bool {
        match self {
            Self::AccountName => valid_account_name(word),
            Self::Port => valid_port(word),
            Self::PackageName => valid_package_name(word),
            Self::SshdKeyword => valid_sshd_keyword(word),
        }
    }
}

/// The form of the value that the helper prints for a fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueForm {
    /// One of these words.
    OneOf(&'static [&'static str]),
    /// A Debian version or `not-installed`.
    DebianVersionOrNotInstalled,
    /// 64 lower-case hexadecimal digits of SHA-256.
    Sha256Hex,
    /// `none`, or plan ids one per line, sorted and with no repeat.
    PlanIdsOrNone,
    /// `<id> <version>`: [`valid_distribution`].
    Distribution,
    /// The enrolled approver keys: `none`, `invalid <reason>` with a reason of the approvers file,
    /// or 1 to 64 lines `<key id> <SHA256 fingerprint>` with no key id and no fingerprint twice.
    ApproverKeys,
    /// The value of an option of the SSH server: one or more lines, each not empty, with no blank
    /// at either end and no control character. The word `unset` is one of these values.
    SshdOption,
    /// `none`, or keywords of the SSH server ([`valid_sshd_keyword`]) other than `none`, one per
    /// line, sorted and with no repeat.
    SshdMatchKeywords,
    /// `none`, or lines `<tcp|udp> <port> <local|non-local> <unit or -> <yes|no>` with no repeat,
    /// sorted field by field, the port as a number.
    ListeningPorts,
    /// `<manager> <policy> <loopback_guard> <ssh_limit>`, each one word of a closed list.
    FirewallInput,
    /// `none`, or lines `seawall-<plan id> <loaded|missing>`, sorted and with no table twice.
    SeawallTables,
}

/// The form of one field of a line, for a [`ValueForm`] whose lines have fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldForm {
    /// One of these words.
    OneOf(&'static [&'static str]),
    /// A port: [`valid_port`].
    Port,
    /// The full name of a service or scope unit, or `-`.
    UnitOrNone,
    /// The name of a Seawall firewall table: [`valid_seawall_table`].
    SeawallTable,
    /// A keyword of the SSH server: [`valid_sshd_keyword`].
    SshdKeyword,
}

impl FieldForm {
    /// Whether the word has this form.
    pub fn check(self, word: &str) -> bool {
        match self {
            Self::OneOf(words) => words.contains(&word),
            Self::Port => valid_port(word),
            Self::UnitOrNone => word == "-" || valid_unit(word),
            Self::SeawallTable => valid_seawall_table(word),
            Self::SshdKeyword => valid_sshd_keyword(word),
        }
    }
}

const YES_NO: FieldForm = FieldForm::OneOf(&["yes", "no"]);

impl ValueForm {
    /// Whether the value has this form.
    pub fn check(self, value: &str) -> bool {
        match self {
            Self::OneOf(values) => values.contains(&value),
            Self::DebianVersionOrNotInstalled => {
                value == "not-installed" || valid_debian_version(value)
            }
            Self::Sha256Hex => {
                value.len() == 64
                    && value
                        .bytes()
                        .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
            }
            Self::PlanIdsOrNone => {
                value == "none" || {
                    let lines: Vec<&str> = value.split('\n').collect();
                    lines.iter().all(|l| valid_plan_id(l)) && lines.windows(2).all(|w| w[0] < w[1])
                }
            }
            Self::Distribution => valid_distribution(value),
            Self::ApproverKeys => valid_approver_keys(value),
            Self::SshdOption => value.split('\n').all(|l| {
                !l.is_empty() && l.trim_matches([' ', '\t']) == l && !l.contains(char::is_control)
            }),
            Self::SshdMatchKeywords => {
                value == "none" || {
                    let lines: Vec<&str> = value.split('\n').collect();
                    lines.iter().all(|l| *l != "none" && valid_sshd_keyword(l))
                        && lines.windows(2).all(|w| w[0] < w[1])
                }
            }
            Self::ListeningPorts => {
                value == "none"
                    || sorted_lines(value, |line| {
                        let f = self.split_fields(line)?;
                        Some((f[0], f[1].parse::<u16>().ok()?, f[2], f[3], f[4]))
                    })
            }
            Self::FirewallInput => self.split_fields(value).is_some(),
            Self::SeawallTables => {
                value == "none" || sorted_lines(value, |line| self.split_fields(line).map(|f| f[0]))
            }
        }
    }

    /// Whether a value of this form can have more than one line.
    pub fn multi_line(self) -> bool {
        match self {
            Self::PlanIdsOrNone
            | Self::ApproverKeys
            | Self::SshdOption
            | Self::SshdMatchKeywords
            | Self::ListeningPorts
            | Self::SeawallTables => true,
            Self::OneOf(_)
            | Self::DebianVersionOrNotInstalled
            | Self::Sha256Hex
            | Self::Distribution
            | Self::FirewallInput => false,
        }
    }

    /// The forms of the fields of a line, which one space separates. Empty for a form whose lines
    /// have no fields to compare.
    pub fn fields(self) -> &'static [FieldForm] {
        match self {
            Self::SshdMatchKeywords => &[FieldForm::SshdKeyword],
            Self::ListeningPorts => &[
                FieldForm::OneOf(&["tcp", "udp"]),
                FieldForm::Port,
                FieldForm::OneOf(&["local", "non-local"]),
                FieldForm::UnitOrNone,
                YES_NO,
            ],
            Self::FirewallInput => &[
                FieldForm::OneOf(&["none", "ufw", "firewalld", "nftables", "mixed"]),
                FieldForm::OneOf(&["drop", "accept"]),
                YES_NO,
                YES_NO,
            ],
            Self::SeawallTables => &[
                FieldForm::SeawallTable,
                FieldForm::OneOf(&["loaded", "missing"]),
            ],
            Self::OneOf(_)
            | Self::DebianVersionOrNotInstalled
            | Self::Sha256Hex
            | Self::PlanIdsOrNone
            | Self::Distribution
            | Self::ApproverKeys
            | Self::SshdOption => &[],
        }
    }

    /// The fields of a line, when it has the number of [`ValueForm::fields`] and each has its form.
    fn split_fields(self, line: &str) -> Option<Vec<&str>> {
        let forms = self.fields();
        let words: Vec<&str> = line.split(' ').collect();
        let fits = words.len() == forms.len() && forms.iter().zip(&words).all(|(f, w)| f.check(w));
        fits.then_some(words)
    }
}

/// Whether each line has a key, and the keys rise with no repeat.
fn sorted_lines<'a, K: PartialOrd>(value: &'a str, key: impl Fn(&'a str) -> Option<K>) -> bool {
    value
        .split('\n')
        .map(key)
        .collect::<Option<Vec<K>>>()
        .is_some_and(|keys| keys.windows(2).all(|w| w[0] < w[1]))
}

/// A value of [`ValueForm::ApproverKeys`].
fn valid_approver_keys(value: &str) -> bool {
    if value == "none" {
        return true;
    }
    // A reason never carries a `SHA256:` fingerprint and a key line always does, so a value
    // that starts with the key id `invalid` falls through to the key lines.
    if value
        .strip_prefix("invalid ")
        .is_some_and(|reason| REASONS.contains(&reason))
    {
        return true;
    }
    let mut ids = Vec::new();
    let mut fingerprints = Vec::new();
    for line in value.split('\n') {
        let Some((id, fingerprint)) = line.split_once(' ') else {
            return false;
        };
        if !valid_key_id(id)
            || !valid_fingerprint(fingerprint)
            || ids.contains(&id)
            || fingerprints.contains(&fingerprint)
        {
            return false;
        }
        ids.push(id);
        fingerprints.push(fingerprint);
    }
    ids.len() <= MAX_APPROVERS
}

/// A fact of the helper's `inspect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fact {
    /// `ssh_password_login`
    SshPasswordLogin,
    /// `account_state <name>`
    AccountState,
    /// `listening <port>`
    Listening,
    /// `package_version <name>`
    PackageVersion,
    /// `helper_checksum`
    HelperChecksum,
    /// `pending`
    Pending,
    /// `os_release`
    OsRelease,
    /// `approver_keys`
    ApproverKeys,
    /// `sshd_option <keyword>`
    SshdOption,
    /// `sshd_match_keywords`
    SshdMatchKeywords,
    /// `listening_ports`
    ListeningPorts,
    /// `firewall_input`
    FirewallInput,
    /// `seawall_tables`
    SeawallTables,
}

impl Fact {
    /// Every fact, in the order of [`FACTS`].
    pub const ALL: [Self; 13] = [
        Self::SshPasswordLogin,
        Self::AccountState,
        Self::Listening,
        Self::PackageVersion,
        Self::HelperChecksum,
        Self::Pending,
        Self::OsRelease,
        Self::ApproverKeys,
        Self::SshdOption,
        Self::SshdMatchKeywords,
        Self::ListeningPorts,
        Self::FirewallInput,
        Self::SeawallTables,
    ];

    /// The name of the fact, as in [`FACTS`].
    pub fn name(self) -> &'static str {
        FACTS[self as usize]
    }

    /// The fact of this name, if there is one.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.name() == name)
    }

    /// The forms of the argument words of the fact, one for each word. Empty for a fact that
    /// takes none.
    pub fn arguments(self) -> &'static [ArgForm] {
        match self {
            Self::AccountState => &[ArgForm::AccountName],
            Self::Listening => &[ArgForm::Port],
            Self::PackageVersion => &[ArgForm::PackageName],
            Self::SshdOption => &[ArgForm::SshdKeyword],
            Self::SshPasswordLogin
            | Self::HelperChecksum
            | Self::Pending
            | Self::OsRelease
            | Self::ApproverKeys
            | Self::SshdMatchKeywords
            | Self::ListeningPorts
            | Self::FirewallInput
            | Self::SeawallTables => &[],
        }
    }

    /// The form of the value that the helper prints for the fact.
    pub fn value_form(self) -> ValueForm {
        match self {
            Self::SshPasswordLogin => ValueForm::OneOf(&["enabled", "disabled"]),
            Self::AccountState => ValueForm::OneOf(&["absent", "locked", "unlocked"]),
            Self::Listening => ValueForm::OneOf(&LISTENING_VALUES),
            Self::PackageVersion => ValueForm::DebianVersionOrNotInstalled,
            Self::HelperChecksum => ValueForm::Sha256Hex,
            Self::Pending => ValueForm::PlanIdsOrNone,
            Self::OsRelease => ValueForm::Distribution,
            Self::ApproverKeys => ValueForm::ApproverKeys,
            Self::SshdOption => ValueForm::SshdOption,
            Self::SshdMatchKeywords => ValueForm::SshdMatchKeywords,
            Self::ListeningPorts => ValueForm::ListeningPorts,
            Self::FirewallInput => ValueForm::FirewallInput,
            Self::SeawallTables => ValueForm::SeawallTables,
        }
    }

    /// Whether the helper can print the value for this fact: the value has the fact's
    /// [`ValueForm`].
    pub fn can_print(self, value: &str) -> bool {
        self.value_form().check(value)
    }

    /// The most bytes of the fact's output, its line feed included, alone or as an entry of a
    /// batch. A longer value cannot be read. [`MAX_LONG_OUTPUT`] for `listening_ports`, and
    /// [`MAX_OUTPUT`] for every other fact of [`FACTS`].
    pub fn max_output(self) -> usize {
        match self {
            Self::SshPasswordLogin
            | Self::AccountState
            | Self::Listening
            | Self::PackageVersion
            | Self::HelperChecksum
            | Self::Pending
            | Self::OsRelease
            | Self::ApproverKeys
            | Self::SshdOption
            | Self::SshdMatchKeywords
            | Self::FirewallInput
            | Self::SeawallTables => MAX_OUTPUT,
            Self::ListeningPorts => MAX_LONG_OUTPUT,
        }
    }

    /// Checks the argument words of the fact: first their number, then the form of each.
    pub fn check_arguments(self, words: &[&str]) -> Result<(), ArgError> {
        check_words(self.arguments(), words, |form, word| form.check(word))
    }
}

/// Checks the number of words against the forms, then each word against its form.
pub(crate) fn check_words<F: Copy>(
    forms: &[F],
    words: &[&str],
    check: impl Fn(F, &str) -> bool,
) -> Result<(), ArgError> {
    if words.len() != forms.len() {
        return Err(ArgError::Count {
            expected: forms.len(),
            got: words.len(),
        });
    }
    match forms
        .iter()
        .zip(words)
        .position(|(&form, word)| !check(form, word))
    {
        Some(i) => Err(ArgError::Form { index: i + 1 }),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_is_the_helpers_facts() {
        assert_eq!(
            FACTS,
            [
                "ssh_password_login",
                "account_state",
                "listening",
                "package_version",
                "helper_checksum",
                "pending",
                "os_release",
                "approver_keys",
                "sshd_option",
                "sshd_match_keywords",
                "listening_ports",
                "firewall_input",
                "seawall_tables",
            ]
        );
        assert_eq!(Fact::ALL.map(Fact::name), FACTS);
        for fact in Fact::ALL {
            assert_eq!(Fact::from_name(fact.name()), Some(fact));
        }
        assert_eq!(Fact::from_name("ssh_password"), None);
        assert_eq!(MAX_OUTPUT, 65_536);
        for fact in Fact::ALL {
            let want = if fact == Fact::ListeningPorts {
                262_144
            } else {
                65_536
            };
            assert_eq!(fact.max_output(), want, "{fact:?}");
        }
    }

    #[test]
    fn value_forms() {
        assert_eq!(
            Fact::SshPasswordLogin.value_form(),
            ValueForm::OneOf(&["enabled", "disabled"])
        );
        assert_eq!(
            Fact::AccountState.value_form(),
            ValueForm::OneOf(&["absent", "locked", "unlocked"])
        );
        assert_eq!(
            Fact::Listening.value_form(),
            ValueForm::OneOf(&[
                "not-listening",
                "local-only",
                "non-local firewall=allowed",
                "non-local firewall=restricted",
                "non-local firewall=blocked",
            ])
        );
        assert_eq!(
            Fact::PackageVersion.value_form(),
            ValueForm::DebianVersionOrNotInstalled
        );
        assert_eq!(Fact::HelperChecksum.value_form(), ValueForm::Sha256Hex);
        assert_eq!(Fact::Pending.value_form(), ValueForm::PlanIdsOrNone);
        assert_eq!(Fact::OsRelease.value_form(), ValueForm::Distribution);
        assert_eq!(Fact::ApproverKeys.value_form(), ValueForm::ApproverKeys);
        assert_eq!(Fact::SshdOption.value_form(), ValueForm::SshdOption);
        assert_eq!(
            Fact::SshdMatchKeywords.value_form(),
            ValueForm::SshdMatchKeywords
        );
        assert_eq!(Fact::ListeningPorts.value_form(), ValueForm::ListeningPorts);
        assert_eq!(Fact::FirewallInput.value_form(), ValueForm::FirewallInput);
        assert_eq!(Fact::SeawallTables.value_form(), ValueForm::SeawallTables);
        for fact in Fact::ALL {
            let form = fact.value_form();
            let several = [
                Fact::Pending,
                Fact::ApproverKeys,
                Fact::SshdOption,
                Fact::SshdMatchKeywords,
                Fact::ListeningPorts,
                Fact::SeawallTables,
            ];
            assert_eq!(form.multi_line(), several.contains(&fact), "{fact:?}");
            let fields = match fact {
                Fact::SshdMatchKeywords => 1,
                Fact::ListeningPorts => 5,
                Fact::FirewallInput => 4,
                Fact::SeawallTables => 2,
                _ => 0,
            };
            assert_eq!(form.fields().len(), fields, "{fact:?}");
        }
    }

    #[test]
    fn network_value_forms() {
        let longest = format!("seawall-{} loaded", "a".repeat(64));
        let over = format!("seawall-{} loaded", "a".repeat(65));
        let cases: [(Fact, &[&str], &[&str]); 3] = [
            (
                Fact::ListeningPorts,
                &[
                    "none",
                    "tcp 22 non-local ssh.service yes",
                    "tcp 1 local - no",
                    "udp 65535 local user@1000.service no",
                    "tcp 9 local - no\ntcp 10 local - no\ntcp 10 non-local - no\nudp 2 local - no",
                    "tcp 22 local a.service no\ntcp 22 local b.scope no",
                ],
                &[
                    "",
                    "tcp 22 non-local ssh.service",
                    "tcp 22 non-local ssh.service yes no",
                    "tcp 0 local - no",
                    "tcp 65536 local - no",
                    "tcp 022 local - no",
                    "sctp 22 local - no",
                    "tcp 22 any - no",
                    "tcp 22 local a b.service no",
                    "tcp 22 local ssh no",
                    "tcp 22 local .service no",
                    "tcp 22 local - maybe",
                    "tcp  22 local - no",
                    "tcp 22 local - no\n",
                    "none\ntcp 22 local - no",
                    "tcp 22 local - no\nnone",
                    "tcp 22 local - no\ntcp 22 local - no",
                    "tcp 10 local - no\ntcp 9 local - no",
                    "udp 1 local - no\ntcp 2 local - no",
                ],
            ),
            (
                Fact::FirewallInput,
                &["none accept no no", "ufw drop yes yes", "mixed drop no no"],
                &[
                    "",
                    "none",
                    "none accept no",
                    "none accept no no no",
                    "iptables accept no no",
                    "ufw reject no no",
                    "ufw drop no maybe",
                    "ufw drop no no\nufw drop no no",
                ],
            ),
            (
                Fact::SeawallTables,
                &[
                    "none",
                    "seawall-p1 loaded",
                    "seawall-a missing\nseawall-b loaded",
                    longest.as_str(),
                ],
                &[
                    "",
                    "seawall-p1",
                    "seawall-p1 loaded x",
                    "seawall-p1 gone",
                    "p1 loaded",
                    "seawall- loaded",
                    "seawall-0a loaded",
                    "seawall-b loaded\nseawall-a loaded",
                    "seawall-a loaded\nseawall-a missing",
                    "none\nseawall-a loaded",
                    over.as_str(),
                ],
            ),
        ];
        for (fact, good, bad) in cases {
            for value in good {
                assert!(fact.can_print(value), "{fact:?} {value:?}");
            }
            for value in bad {
                assert!(!fact.can_print(value), "{fact:?} {value:?}");
            }
        }
    }

    #[test]
    fn can_print() {
        let hex = "0123456789abcdef".repeat(4);
        let cases: [(Fact, &[&str], &[&str]); 9] = [
            (
                Fact::SshPasswordLogin,
                &["enabled", "disabled"],
                &["", "Enabled", "yes", "enabled\n"],
            ),
            (
                Fact::AccountState,
                &["absent", "locked", "unlocked"],
                &["", "expired", "locked "],
            ),
            (
                Fact::Listening,
                &["not-listening", "local-only", "non-local firewall=blocked"],
                &["", "non-local", "non-local firewall=open"],
            ),
            (
                Fact::PackageVersion,
                &["not-installed", "1:2.3-4", "2.36-9+deb12u7"],
                &["", "installed", "a1.0", "1.0-"],
            ),
            (Fact::HelperChecksum, &[hex.as_str()], &["", "abc"]),
            (
                Fact::Pending,
                &["none", "p1", "a\nb", "A_1-b\n_x"],
                &["", "b\na", "a\na", "0p", "-p", "p1\n"],
            ),
            (
                Fact::OsRelease,
                &["debian 13", "ubuntu 24.04"],
                &["", "debian", "Debian 13", "debian  13"],
            ),
            (
                Fact::SshdOption,
                &[
                    "unset",
                    "none",
                    "no",
                    "22\n2222",
                    ".ssh/authorized_keys .ssh/authorized_keys2",
                    "b\na\na",
                ],
                &[
                    "",
                    " no",
                    "no ",
                    "no\t",
                    "no\n",
                    "\nno",
                    "a\n\nb",
                    "a\n b",
                    "a\tb",
                    "a\rb",
                    "a\u{1b}[0m",
                    "a\0",
                ],
            ),
            (
                Fact::SshdMatchKeywords,
                &["none", "permitrootlogin", "banner\npermitrootlogin"],
                &[
                    "",
                    "a",
                    "permitrootlogin\nbanner",
                    "banner\nbanner",
                    "PermitRootLogin",
                    "banner\nnone",
                    "none\nport",
                    "permitrootlogin yes",
                    "banner\n",
                ],
            ),
        ];
        for (fact, good, bad) in cases {
            for value in good {
                assert!(fact.can_print(value), "{fact:?} {value:?}");
            }
            for value in bad {
                assert!(!fact.can_print(value), "{fact:?} {value:?}");
            }
        }
        assert!(!Fact::HelperChecksum.can_print(&hex.to_uppercase()));
        assert!(!Fact::HelperChecksum.can_print(&hex[..63]));
    }

    #[test]
    fn approver_keys_value_form() {
        let fp = |c: char| format!("SHA256:{}", c.to_string().repeat(43));
        // 'E' is 4: its two low bits are zero, as the last character of 32 bytes needs.
        let (a, b) = (fp('A'), fp('E'));
        let two = format!("alice {a}\nbob-2 {b}");
        let many = |n: usize| {
            (0..n)
                .map(|i| format!("k{i} SHA256:{:A>43}", format!("{i}A")))
                .collect::<Vec<_>>()
                .join("\n")
        };
        let good = [
            "none".to_string(),
            "invalid bad_line".to_string(),
            "invalid bad_mode".to_string(),
            format!("alice {a}"),
            format!("invalid {a}"),
            format!("alice {a}\ninvalid {b}"),
            two.clone(),
            many(64),
        ];
        for value in &good {
            assert!(ValueForm::ApproverKeys.check(value), "{value:?}");
        }
        let bad = [
            String::new(),
            "None".to_string(),
            "invalid".to_string(),
            "invalid unknown".to_string(),
            "invalid bad_line\n".to_string(),
            format!("alice {a}\n"),
            format!("alice  {a}"),
            format!("Alice {a}"),
            format!("alice SHA256:{}", "A".repeat(42)),
            // The last of 43 characters carries two bits past the 32 bytes, which must be zero.
            format!("alice SHA256:{}B", "A".repeat(42)),
            format!("alice {a}\nalice {b}"),
            format!("alice {a}\nbob {a}"),
            format!("{two}\nnone"),
            many(65),
        ];
        for value in &bad {
            assert!(!ValueForm::ApproverKeys.check(value), "{value:?}");
        }
        assert_eq!(APPROVER_KEYS, "approver_keys");
        assert_eq!(Fact::from_name(APPROVER_KEYS), Some(Fact::ApproverKeys));
        for value in &good {
            assert!(Fact::ApproverKeys.can_print(value), "{value:?}");
        }
    }

    #[test]
    fn arguments() {
        assert_eq!(Fact::AccountState.arguments(), &[ArgForm::AccountName]);
        assert_eq!(Fact::Listening.arguments(), &[ArgForm::Port]);
        assert_eq!(Fact::PackageVersion.arguments(), &[ArgForm::PackageName]);
        assert_eq!(Fact::SshdOption.arguments(), &[ArgForm::SshdKeyword]);
        for fact in [
            Fact::SshPasswordLogin,
            Fact::HelperChecksum,
            Fact::Pending,
            Fact::OsRelease,
            Fact::ApproverKeys,
            Fact::SshdMatchKeywords,
            Fact::ListeningPorts,
            Fact::FirewallInput,
            Fact::SeawallTables,
        ] {
            assert!(fact.arguments().is_empty(), "{fact:?}");
        }
    }
}
