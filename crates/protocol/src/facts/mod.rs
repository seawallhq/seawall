//! The facts of the helper's `inspect`. The list below the `mod` lines is the closed list of every
//! fact, and each fact has one record in its own file: its name, whether the helper reads it, the
//! forms of its arguments and of its value, and its output limit. `forms.rs` holds the vocabulary
//! of the records.
//!
//! A declared fact is in the list and not implemented: [`Fact::from_name`] does not give it, so the
//! helper, the loader of the checks and the gateway refuse it as they refuse a name that is not in
//! the list.

use crate::args::ArgError;

mod accounts;
mod apparmor;
mod approver_keys;
mod apt_setting;
mod apt_sources;
mod audit;
mod banner;
mod config_value;
mod file_meta;
mod firewall;
mod forms;
mod grub_password;
mod helper_checksum;
mod kernel_cmdline;
mod kernel_release;
mod kmod;
mod limits;
mod listening;
mod listening_ports;
mod login_files;
mod mount;
mod nonce;
mod os_release;
mod packages;
mod pam_stack;
mod parts;
mod pending;
mod scan;
mod sshd;
mod sudo;
mod sysctl;
#[cfg(test)]
mod testing;
mod time_sync;
mod units;

pub use accounts::HOME_NOT_MOUNTED;
pub use approver_keys::NAME as APPROVER_KEYS;
pub use config_value::MAX_CONFIG_VALUE;
pub use file_meta::FILE_TYPES;
pub use forms::{ArgForm, Compares, FieldForm, ItemKey, ValueForm, escape};
pub use nonce::NONCE_VALUES;
pub use scan::{
    HOME_FILE, HOME_KINDS, INCOMPLETE_REASONS, LEFT_OUT, MAX_CLASS_LINES, MAX_EXCLUDED,
    MAX_LEFT_OUT, MAX_LEFT_OUT_BYTES, NO_PACKAGE, PACKAGE_STATES, SCAN_CLASSES, SETUID_STATE_FIELD,
    ScanClass, scan_class_form,
};

pub(crate) use forms::{escape_with, valid_escaped, valid_escaped_with};
pub(crate) use pam_stack::PAM_TYPES;
pub(crate) use units::LISTED_STATES;

/// Makes [`Fact`], [`Fact::ALL`] and the way from a fact to its record from one list.
macro_rules! facts {
    ($($fact:ident = $module:ident::$record:ident,)*) => {
        /// A fact of the helper's `inspect`. The name of a fact is its variant in lower case with
        /// `_` between the words.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Fact {
            $(
                #[doc = concat!("The fact of `src/facts/", stringify!($module), ".rs`.")]
                $fact,
            )*
        }

        impl Fact {
            /// Every fact, sorted by name, those that are only declared included.
            pub const ALL: &'static [Self] = &[$(Self::$fact,)*];

            fn record(self) -> &'static FactRecord {
                match self {
                    $(Self::$fact => &$module::$record,)*
                }
            }
        }
    };
}

// The closed list of facts, sorted by name, one per line.
facts! {
    AccountState = accounts::ACCOUNT_STATE,
    Accounts = accounts::ACCOUNTS,
    ActiveUnits = units::ACTIVE_UNITS,
    Apparmor = apparmor::APPARMOR,
    ApproverKeys = approver_keys::APPROVER_KEYS,
    AptSetting = apt_setting::APT_SETTING,
    AptSources = apt_sources::APT_SOURCES,
    AptSourcesUnsigned = apt_sources::APT_SOURCES_UNSIGNED,
    AuditRuleset = audit::AUDIT_RULESET,
    AuditRulesetPersisted = audit::AUDIT_RULESET_PERSISTED,
    AuditStatus = audit::AUDIT_STATUS,
    Banner = banner::BANNER,
    ConfigValue = config_value::CONFIG_VALUE,
    FileMeta = file_meta::FILE_META,
    FirewallInput = firewall::FIREWALL_INPUT,
    GlobMeta = file_meta::GLOB_META,
    Groups = accounts::GROUPS,
    GrubPassword = grub_password::GRUB_PASSWORD,
    HelperChecksum = helper_checksum::HELPER_CHECKSUM,
    KernelCmdline = kernel_cmdline::KERNEL_CMDLINE,
    KernelRelease = kernel_release::KERNEL_RELEASE,
    Kmod = kmod::KMOD,
    Limits = limits::LIMITS,
    Listening = listening::LISTENING,
    ListeningPorts = listening_ports::LISTENING_PORTS,
    Mount = mount::MOUNT,
    MountPersisted = mount::MOUNT_PERSISTED,
    Nonce = nonce::NONCE,
    OsRelease = os_release::OS_RELEASE,
    PackageVersion = packages::PACKAGE_VERSION,
    PackageVersions = packages::PACKAGE_VERSIONS,
    PamStack = pam_stack::PAM_STACK,
    Parts = parts::PARTS_FACT,
    Pending = pending::PENDING,
    RootPath = login_files::ROOT_PATH,
    Scan = scan::SCAN,
    SeawallTables = firewall::SEAWALL_TABLES,
    ShellSettings = login_files::SHELL_SETTINGS,
    Shells = login_files::SHELLS,
    SshPasswordLogin = sshd::SSH_PASSWORD_LOGIN,
    SshdHostKeys = sshd::SSHD_HOST_KEYS,
    SshdMatchKeywords = sshd::SSHD_MATCH_KEYWORDS,
    SshdOption = sshd::SSHD_OPTION,
    SudoDefaults = sudo::SUDO_DEFAULTS,
    SudoRules = sudo::SUDO_RULES,
    Sysctl = sysctl::SYSCTL,
    SysctlPersisted = sysctl::SYSCTL_PERSISTED,
    TimeSync = time_sync::TIME_SYNC,
    Unit = units::UNIT,
}

/// The most bytes that one `inspect` prints for a fact with no larger limit of its own:
/// [`Fact::max_output`] gives the limit of each fact. The tool treats a longer output as
/// `helper_failed`.
pub const MAX_OUTPUT: usize = 64 * 1024;

/// The most bytes of a fact with many lines, such as `accounts` and `active_units`.
pub const MAX_LONG_OUTPUT: usize = 256 * 1024;

/// The most bytes of `package_versions` and `scan`: [`Fact::max_output`] of a fact with one line per
/// installed package, or per file that a class takes.
pub const MAX_PACKAGES_OUTPUT: usize = 4 * 1024 * 1024;

/// What the tool and the helper know of one fact.
struct FactRecord {
    name: &'static str,
    /// Whether the helper reads the fact.
    implemented: bool,
    arguments: Arguments,
    value: ValueForm,
    /// The most bytes of the output, its line feed included.
    max_output: usize,
}

impl FactRecord {
    /// A fact that the helper does not read yet. It takes no argument and can print no value, so
    /// it fails closed where it is read by mistake.
    #[expect(dead_code, reason = "the helper reads every fact of the list")]
    const fn declared(name: &'static str) -> Self {
        Self {
            name,
            implemented: false,
            arguments: Arguments::NONE,
            value: ValueForm::one_line(|_| false),
            max_output: MAX_OUTPUT,
        }
    }
}

/// The argument words of a fact.
struct Arguments {
    /// The form of each word. The last one can stand for more words than one
    /// ([`ArgForm::words_at_most`]).
    forms: &'static [ArgForm],
    /// What the refusal of a wrong number of words says that the fact takes.
    takes: &'static str,
    /// The refusal of a word that does not have its form.
    refusal: &'static str,
    /// Whether the words fit together, for words that each have their form.
    fit: Option<fn(&[&str]) -> bool>,
}

impl Arguments {
    /// The fact takes no argument, and has no word that could be refused for its form.
    const NONE: Self = Self {
        forms: &[],
        takes: "no argument",
        refusal: "",
        fit: None,
    };
}

impl Fact {
    /// The name of the fact.
    pub fn name(self) -> &'static str {
        self.record().name
    }

    /// The implemented fact of this name, if there is one. `None` for a fact that is only declared,
    /// so a caller refuses it as it refuses any other unknown name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::implemented().find(|f| f.name() == name)
    }

    /// Whether the helper reads the fact. The mark is in the fact's own file.
    pub fn is_implemented(self) -> bool {
        self.record().implemented
    }

    /// The facts that the helper reads, sorted by name.
    pub fn implemented() -> impl Iterator<Item = Self> {
        Self::ALL.iter().copied().filter(|f| f.is_implemented())
    }

    /// The forms of the argument words of the fact, one for each word, or one for all the excluded
    /// paths of `scan`. Empty for a fact that takes none.
    pub fn arguments(self) -> &'static [ArgForm] {
        self.record().arguments.forms
    }

    /// The form of the value that the helper prints for the fact.
    pub fn value_form(self) -> &'static ValueForm {
        &self.record().value
    }

    /// Whether the helper can print the value for this fact: the value has the fact's
    /// [`ValueForm`].
    pub fn can_print(self, value: &str) -> bool {
        self.value_form().check(value)
    }

    /// The most bytes of the fact's output, its line feed included, alone or as an entry of a
    /// batch. A longer value cannot be read.
    pub fn max_output(self) -> usize {
        self.record().max_output
    }

    /// Checks the argument words of the fact: first their number, then the form of each. The words
    /// of `config_value` must also be a pair of [`CONFIG_KEYS`](crate::tables::CONFIG_KEYS): a key
    /// of another file is refused.
    pub fn check_arguments(self, words: &[&str]) -> Result<(), ArgError> {
        let arguments = &self.record().arguments;
        if let [form] = arguments.forms
            && let Some(most) = form.most()
        {
            if words.len() > most {
                return Err(ArgError::Count {
                    expected: most,
                    got: words.len(),
                });
            }
            return check_words(&vec![*form; words.len()], words, ArgForm::check);
        }
        check_words(arguments.forms, words, ArgForm::check)?;
        match arguments.fit {
            Some(fit) if !fit(words) => Err(ArgError::Form { index: words.len() }),
            _ => Ok(()),
        }
    }

    /// Whether the fact can be read with no argument word: it takes none, or each can be left out.
    pub fn reads_alone(self) -> bool {
        self.check_arguments(&[]).is_ok()
    }

    /// What the fact takes, in the words of the refusal of a wrong number of words: such as
    /// `one port`, or `no argument`.
    pub fn takes(self) -> &'static str {
        self.record().arguments.takes
    }

    /// The reason with which the helper refuses a word that does not have its form. `None` for a
    /// fact that takes no argument.
    pub fn argument_refusal(self) -> Option<&'static str> {
        let arguments = &self.record().arguments;
        (!arguments.forms.is_empty()).then_some(arguments.refusal)
    }

    /// Whether the words have the form of the ids of the fact's table, and the table does not hold
    /// them: a path id, a glob id, a PAM service, a file id with a key, a boot parameter, a banner
    /// id or an APT key. A later version can have such an id, so a batch gives it an entry of its
    /// own, as it does for an unknown fact.
    pub fn is_unknown_id(self, words: &[&str]) -> bool {
        let forms = self.arguments();
        !forms.is_empty()
            && forms.len() == words.len()
            && forms.iter().zip(words).all(|(f, w)| f.is_later_id(w))
            && self.check_arguments(words).is_err()
    }

    /// The reason with which the helper refuses words that the fact's table does not hold, or
    /// `None` for a fact whose arguments no table holds. The gateway checks the words against its
    /// own table before it sends them. So when the helper gives this reason for them, its table is
    /// from before the id.
    pub fn unknown_id_reason(self) -> Option<&'static str> {
        let arguments = &self.record().arguments;
        let ids = !arguments.forms.is_empty() && arguments.forms.iter().all(|f| f.is_id());
        ids.then_some(arguments.refusal)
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

    /// The name of a fact is its variant in lower case with `_` between the words, so the list can
    /// be read without the records.
    #[test]
    fn the_list_is_sorted_and_names_each_fact() {
        let names: Vec<&str> = Fact::ALL.iter().map(|f| f.name()).collect();
        assert!(names.windows(2).all(|w| w[0] < w[1]), "{names:?}");
        for fact in Fact::ALL {
            let mut name = String::new();
            for c in format!("{fact:?}").chars() {
                if c.is_ascii_uppercase() && !name.is_empty() {
                    name.push('_');
                }
                name.push(c.to_ascii_lowercase());
            }
            assert_eq!(fact.name(), name);
        }
    }

    #[test]
    fn from_name_gives_the_implemented_facts() {
        for fact in Fact::ALL {
            let want = fact.is_implemented().then_some(*fact);
            assert_eq!(Fact::from_name(fact.name()), want);
            assert_eq!(Fact::implemented().any(|f| f == *fact), want.is_some());
        }
        for name in ["", "ssh_password", "Pending", "pending "] {
            assert_eq!(Fact::from_name(name), None, "{name:?}");
        }
    }

    /// A declared fact that a caller reads by mistake refuses every word and every value.
    #[test]
    fn a_declared_fact_fails_closed() {
        for fact in Fact::ALL.iter().filter(|f| !f.is_implemented()) {
            for value in ["", "none", "unset", "absent", "0", "a b"] {
                assert!(!fact.can_print(value), "{fact:?} {value:?}");
            }
            let refused = Err(ArgError::Count {
                expected: 0,
                got: 1,
            });
            assert_eq!(fact.check_arguments(&["a"]), refused, "{fact:?}");
            assert!(!fact.is_unknown_id(&["a"]), "{fact:?}");
            assert_eq!(fact.unknown_id_reason(), None, "{fact:?}");
            assert!(fact.value_form().fields().is_empty(), "{fact:?}");
            assert_eq!(fact.max_output(), MAX_OUTPUT, "{fact:?}");
        }
    }

    #[test]
    fn a_field_number_outside_the_line_has_no_value() {
        for fact in Fact::ALL {
            let form = fact.value_form();
            assert!(!form.check_field(0, "none"), "{fact:?}");
            let after = form.fields().len() + 1;
            assert!(!form.check_field(after, "none"), "{fact:?}");
        }
    }

    #[test]
    fn the_output_limits() {
        assert_eq!(MAX_OUTPUT, 65_536);
        assert_eq!(MAX_LONG_OUTPUT, 262_144);
        assert_eq!(MAX_PACKAGES_OUTPUT, 4_194_304);
    }
}
