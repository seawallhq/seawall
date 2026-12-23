//! The facts of the helper's `inspect`, with the forms of their arguments and of their values.

use std::collections::HashSet;

use crate::args::{
    ArgError, valid_account_name, valid_config_key, valid_distribution, valid_package_name,
    valid_pam_service, valid_plan_id, valid_port, valid_seawall_table, valid_sshd_keyword,
    valid_table_id, valid_unit_name,
};
use crate::debver::valid_debian_version;
use crate::parse::approvers::{MAX_APPROVERS, REASONS};
use crate::parse::cgroup::valid_unit;
use crate::parse::{apt_sources, dpkg_status, sudoers};
use crate::sshsig::{valid_fingerprint, valid_key_id};
use crate::tables::{
    CONFIG_FILES, CONFIG_KEYS, LISTENING_VALUES, PAM_SERVICES, path_of, patterns_of,
};

/// The facts that the helper's `inspect` prints, in the order of "Closed lists".
pub const FACTS: [&str; 29] = [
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
    "unit",
    "active_units",
    "file_meta",
    "glob_meta",
    "config_value",
    "pam_stack",
    "limits",
    "accounts",
    "groups",
    "shells",
    "root_path",
    "shell_settings",
    "sudo_defaults",
    "sudo_rules",
    "package_versions",
    "apt_sources",
];

/// The name of the fact `approver_keys`, whose value has the form [`ValueForm::ApproverKeys`]: the
/// keys of the target's approvers file.
pub const APPROVER_KEYS: &str = "approver_keys";

/// The most bytes that one `inspect` prints for a fact with no larger limit of its own:
/// [`Fact::max_output`] gives the limit of each fact. The tool treats a longer output as
/// `helper_failed`.
pub const MAX_OUTPUT: usize = 64 * 1024;

/// The most bytes of the facts with many lines: [`Fact::max_output`] of `listening_ports`,
/// `active_units`, `glob_meta`, `pam_stack`, `accounts` and `groups`.
pub const MAX_LONG_OUTPUT: usize = 256 * 1024;

/// The most bytes of `package_versions`: [`Fact::max_output`] of a fact with one line per
/// installed package.
pub const MAX_PACKAGES_OUTPUT: usize = 4 * 1024 * 1024;

/// The unit file states of `systemctl --state=help`. `-` stands for a unit with no unit file,
/// such as a mount that systemd found in the kernel's mount table.
const UNIT_FILE_STATES: [&str; 14] = [
    "enabled",
    "enabled-runtime",
    "linked",
    "linked-runtime",
    "alias",
    "masked",
    "masked-runtime",
    "static",
    "disabled",
    "indirect",
    "generated",
    "transient",
    "bad",
    "-",
];

/// The active states of `systemctl --state=help`.
const ACTIVE_STATES: [&str; 8] = [
    "active",
    "reloading",
    "inactive",
    "failed",
    "activating",
    "deactivating",
    "maintenance",
    "refreshing",
];

/// The active states of the services that `active_units` lists. A service that reloads or
/// refreshes still runs. `deactivating` and `maintenance` are left out with `inactive`: the first
/// service is stopping, and the second is stopped.
pub(crate) const LISTED_STATES: [&str; 5] =
    ["active", "reloading", "refreshing", "activating", "failed"];

/// The service types. `-` stands for a service that runs with no loaded unit file.
const SERVICE_TYPES: [&str; 9] = [
    "simple",
    "exec",
    "forking",
    "oneshot",
    "dbus",
    "notify",
    "notify-reload",
    "idle",
    "-",
];

/// The file types that `file_meta` and `glob_meta` print.
pub const FILE_TYPES: [&str; 8] = [
    "file",
    "directory",
    "link",
    "fifo",
    "socket",
    "char-device",
    "block-device",
    "unknown",
];

/// The words of `root_path` for a folder: `absent`, `relative`, or its type after links, which is a
/// type of [`FILE_TYPES`] other than `link`.
const FOLDER_TYPES: [&str; 9] = [
    "absent",
    "relative",
    "file",
    "directory",
    "fifo",
    "socket",
    "char-device",
    "block-device",
    "unknown",
];

/// The types of a PAM rule, as `pam_stack` prints them.
pub(crate) const PAM_TYPES: [&str; 4] = ["auth", "account", "password", "session"];

/// The most bytes of a value of [`ValueForm::ConfigValue`].
pub const MAX_CONFIG_VALUE: usize = 4096;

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
    /// A unit name: [`valid_unit_name`].
    UnitName,
    /// A path id, a key of [`PATH_FILES`](crate::tables::PATH_FILES).
    PathId,
    /// A glob id, a key of [`GLOB_PATTERNS`](crate::tables::GLOB_PATTERNS).
    GlobId,
    /// The id of a file of [`CONFIG_FILES`].
    ConfigFileId,
    /// A key of [`CONFIG_KEYS`]. [`Fact::check_arguments`] checks that it is a key of the file.
    ConfigKey,
    /// A service of [`PAM_SERVICES`].
    PamService,
    /// An item of `limits.conf`: `^[a-z]{2,16}$`.
    LimitItem,
}

impl ArgForm {
    /// Whether the word has this form.
    pub fn check(self, word: &str) -> bool {
        match self {
            Self::AccountName => valid_account_name(word),
            Self::Port => valid_port(word),
            Self::PackageName => valid_package_name(word),
            Self::SshdKeyword => valid_sshd_keyword(word),
            Self::UnitName => valid_unit_name(word),
            Self::PathId => path_of(word).is_some(),
            Self::GlobId => patterns_of(word).is_some(),
            Self::ConfigFileId => CONFIG_FILES.iter().any(|f| f.id == word),
            Self::ConfigKey => CONFIG_KEYS.iter().any(|(_, key)| *key == word),
            Self::PamService => PAM_SERVICES.contains(&word),
            Self::LimitItem => {
                (2..=16).contains(&word.len()) && word.bytes().all(|c| c.is_ascii_lowercase())
            }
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
    /// `not-found`, or `<unit file state> <active state>`.
    UnitState,
    /// 1 or more lines `<name> <type> <active state> <sub-state> <restarts>`, one per service,
    /// sorted by the bytes of the name and with no name twice.
    ActiveUnits,
    /// `absent`, or `<type> <mode> <owner> <group>`: a type of [`FILE_TYPES`], the mode in four
    /// octal digits, and the owner and group as words with escapes ([`valid_escaped`]).
    FileMeta,
    /// `absent`, or lines `<path> <type> <mode> <owner> <group>`, sorted by the path with no path
    /// twice: an absolute path with escapes ([`valid_escaped`]), then the fields of
    /// [`ValueForm::FileMeta`].
    GlobMeta,
    /// The value of a key, or `unset`: one line of 1 to [`MAX_CONFIG_VALUE`] bytes with no control
    /// character.
    ConfigValue,
    /// `absent`, `none`, or the rules of a PAM stack, one per line: exactly four fields with one
    /// space between, `<type> <control> <module> <arguments>`.
    PamStack,
    /// A whole number, `unlimited` or `unset`.
    LimitOrUnset,
    /// One line of 15 fields per account: name, UID, GID, shell, password state, minimum,
    /// maximum, warning, inactive and expiry (each a number, or `-1` when empty),
    /// `last_change_future`, `gid_known`, the mode of the home folder or `absent` or `unreadable`,
    /// `system`, and `home_owned`, which is `-` when the home folder has no mode.
    Accounts,
    /// One line of 3 fields per group: name, GID, and the members with commas between them or `-`.
    Groups,
    /// `none`, or the absolute path of one login shell per line.
    Shells,
    /// One line of 5 fields per folder: the folder, `absent`, `relative` or its type
    /// after links, mode, owner and group. The last three are `-` for `absent` and `relative`.
    RootPath,
    /// The three lines `umask_system <umask> -`, `umask_root <umask> -` and
    /// `tmout <seconds> <readonly or not-readonly>`. A value is a number, `other` or `unset`.
    ShellSettings,
    /// The settings of sudo: `none`, or lines `<name> <value> <scope>`.
    SudoDefaults,
    /// The rules of sudo: `none`, or lines `<file> <users> <run-as> <tags> <command>`.
    SudoRules,
    /// 1 or more lines `<name> <architecture> <version> <source> <source version> <state>`, sorted
    /// by the bytes of the name and then of the architecture, with no pair twice.
    PackageVersions,
    /// The sources of apt: `none`, or lines `<type> <URI> <suite> <components>`.
    AptSources,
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
    /// The full name of a service unit.
    Service,
    /// A sub-state of a unit: lower-case words joined by `-`.
    SubState,
    /// A decimal with no leading zero that fits in 32 bits.
    Count,
    /// The control or the module of a PAM rule: any word with no blank and no control character.
    PamWord,
    /// The arguments of a PAM rule, one word: joined by commas, or `-` for none.
    PamArguments,
    /// The name of an account or a group: a word with escapes ([`valid_escaped`]) that does not
    /// start with `+` or `-`.
    Name,
    /// The name of an owner or a group, or `-`.
    NameOrNone,
    /// The members of a group, or the components of a package source: words with escapes, also for
    /// a comma inside a word, joined by commas, or `-` for none.
    Members,
    /// A word with escapes ([`valid_escaped`]).
    Escaped,
    /// An absolute path with escapes ([`valid_escaped`]).
    Path,
    /// A number of days: a decimal as for [`Self::Count`], or `-1` for an empty field.
    Days,
    /// A mode of four octal digits, or one of these words.
    ModeOr(&'static [&'static str]),
    /// The value of a shell setting: the three octal digits of a umask, the seconds of `TMOUT`,
    /// `other` or `unset`.
    Setting,
    /// The name of a sudo setting, with a leading `!` for a setting that is turned off.
    SudoSetting,
    /// The value of a sudo setting: `-`, `set`, a number of minutes or a path with escapes
    /// ([`valid_escaped`]).
    SudoValue,
    /// The file of a sudo rule: `/etc/sudoers` or a file of `/etc/sudoers.d`.
    SudoFile,
    /// The users of a sudo rule, joined by commas, each with a leading `!` when it is negated.
    SudoUsers,
    /// The accounts that a sudo rule runs its command as: `<users>`, `<users>:<groups>`,
    /// `:<groups>`, `()` or `-`.
    SudoRunAs,
    /// The tags of a sudo rule, such as `NOPASSWD`, joined by commas, or `-` for none.
    SudoTags,
    /// The command of a sudo rule, with no arguments.
    SudoCommand,
    /// The name of an installed package, in lower case: `^[a-z0-9][a-z0-9+._-]*$`.
    PackageName,
    /// The URI of a package source, with escapes and with `***@` in place of a user and password.
    SourceUri,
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
            Self::Service => word.ends_with(".service") && valid_unit(word),
            Self::SubState => valid_sub_state(word),
            Self::Count => valid_count(word),
            Self::PamWord | Self::PamArguments => {
                !word.is_empty() && !word.contains(|c: char| c == ' ' || c.is_control())
            }
            Self::Name => valid_name(word),
            Self::NameOrNone => word == "-" || valid_name(word),
            Self::Members => word
                .split(',')
                .all(|member| valid_escaped_with(member, b",")),
            Self::Escaped => valid_escaped(word),
            Self::Path => word.starts_with('/') && valid_escaped(word),
            Self::Days => word == "-1" || valid_count(word),
            Self::ModeOr(words) => valid_mode(word) || words.contains(&word),
            Self::Setting => {
                matches!(word, "unset" | "other") || valid_umask(word) || valid_count(word)
            }
            Self::SudoSetting => sudoers::valid_setting(word),
            Self::SudoValue => valid_escaped(word),
            Self::SudoFile => sudoers::valid_file(word),
            Self::SudoUsers => sudoers::valid_users(word),
            Self::SudoRunAs => sudoers::valid_run_as(word),
            Self::SudoTags => sudoers::valid_tags(word),
            Self::SudoCommand => sudoers::valid_command(word),
            Self::PackageName => dpkg_status::valid_name(word),
            Self::SourceUri => apt_sources::valid_uri(word),
        }
    }

    /// The smallest and the largest number that the field can have. `None` for a field with no
    /// numbers.
    pub fn numbers(self) -> Option<(i64, i64)> {
        match self {
            Self::Port => Some((1, 65_535)),
            Self::Count | Self::Setting => Some((0, i64::from(u32::MAX))),
            Self::Days => Some((-1, i64::from(u32::MAX))),
            Self::SudoValue => Some((i64::MIN, i64::MAX)),
            Self::OneOf(_)
            | Self::UnitOrNone
            | Self::SeawallTable
            | Self::SshdKeyword
            | Self::Service
            | Self::SubState
            | Self::PamWord
            | Self::PamArguments
            | Self::Name
            | Self::NameOrNone
            | Self::Members
            | Self::Escaped
            | Self::Path
            | Self::ModeOr(_)
            | Self::SudoSetting
            | Self::SudoFile
            | Self::SudoUsers
            | Self::SudoRunAs
            | Self::SudoTags
            | Self::SudoCommand
            | Self::PackageName
            | Self::SourceUri => None,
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
            Self::UnitState => value == "not-found" || self.split_fields(value).is_some(),
            Self::ActiveUnits => sorted_lines(value, |line| self.split_fields(line).map(|f| f[0])),
            Self::FileMeta => value == "absent" || valid_meta(value),
            Self::GlobMeta => value == "absent" || valid_glob_meta(value),
            Self::ConfigValue => {
                (1..=MAX_CONFIG_VALUE).contains(&value.len())
                    && !value.chars().any(char::is_control)
            }
            Self::PamStack => {
                matches!(value, "absent" | "none")
                    || value
                        .split('\n')
                        .all(|line| self.split_fields(line).is_some())
            }
            Self::LimitOrUnset => {
                matches!(value, "unset" | "unlimited") || {
                    let digits = value.strip_prefix('-').unwrap_or(value);
                    (1..=20).contains(&digits.len()) && digits.bytes().all(|c| c.is_ascii_digit())
                }
            }
            Self::Accounts => value.split('\n').all(|line| {
                self.split_fields(line)
                    .is_some_and(|f| matches!(f[12], "absent" | "unreadable") == (f[14] == "-"))
            }),
            Self::Groups => value
                .split('\n')
                .all(|line| self.split_fields(line).is_some()),
            Self::Shells => {
                value == "none"
                    || value
                        .split('\n')
                        .all(|line| self.split_fields(line).is_some())
            }
            Self::RootPath => value
                .split('\n')
                .all(|line| self.split_fields(line).is_some_and(|f| valid_folder(&f))),
            Self::ShellSettings => {
                let lines: Option<Vec<Vec<&str>>> = value
                    .split('\n')
                    .map(|line| self.split_fields(line))
                    .collect();
                lines.is_some_and(|lines| valid_shell_settings(&lines))
            }
            Self::SudoDefaults => {
                value == "none"
                    || sorted_lines(value, |line| {
                        let f = self.split_fields(line)?;
                        sudoers::valid_setting_value(f[0], f[1]).then_some(line)
                    })
            }
            Self::SudoRules => {
                let mut seen = HashSet::new();
                value == "none"
                    || value
                        .split('\n')
                        .all(|line| self.split_fields(line).is_some() && seen.insert(line))
            }
            Self::PackageVersions => {
                sorted_lines(value, |line| self.split_fields(line).map(|f| (f[0], f[1])))
            }
            Self::AptSources => {
                value == "none"
                    || value.split('\n').all(|line| {
                        self.split_fields(line)
                            .is_some_and(|f| apt_sources::valid_words(f[1], f[2], f[3]))
                    })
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
            | Self::SeawallTables
            | Self::ActiveUnits
            | Self::GlobMeta
            | Self::PamStack
            | Self::Accounts
            | Self::Groups
            | Self::Shells
            | Self::RootPath
            | Self::ShellSettings
            | Self::SudoDefaults
            | Self::SudoRules
            | Self::PackageVersions
            | Self::AptSources => true,
            Self::OneOf(_)
            | Self::DebianVersionOrNotInstalled
            | Self::Sha256Hex
            | Self::Distribution
            | Self::FirewallInput
            | Self::UnitState
            | Self::FileMeta
            | Self::ConfigValue
            | Self::LimitOrUnset => false,
        }
    }

    /// The words that say that the target does not have what the fact reads. Any other value of
    /// the form is a plain value: `none` is a value that `config_value` can read from a file.
    pub fn unset_words(self) -> &'static [&'static str] {
        match self {
            Self::ConfigValue | Self::LimitOrUnset => &["unset"],
            Self::PamStack => &["absent", "none"],
            Self::OneOf(_)
            | Self::DebianVersionOrNotInstalled
            | Self::Sha256Hex
            | Self::PlanIdsOrNone
            | Self::Distribution
            | Self::ApproverKeys
            | Self::SshdOption
            | Self::SshdMatchKeywords
            | Self::ListeningPorts
            | Self::FirewallInput
            | Self::SeawallTables
            | Self::UnitState
            | Self::ActiveUnits
            | Self::FileMeta
            | Self::GlobMeta
            | Self::Accounts
            | Self::Groups
            | Self::Shells
            | Self::RootPath
            | Self::ShellSettings
            | Self::SudoDefaults
            | Self::SudoRules
            | Self::PackageVersions
            | Self::AptSources => &["unset", "absent", "none", "not-found"],
        }
    }

    /// The forms of the fields of a line, which one space separates. Empty for a form whose lines
    /// have no fields to compare. The value `not-found` of [`Self::UnitState`] and the value
    /// `absent` of [`Self::FileMeta`] and [`Self::GlobMeta`] are words of their own and have no
    /// fields.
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
            Self::UnitState => &[
                FieldForm::OneOf(&UNIT_FILE_STATES),
                FieldForm::OneOf(&ACTIVE_STATES),
            ],
            Self::ActiveUnits => &[
                FieldForm::Service,
                FieldForm::OneOf(&SERVICE_TYPES),
                FieldForm::OneOf(&LISTED_STATES),
                FieldForm::SubState,
                FieldForm::Count,
            ],
            Self::FileMeta => &[
                FieldForm::OneOf(&FILE_TYPES),
                FieldForm::ModeOr(&[]),
                FieldForm::NameOrNone,
                FieldForm::NameOrNone,
            ],
            Self::GlobMeta => &[
                FieldForm::Path,
                FieldForm::OneOf(&FILE_TYPES),
                FieldForm::ModeOr(&[]),
                FieldForm::NameOrNone,
                FieldForm::NameOrNone,
            ],
            Self::PamStack => &[
                FieldForm::OneOf(&PAM_TYPES),
                FieldForm::PamWord,
                FieldForm::PamWord,
                FieldForm::PamArguments,
            ],
            Self::Accounts => &[
                FieldForm::Name,
                FieldForm::Count,
                FieldForm::Count,
                FieldForm::Escaped,
                FieldForm::OneOf(&["empty", "locked", "set", "in-passwd"]),
                FieldForm::Days,
                FieldForm::Days,
                FieldForm::Days,
                FieldForm::Days,
                FieldForm::Days,
                YES_NO,
                YES_NO,
                FieldForm::ModeOr(&["absent", "unreadable"]),
                YES_NO,
                FieldForm::OneOf(&["yes", "no", "-"]),
            ],
            Self::Groups => &[FieldForm::Name, FieldForm::Count, FieldForm::Members],
            Self::Shells => &[FieldForm::Path],
            Self::RootPath => &[
                FieldForm::Escaped,
                FieldForm::OneOf(&FOLDER_TYPES),
                FieldForm::ModeOr(&["-"]),
                FieldForm::NameOrNone,
                FieldForm::NameOrNone,
            ],
            Self::ShellSettings => &[
                FieldForm::OneOf(&["umask_system", "umask_root", "tmout"]),
                FieldForm::Setting,
                FieldForm::OneOf(&["-", "readonly", "not-readonly"]),
            ],
            Self::SudoDefaults => &[
                FieldForm::SudoSetting,
                FieldForm::SudoValue,
                FieldForm::OneOf(&["all", "user", "host", "runas", "command"]),
            ],
            Self::SudoRules => &[
                FieldForm::SudoFile,
                FieldForm::SudoUsers,
                FieldForm::SudoRunAs,
                FieldForm::SudoTags,
                FieldForm::SudoCommand,
            ],
            Self::PackageVersions => &[
                FieldForm::PackageName,
                FieldForm::Escaped,
                FieldForm::Escaped,
                FieldForm::Escaped,
                FieldForm::Escaped,
                FieldForm::OneOf(&dpkg_status::STATES),
            ],
            Self::AptSources => &[
                FieldForm::OneOf(&apt_sources::TYPES),
                FieldForm::SourceUri,
                FieldForm::Escaped,
                FieldForm::Members,
            ],
            Self::OneOf(_)
            | Self::DebianVersionOrNotInstalled
            | Self::Sha256Hex
            | Self::PlanIdsOrNone
            | Self::Distribution
            | Self::ApproverKeys
            | Self::SshdOption
            | Self::ConfigValue
            | Self::LimitOrUnset => &[],
        }
    }

    /// Whether field `number`, counted from 1, of a line of this form can have this value. False
    /// for a form with no fields and for a number past the last field.
    pub fn check_field(self, number: usize, value: &str) -> bool {
        let field = number.checked_sub(1).and_then(|i| self.fields().get(i));
        field.is_some_and(|f| f.check(value))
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

/// A sub-state: lower-case words joined by `-`, such as `auto-restart`. The list of sub-states
/// changes with the systemd version, so it is no closed list.
fn valid_sub_state(value: &str) -> bool {
    value
        .split('-')
        .all(|word| !word.is_empty() && word.bytes().all(|c| c.is_ascii_lowercase()))
}

/// A decimal with no leading zero that fits in 32 bits, as `NRestarts` of systemd does.
fn valid_count(value: &str) -> bool {
    value.bytes().all(|c| c.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'))
        && value.parse::<u32>().is_ok()
}

/// Whether a byte of a path or a name prints as itself: `!` to `~`, without the backslash.
fn prints_plain(byte: u8) -> bool {
    matches!(byte, b'!'..=b'~') && byte != b'\\'
}

/// A path or a name as one word: each byte that is not `!` to `~`, and the backslash, is a
/// backslash and three octal digits. So a space or a line feed in a file name cannot look like
/// another field or line.
pub fn escape(bytes: &[u8]) -> String {
    escape_with(bytes, b"")
}

/// The word of [`escape`] with an escape for each byte of `extra` too: the characters that the
/// field uses itself, such as the comma of a list.
pub(crate) fn escape_with(bytes: &[u8], extra: &[u8]) -> String {
    let mut word = String::with_capacity(bytes.len());
    for &byte in bytes {
        if prints_plain(byte) && !extra.contains(&byte) {
            word.push(char::from(byte));
        } else {
            word.push_str(&format!("\\{byte:03o}"));
        }
    }
    word
}

/// Whether the word is a path or a name as [`escape`] prints it: not empty, and each byte as itself
/// ([`prints_plain`]), or else as a backslash and three octal digits. A byte has only one of the
/// two forms, so two paths never print alike.
pub(crate) fn valid_escaped(word: &str) -> bool {
    valid_escaped_with(word, b"")
}

/// Whether the word is one that [`escape_with`] prints with the same `extra`.
pub(crate) fn valid_escaped_with(word: &str, extra: &[u8]) -> bool {
    let plain = |byte| prints_plain(byte) && !extra.contains(&byte);
    let mut rest = word.as_bytes();
    while let Some((&first, tail)) = rest.split_first() {
        rest = match (first, tail) {
            (
                b'\\',
                [
                    a @ b'0'..=b'3',
                    b @ b'0'..=b'7',
                    c @ b'0'..=b'7',
                    after @ ..,
                ],
            ) if !plain((a - b'0') * 64 + (b - b'0') * 8 + (c - b'0')) => after,
            (byte, _) if plain(byte) => tail,
            _ => return false,
        };
    }
    !word.is_empty()
}

/// A mode of four octal digits.
fn valid_mode(word: &str) -> bool {
    word.len() == 4 && word.bytes().all(|c| matches!(c, b'0'..=b'7'))
}

/// The fields `<type> <mode> <owner> <group>`.
fn valid_meta(text: &str) -> bool {
    let fields: Vec<&str> = text.split(' ').collect();
    let [kind, mode, owner, group] = fields[..] else {
        return false;
    };
    FILE_TYPES.contains(&kind) && valid_mode(mode) && valid_escaped(owner) && valid_escaped(group)
}

/// The lines of a value of [`ValueForm::GlobMeta`].
fn valid_glob_meta(value: &str) -> bool {
    let mut last = "";
    for line in value.split('\n') {
        let Some((path, meta)) = line.split_once(' ') else {
            return false;
        };
        // The first path comes after the empty text.
        if !path.starts_with('/') || !valid_escaped(path) || path <= last || !valid_meta(meta) {
            return false;
        }
        last = path;
    }
    true
}

/// The name of an account or a group: a word with escapes that does not start with `+` or `-`,
/// which mark an NIS entry.
fn valid_name(word: &str) -> bool {
    valid_escaped(word) && !word.starts_with(['+', '-'])
}

/// The last three octal digits of a umask.
fn valid_umask(word: &str) -> bool {
    word.len() == 3 && word.bytes().all(|c| matches!(c, b'0'..=b'7'))
}

/// The fields of a line of [`ValueForm::RootPath`], each of its own form: an absolute folder with
/// its metadata, or those of its nearest existing parent for `absent`, or a relative one.
fn valid_folder(fields: &[&str]) -> bool {
    let absolute = fields[0].starts_with('/');
    match fields[1] {
        "relative" => !absolute && fields[2..].iter().all(|f| *f == "-"),
        _ => absolute && !fields[2..].contains(&"-"),
    }
}

/// The lines of a value of [`ValueForm::ShellSettings`], each field of its own form.
fn valid_shell_settings(lines: &[Vec<&str>]) -> bool {
    let [system, root, tmout] = lines else {
        return false;
    };
    let unknown = |value: &str| matches!(value, "unset" | "other");
    let umask = |line: &[&str], name: &str| {
        line[0] == name && (unknown(line[1]) || valid_umask(line[1])) && line[2] == "-"
    };
    umask(system, "umask_system")
        && umask(root, "umask_root")
        && tmout[0] == "tmout"
        && (unknown(tmout[1]) || valid_count(tmout[1]))
        && tmout[2] != "-"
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
    /// `unit <unit>`
    Unit,
    /// `active_units`
    ActiveUnits,
    /// `file_meta <path id>`
    FileMeta,
    /// `glob_meta <glob id>`
    GlobMeta,
    /// `config_value <file id> <key>`
    ConfigValue,
    /// `pam_stack <service>`
    PamStack,
    /// `limits <item>`
    Limits,
    /// `accounts`
    Accounts,
    /// `groups`
    Groups,
    /// `shells`
    Shells,
    /// `root_path`
    RootPath,
    /// `shell_settings`
    ShellSettings,
    /// `sudo_defaults`
    SudoDefaults,
    /// `sudo_rules`
    SudoRules,
    /// `package_versions`
    PackageVersions,
    /// `apt_sources`
    AptSources,
}

impl Fact {
    /// Every fact, in the order of [`FACTS`].
    pub const ALL: [Self; 29] = [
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
        Self::Unit,
        Self::ActiveUnits,
        Self::FileMeta,
        Self::GlobMeta,
        Self::ConfigValue,
        Self::PamStack,
        Self::Limits,
        Self::Accounts,
        Self::Groups,
        Self::Shells,
        Self::RootPath,
        Self::ShellSettings,
        Self::SudoDefaults,
        Self::SudoRules,
        Self::PackageVersions,
        Self::AptSources,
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
            Self::Unit => &[ArgForm::UnitName],
            Self::FileMeta => &[ArgForm::PathId],
            Self::GlobMeta => &[ArgForm::GlobId],
            Self::ConfigValue => &[ArgForm::ConfigFileId, ArgForm::ConfigKey],
            Self::PamStack => &[ArgForm::PamService],
            Self::Limits => &[ArgForm::LimitItem],
            Self::SshPasswordLogin
            | Self::HelperChecksum
            | Self::Pending
            | Self::OsRelease
            | Self::ApproverKeys
            | Self::SshdMatchKeywords
            | Self::ListeningPorts
            | Self::FirewallInput
            | Self::SeawallTables
            | Self::ActiveUnits
            | Self::Accounts
            | Self::Groups
            | Self::Shells
            | Self::RootPath
            | Self::ShellSettings
            | Self::SudoDefaults
            | Self::SudoRules
            | Self::PackageVersions
            | Self::AptSources => &[],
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
            Self::Unit => ValueForm::UnitState,
            Self::ActiveUnits => ValueForm::ActiveUnits,
            Self::FileMeta => ValueForm::FileMeta,
            Self::GlobMeta => ValueForm::GlobMeta,
            Self::ConfigValue => ValueForm::ConfigValue,
            Self::PamStack => ValueForm::PamStack,
            Self::Limits => ValueForm::LimitOrUnset,
            Self::Accounts => ValueForm::Accounts,
            Self::Groups => ValueForm::Groups,
            Self::Shells => ValueForm::Shells,
            Self::RootPath => ValueForm::RootPath,
            Self::ShellSettings => ValueForm::ShellSettings,
            Self::SudoDefaults => ValueForm::SudoDefaults,
            Self::SudoRules => ValueForm::SudoRules,
            Self::PackageVersions => ValueForm::PackageVersions,
            Self::AptSources => ValueForm::AptSources,
        }
    }

    /// Whether the helper can print the value for this fact: the value has the fact's
    /// [`ValueForm`].
    pub fn can_print(self, value: &str) -> bool {
        self.value_form().check(value)
    }

    /// The most bytes of the fact's output, its line feed included, alone or as an entry of a
    /// batch. A longer value cannot be read. [`MAX_LONG_OUTPUT`] for `listening_ports`,
    /// `active_units`, `glob_meta`, `pam_stack`, `accounts` and `groups`, [`MAX_PACKAGES_OUTPUT`]
    /// for `package_versions`, and [`MAX_OUTPUT`] for every other fact of [`FACTS`].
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
            | Self::SeawallTables
            | Self::Unit
            | Self::FileMeta
            | Self::ConfigValue
            | Self::Limits
            | Self::Shells
            | Self::RootPath
            | Self::ShellSettings
            | Self::SudoDefaults
            | Self::SudoRules
            | Self::AptSources => MAX_OUTPUT,
            Self::ListeningPorts
            | Self::ActiveUnits
            | Self::GlobMeta
            | Self::PamStack
            | Self::Accounts
            | Self::Groups => MAX_LONG_OUTPUT,
            Self::PackageVersions => MAX_PACKAGES_OUTPUT,
        }
    }

    /// Checks the argument words of the fact: first their number, then the form of each. The words
    /// of `config_value` must also be a pair of [`CONFIG_KEYS`]: a key of another file is refused.
    pub fn check_arguments(self, words: &[&str]) -> Result<(), ArgError> {
        check_words(self.arguments(), words, |form, word| form.check(word))?;
        if self == Self::ConfigValue && !CONFIG_KEYS.iter().any(|(id, key)| words == [*id, *key]) {
            return Err(ArgError::Form { index: 2 });
        }
        Ok(())
    }

    /// Whether the words have the form of the ids of the fact's table, and the table does not hold
    /// them. That is one table id ([`valid_table_id`]) of `file_meta` or `glob_meta`, one service
    /// ([`valid_pam_service`]) of `pam_stack`, or a file id with a key ([`valid_config_key`]) of
    /// `config_value`. A later version can have such an id, so a batch gives it an entry of its
    /// own, as it does for an unknown fact.
    pub fn is_unknown_id(self, words: &[&str]) -> bool {
        match (self.arguments(), words) {
            ([form @ (ArgForm::PathId | ArgForm::GlobId)], [word]) => {
                valid_table_id(word) && !form.check(word)
            }
            ([form @ ArgForm::PamService], [word]) => valid_pam_service(word) && !form.check(word),
            ([ArgForm::ConfigFileId, ArgForm::ConfigKey], [id, key]) => {
                valid_table_id(id) && valid_config_key(key) && !CONFIG_KEYS.contains(&(*id, *key))
            }
            _ => false,
        }
    }

    /// The reason with which the helper refuses words that the fact's table does not hold, or
    /// `None` for a fact whose arguments no table holds. The gateway checks the words against its
    /// own table before it sends them. So when the helper gives this reason for them, its table is
    /// from before the id.
    pub fn unknown_id_reason(self) -> Option<&'static str> {
        match self {
            Self::FileMeta => Some("the path id is not valid"),
            Self::GlobMeta => Some("the glob id is not valid"),
            // One reason for a bad file id and a bad key: the two are checked as a pair.
            Self::ConfigValue => Some("the file id with its key is not valid"),
            Self::PamStack => Some("the PAM service is not valid"),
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
            | Self::ListeningPorts
            | Self::FirewallInput
            | Self::SeawallTables
            | Self::Unit
            | Self::ActiveUnits
            | Self::Limits
            | Self::Accounts
            | Self::Groups
            | Self::Shells
            | Self::RootPath
            | Self::ShellSettings
            | Self::SudoDefaults
            | Self::SudoRules
            | Self::PackageVersions
            | Self::AptSources => None,
        }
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
                "unit",
                "active_units",
                "file_meta",
                "glob_meta",
                "config_value",
                "pam_stack",
                "limits",
                "accounts",
                "groups",
                "shells",
                "root_path",
                "shell_settings",
                "sudo_defaults",
                "sudo_rules",
                "package_versions",
                "apt_sources",
            ]
        );
        assert_eq!(Fact::ALL.map(Fact::name), FACTS);
        for fact in Fact::ALL {
            assert_eq!(Fact::from_name(fact.name()), Some(fact));
        }
        assert_eq!(Fact::from_name("ssh_password"), None);
        assert_eq!(MAX_OUTPUT, 65_536);
        for fact in Fact::ALL {
            let want = match fact {
                Fact::ListeningPorts
                | Fact::ActiveUnits
                | Fact::GlobMeta
                | Fact::PamStack
                | Fact::Accounts
                | Fact::Groups => 262_144,
                Fact::PackageVersions => 4_194_304,
                _ => 65_536,
            };
            assert_eq!(fact.max_output(), want, "{fact:?}");
        }
    }

    #[test]
    fn the_unset_words_of_each_form() {
        for fact in Fact::ALL {
            let want: &[&str] = match fact {
                Fact::ConfigValue | Fact::Limits => &["unset"],
                Fact::PamStack => &["absent", "none"],
                _ => &["unset", "absent", "none", "not-found"],
            };
            assert_eq!(fact.value_form().unset_words(), want, "{fact:?}");
        }
    }

    #[test]
    fn the_forms_of_the_configuration_facts() {
        let long = "x".repeat(MAX_CONFIG_VALUE);
        let longer = "x".repeat(MAX_CONFIG_VALUE + 1);
        let cases: [(Fact, &[&str], &[&str]); 3] = [
            (
                Fact::ConfigValue,
                &["unset", "none", "0640", "a b", "é", &long],
                &["", "a\nb", "a\n", "a\tb", "\u{7f}", "\u{85}", &longer],
            ),
            (
                Fact::PamStack,
                &[
                    "absent",
                    "none",
                    "auth required pam_unix.so -",
                    "auth [success=1,default=ignore] pam_unix.so nullok\naccount required x.so <blanked>",
                ],
                &[
                    "",
                    "auth required pam_unix.so",
                    "auth required pam_unix.so - -",
                    "auth  required pam_unix.so",
                    "Auth required pam_unix.so -",
                    "other required pam_unix.so -",
                    "auth required pam_unix.so -\n",
                    "none\nauth required pam_unix.so -",
                    "auth required pam_unix.so\t-",
                    "auth required pam_unix.so \u{1b}",
                ],
            ),
            (
                Fact::Limits,
                &["unset", "unlimited", "0", "-20", "18446744073709551615"],
                &[
                    "",
                    "-",
                    "10k",
                    "Unlimited",
                    "1 2",
                    "--1",
                    "111111111111111111111",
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
        assert_eq!(Fact::Unit.value_form(), ValueForm::UnitState);
        assert_eq!(Fact::ActiveUnits.value_form(), ValueForm::ActiveUnits);
        assert_eq!(Fact::FileMeta.value_form(), ValueForm::FileMeta);
        assert_eq!(Fact::GlobMeta.value_form(), ValueForm::GlobMeta);
        assert_eq!(Fact::Accounts.value_form(), ValueForm::Accounts);
        assert_eq!(Fact::Groups.value_form(), ValueForm::Groups);
        assert_eq!(Fact::Shells.value_form(), ValueForm::Shells);
        assert_eq!(Fact::RootPath.value_form(), ValueForm::RootPath);
        assert_eq!(Fact::ShellSettings.value_form(), ValueForm::ShellSettings);
        assert_eq!(Fact::SudoDefaults.value_form(), ValueForm::SudoDefaults);
        assert_eq!(Fact::SudoRules.value_form(), ValueForm::SudoRules);
        assert_eq!(
            Fact::PackageVersions.value_form(),
            ValueForm::PackageVersions
        );
        assert_eq!(Fact::AptSources.value_form(), ValueForm::AptSources);
        for fact in Fact::ALL {
            let form = fact.value_form();
            let several = [
                Fact::Pending,
                Fact::ApproverKeys,
                Fact::SshdOption,
                Fact::SshdMatchKeywords,
                Fact::ListeningPorts,
                Fact::SeawallTables,
                Fact::ActiveUnits,
                Fact::GlobMeta,
                Fact::PamStack,
                Fact::Accounts,
                Fact::Groups,
                Fact::Shells,
                Fact::RootPath,
                Fact::ShellSettings,
                Fact::SudoDefaults,
                Fact::SudoRules,
                Fact::PackageVersions,
                Fact::AptSources,
            ];
            assert_eq!(form.multi_line(), several.contains(&fact), "{fact:?}");
            let fields = match fact {
                Fact::SshdMatchKeywords => 1,
                Fact::ListeningPorts => 5,
                Fact::FirewallInput => 4,
                Fact::SeawallTables => 2,
                Fact::Unit => 2,
                Fact::ActiveUnits => 5,
                Fact::FileMeta => 4,
                Fact::GlobMeta => 5,
                Fact::PamStack => 4,
                Fact::Accounts => 15,
                Fact::Groups | Fact::ShellSettings => 3,
                Fact::Shells => 1,
                Fact::RootPath => 5,
                Fact::SudoDefaults => 3,
                Fact::SudoRules => 5,
                Fact::PackageVersions => 6,
                Fact::AptSources => 4,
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
    fn file_meta_value_form() {
        for kind in FILE_TYPES {
            let value = format!("{kind} 0644 root root");
            assert!(Fact::FileMeta.can_print(&value), "{value:?}");
            let line = format!("/a {value}");
            assert!(Fact::GlobMeta.can_print(&line), "{line:?}");
        }
        for value in [
            "absent",
            "file 7777 1000 4294967295",
            "file 0000 a\\040b x\\134y",
            "link 0777 root DOMAIN\\134group",
            "file 0644 \\357\\277\\275 root",
        ] {
            assert!(Fact::FileMeta.can_print(value), "{value:?}");
        }
        for value in [
            "",
            "absent ",
            "absent\n",
            "File 0644 root root",
            "socket-file 0644 root root",
            "file 644 root root",
            "file 00644 root root",
            "file 0648 root root",
            "file 0644 root",
            "file 0644  root",
            "file 0644 root ",
            "file 0644 root root ",
            " file 0644 root root",
            "file  0644 root root",
            "file 0644 root root extra",
            "file 0644 root root\n",
            "file 0644 root root\nfile 0644 root root",
            "file 0644 root ro\tot",
            "file 0644 caf\u{e9} root",
            // A backslash with no three octal digits after it.
            "file 0644 a\\b root",
            "file 0644 a\\04 root",
            "file 0644 a\\ root",
            "file 0644 a\\048 root",
            "file 0644 a\\400 root",
            // A byte that prints as itself has no escape.
            "file 0644 \\141 root",
        ] {
            assert!(!Fact::FileMeta.can_print(value), "{value:?}");
            // The same text after a path is no line of `glob_meta` either.
            let line = format!("/a {value}");
            assert!(!Fact::GlobMeta.can_print(&line), "{line:?}");
        }
    }

    #[test]
    fn glob_meta_value_form() {
        for value in [
            "absent",
            "/bin link 0777 root root",
            "/a file 0644 root root\n/b file 0644 root root",
            // The order is the one of the bytes, so / comes before a letter and - before /.
            "/a directory 0755 root root\n/a-b file 0644 root root\n/a/b file 0644 root root",
            "/a\\012b file 0644 root root",
        ] {
            assert!(Fact::GlobMeta.can_print(value), "{value:?}");
        }
        for value in [
            "",
            "/a",
            "file 0644 root root",
            "a file 0644 root root",
            "\\057a file 0644 root root",
            "/a\\b file 0644 root root",
            "/a  file 0644 root root",
            "/b file 0644 root root\n/a file 0644 root root",
            "/a file 0644 root root\n/a file 0644 root root",
            "/a file 0644 root root\n",
            "/a file 0644 root root\n\n/b file 0644 root root",
            "absent\n/a file 0644 root root",
            "/a file 0644 root root\nabsent",
            "/a absent",
        ] {
            assert!(!Fact::GlobMeta.can_print(value), "{value:?}");
        }
    }

    /// Replaces field `n`, from 1, of a line.
    fn with(line: &str, n: usize, field: &str) -> String {
        let mut fields: Vec<&str> = line.split(' ').collect();
        fields[n - 1] = field;
        fields.join(" ")
    }

    /// Checks one form: `good` line with each replacement of a field, good and bad, and the
    /// rules that every form of fields has.
    fn field_cases(form: ValueForm, good: &str, cases: &[(usize, &[&str], &[&str])]) {
        assert!(form.check(good), "{good:?}");
        assert!(form.check(&format!("{good}\n{good}")), "two lines");
        for bad in [
            String::new(),
            format!("{good}\n"),
            format!("\n{good}"),
            format!("{good} "),
            format!(" {good}"),
            format!("{good} x"),
            format!("{good}\nnone"),
            good.rsplit_once(' ').unwrap().0.to_string(),
            good.replacen(' ', "  ", 1),
            good.replacen(' ', "\t", 1),
        ] {
            assert!(!form.check(&bad), "{bad:?}");
        }
        for (n, accepted, refused) in cases {
            for field in *accepted {
                let line = with(good, *n, field);
                assert!(form.check(&line), "{line:?}");
            }
            for field in refused
                .iter()
                .chain(&["", "\u{e9}", "a\\", "a\\141", "\\400"])
            {
                let line = with(good, *n, field);
                assert!(!form.check(&line), "{line:?}");
            }
        }
    }

    const ID_GOOD: &[&str] = &["0", "1", "4294967295"];
    const ID_BAD: &[&str] = &[
        "00",
        "01",
        "+1",
        "-1",
        "4294967296",
        "x",
        "99999999999999999999",
    ];
    const NAME_GOOD: &[&str] = &["a", "Bob", "a\\040b", "a\\134", "\\303\\251", "~", "!"];
    const NAME_BAD: &[&str] = &["+", "-", "+nis", "-nis"];
    const YES_NO: &[&str] = &["yes", "no"];
    const NOT_YES_NO: &[&str] = &["-", "Yes", "true"];

    #[test]
    fn accounts_value_form() {
        let days: (&[&str], &[&str]) = (
            &["-1", "0", "4294967295"],
            &["-", "-0", "-2", "01", "4294967296", "x"],
        );
        let good = "root 0 0 /bin/bash locked 0 99999 7 -1 -1 no yes 0700 yes yes";
        field_cases(
            ValueForm::Accounts,
            good,
            &[
                (1, NAME_GOOD, NAME_BAD),
                (2, ID_GOOD, ID_BAD),
                (3, ID_GOOD, ID_BAD),
                (4, &["/bin/sh", "x", "-"], &[]),
                (5, &["empty", "locked", "set", "in-passwd"], &["x", "Set"]),
                (6, days.0, days.1),
                (7, days.0, days.1),
                (8, days.0, days.1),
                (9, days.0, days.1),
                (10, days.0, days.1),
                (11, YES_NO, NOT_YES_NO),
                (12, YES_NO, NOT_YES_NO),
                (
                    13,
                    &["0000", "7777"],
                    &["700", "00700", "0800", "absent", "unreadable", "-"],
                ),
                (14, YES_NO, NOT_YES_NO),
                (15, YES_NO, NOT_YES_NO),
            ],
        );
        for word in ["absent", "unreadable"] {
            let no_mode = with(&with(good, 13, word), 15, "-");
            assert!(ValueForm::Accounts.check(&no_mode));
            assert!(!ValueForm::Accounts.check(&with(&no_mode, 15, "yes")));
        }
        assert!(!ValueForm::Accounts.check("none"));
    }

    #[test]
    fn groups_value_form() {
        field_cases(
            ValueForm::Groups,
            "adm 4 syslog,alice",
            &[
                (1, NAME_GOOD, NAME_BAD),
                (2, ID_GOOD, ID_BAD),
                (3, &["-", "a", "a,b,c"], &[",", "a,", ",a", "a,,b"]),
            ],
        );
        assert!(!ValueForm::Groups.check("none"));
    }

    #[test]
    fn package_versions_value_form() {
        let form = ValueForm::PackageVersions;
        let good = "bash arm64 5.2.15-2+b10 bash 5.2.15-2 installed";
        assert!(form.check(good));
        for (n, accepted, refused) in [
            (
                1,
                &["a", "0ad", "g++", "lib_x.y-1"][..],
                &["Bash", "-a", "+a", "a:b", "a\\040b", ""][..],
            ),
            (2, &["-", "all", "a\\040b"], &["", "a\\141"]),
            (3, &["-", "1:2~3", "\\303\\251"], &["", "\u{e9}"]),
            (4, &["ss\\011(4)", "(4)"], &["", "a\tb"]),
            (5, &["-", "4"], &["", "a\\"]),
            (
                6,
                &[
                    "half-installed",
                    "unpacked",
                    "half-configured",
                    "triggers-awaited",
                    "triggers-pending",
                ],
                &["not-installed", "config-files", "Installed", "-", ""],
            ),
        ] {
            for field in accepted {
                let line = with(good, n, field);
                assert!(form.check(&line), "{line:?}");
            }
            for field in refused {
                let line = with(good, n, field);
                assert!(!form.check(&line), "{line:?}");
            }
        }
        let lines = |keys: &[&str]| {
            let lines: Vec<String> = keys
                .iter()
                .map(|k| format!("{k} 1 a 1 installed"))
                .collect();
            lines.join("\n")
        };
        // Sorted by the name, then by the architecture, each by its bytes.
        assert!(form.check(&lines(&[
            "a amd64", "a arm64", "a-b all", "a.b -", "ab all"
        ])));
        for keys in [
            &["a arm64", "a amd64"][..],
            &["a amd64", "a amd64"],
            &["b all", "a all"],
        ] {
            assert!(!form.check(&lines(keys)), "{keys:?}");
        }
        for value in ["", "none", &format!("{good}\n"), &format!("{good} x")] {
            assert!(!form.check(value), "{value:?}");
        }
    }

    #[test]
    fn apt_sources_value_form() {
        let form = ValueForm::AptSources;
        assert!(form.check("none"));
        field_cases(
            form,
            "deb http://deb.debian.org/debian trixie main,contrib",
            &[
                (1, &["deb-src"], &["Deb", "rpm", "-"]),
                (
                    2,
                    &[
                        "file:",
                        "http://***@h.example/***",
                        "http://***@deb.debian.org/a\\040b",
                        "http://h.example",
                        "http://***",
                        "file:***@h.example/d",
                        "cdrom:[Debian\\040GNU/Linux]/",
                        "http://deb.debian.org:8080/$(ARCH)",
                    ],
                    &[
                        "h.example",
                        ":",
                        ":x",
                        "a:",
                        "http:***@h.example/d",
                        "http:h.example/d",
                        "http://h.example/d",
                        "http://h.example/",
                        "http://***@h.example/d",
                        "http://h.example/***?a",
                        "http://deb.debian.org/debian?a",
                        "http://deb.debian.org/debian#a",
                        "http://a!b",
                        "http://***/***",
                        "a_b://h.example",
                        "http://u:p@h.example/d",
                        "http://u@h.example/d",
                        "http://***@***@h.example/d",
                        "http://***@h.example/a@b",
                        "http://x***@h.example/d",
                        "http:///***@h.example/d",
                        "http://h.example/***@",
                        "http://u:p%40h.example/d",
                        "http://***@h.example/%40",
                        "u@x:***@h.example",
                        "u%40x://h.example",
                    ],
                ),
                (
                    3,
                    &["trixie/updates", "$(ARCH)", "a,b", "-"],
                    &["a\\054b", "/", "./", "x@h", "a%40b"],
                ),
                (
                    4,
                    &["-", "main", "a\\054b,c"],
                    &[",", "a,", ",a", "a,,b", "a@h", "a,b%40h"],
                ),
            ],
        );
    }

    #[test]
    fn shells_value_form() {
        for value in ["none", "/", "/bin/sh", "/bin/sh\n/bin/bash", "/a\\040b"] {
            assert!(ValueForm::Shells.check(value), "{value:?}");
        }
        for value in [
            "",
            "bin/sh",
            "/bin/sh\n",
            "/bin/sh\nnone",
            "/bin/sh x",
            "/a\\",
            "/\u{e9}",
        ] {
            assert!(!ValueForm::Shells.check(value), "{value:?}");
        }
    }

    #[test]
    fn root_path_value_form() {
        let good = "/usr/bin directory 0755 root root";
        field_cases(
            ValueForm::RootPath,
            good,
            &[
                (1, &["/", "/a\\040b"], &[".", "bin", "-"]),
                (2, &FOLDER_TYPES[2..], &["relative", "link", "-"]),
                (3, &["0000", "7777"], &["755", "0855", "-"]),
                (4, &["1000", "alice"], &["-"]),
                (5, &["1000", "staff"], &["-"]),
            ],
        );
        for value in [
            "/x absent 0755 root root",
            ". relative - - -",
            "bin relative - - -",
        ] {
            assert!(ValueForm::RootPath.check(value), "{value:?}");
        }
        for value in [
            "none",
            "/x relative - - -",
            ". absent 0755 root root",
            "/x absent - - -",
            "/x absent 0755 - -",
            "/x absent - root -",
            "/x absent - - root",
            "/x absent",
        ] {
            assert!(!ValueForm::RootPath.check(value), "{value:?}");
        }
    }

    #[test]
    fn shell_settings_value_form() {
        let value = |system: &str, root: &str, tmout: &str| {
            format!("umask_system {system} -\numask_root {root} -\ntmout {tmout}")
        };
        for (system, root, tmout) in [
            ("unset", "unset", "unset not-readonly"),
            ("027", "000", "900 readonly"),
            ("777", "other", "0 not-readonly"),
            ("other", "077", "other readonly"),
        ] {
            let value = value(system, root, tmout);
            assert!(ValueForm::ShellSettings.check(&value), "{value:?}");
        }
        let good = value("027", "027", "900 readonly");
        let bad = [
            String::new(),
            "none".to_string(),
            format!("{good}\n"),
            good.replace("umask_root", "umask_system"),
            good.replace("umask_system", "umask"),
            good.replace("tmout", "TMOUT"),
            good.rsplit_once('\n').unwrap().0.to_string(),
            good.split_once('\n').unwrap().1.to_string(),
            value("0027", "027", "900 readonly"),
            value("028", "027", "900 readonly"),
            value("", "027", "900 readonly"),
            value("027", "27", "900 readonly"),
            value("027", "027", "0900 readonly"),
            value("027", "027", "-1 readonly"),
            value("027", "027", "900"),
            value("027", "027", "900 -"),
            value("027 x", "027", "900 readonly"),
        ];
        for value in &bad {
            assert!(!ValueForm::ShellSettings.check(value), "{value:?}");
        }
        assert!(!ValueForm::ShellSettings.check("umask_system unset -"));
    }

    #[test]
    fn can_print() {
        let hex = "0123456789abcdef".repeat(4);
        let longest = format!("{}.service simple active running 0", "a".repeat(247));
        let over = format!("a{longest}");
        let cases: [(Fact, &[&str], &[&str]); 11] = [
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
            (
                Fact::Unit,
                &[
                    "not-found",
                    "enabled active",
                    "masked inactive",
                    "- active",
                    "enabled-runtime refreshing",
                ],
                &[
                    "",
                    "enabled",
                    "not-found inactive",
                    "enabled active running",
                    "enabled  active",
                    "enabled active\n",
                    "enabled active\nenabled active",
                    "Enabled active",
                    "active enabled",
                    "enabled unknown",
                    "enabled -",
                    "not-found\nnot-found",
                ],
            ),
            (
                Fact::ActiveUnits,
                &[
                    "a.service simple active running 0",
                    "a.service - failed failed 0\nb.service notify-reload activating auto-restart 12",
                    "getty@tty1.service idle active running 4294967295",
                    "a.service notify-reload reloading reload 9",
                    "a.service simple refreshing refresh-extensions 0",
                    r"x\x2dy:z_1.service oneshot active exited 0",
                    // The order is by the bytes of the name.
                    "Z.service simple active running 0\na.service simple active running 0",
                    longest.as_str(),
                ],
                &[
                    "",
                    "none",
                    "a.service simple active running",
                    "a.service simple active running 0 x",
                    "a.service simple active running 0\n",
                    "a.service  active running 0",
                    "a.service simple active running 01",
                    "a.service simple active running -1",
                    "a.service simple active running 4294967296",
                    "a.service simple inactive dead 0",
                    "a.service simple deactivating stop 0",
                    "a.service simple maintenance cleaning 0",
                    "a.service unknown active running 0",
                    "a.service simple active Running 0",
                    "a.service simple active auto--restart 0",
                    "a.service simple active - 0",
                    "a.socket simple active running 0",
                    ".service simple active running 0",
                    "a/b.service simple active running 0",
                    "b.service simple active running 0\na.service simple active running 0",
                    "a.service simple active running 0\na.service simple active running 1",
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
        assert!(!Fact::HelperChecksum.can_print(&hex.to_uppercase()));
        assert!(!Fact::HelperChecksum.can_print(&hex[..63]));
    }

    #[test]
    fn fields_of_a_line() {
        let keywords = ValueForm::SshdMatchKeywords;
        for (number, value, want) in [
            (0, "banner", false),
            (1, "banner", true),
            (1, "none", true),
            (1, "Banner", false),
            (1, "banner\nport", false),
            (2, "banner", false),
        ] {
            assert_eq!(
                keywords.check_field(number, value),
                want,
                "{number} {value:?}"
            );
        }
        let unit = ValueForm::UnitState;
        for (number, value, want) in [
            (0, "enabled", false),
            (1, "enabled", true),
            (1, "-", true),
            (1, "active", false),
            (1, "not-found", false),
            (2, "active", true),
            (2, "maintenance", true),
            (2, "actve", false),
            (2, "-", false),
            (3, "active", false),
        ] {
            assert_eq!(unit.check_field(number, value), want, "{number} {value:?}");
        }
        let units = ValueForm::ActiveUnits;
        for (number, value, want) in [
            (0, "a.service", false),
            (1, "a.service", true),
            (1, "a.timer", false),
            (2, "oneshot", true),
            (2, "-", true),
            (2, "", false),
            (3, "failed", true),
            (3, "reloading", true),
            (3, "refreshing", true),
            (3, "deactivating", false),
            (3, "maintenance", false),
            // The fact lists no service in this state.
            (3, "inactive", false),
            (4, "auto-restart", true),
            (4, "0", false),
            (5, "0", true),
            (5, "10", true),
            (5, "00", false),
            (5, "", false),
            (6, "0", false),
        ] {
            assert_eq!(units.check_field(number, value), want, "{number} {value:?}");
        }
        // The fields of `glob_meta` are the path and then those of `file_meta`.
        for (number, value, want) in [
            (0, "file", false),
            (1, "file", true),
            (1, "absent", false),
            (1, "/etc/sudoers", false),
            (2, "0440", true),
            (2, "440", false),
            (2, "0480", false),
            (2, "-", false),
            (3, "root", true),
            (3, "a b", false),
            (4, "root", true),
            (4, "", false),
            (5, "root", false),
        ] {
            let (file, glob) = (ValueForm::FileMeta, ValueForm::GlobMeta);
            assert_eq!(file.check_field(number, value), want, "{number} {value:?}");
            if number > 0 {
                let number = number + 1;
                assert_eq!(glob.check_field(number, value), want, "{number} {value:?}");
            }
        }
        for (value, want) in [("/etc/sudoers.d/a", true), ("sudoers", false), ("", false)] {
            assert_eq!(ValueForm::GlobMeta.check_field(1, value), want, "{value:?}");
        }
        for fact in Fact::ALL {
            let form = fact.value_form();
            assert!(!form.check_field(0, "none"), "{fact:?}");
            assert!(
                !form.check_field(form.fields().len() + 1, "none"),
                "{fact:?}"
            );
        }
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
        assert_eq!(Fact::Unit.arguments(), &[ArgForm::UnitName]);
        assert_eq!(Fact::FileMeta.arguments(), &[ArgForm::PathId]);
        assert_eq!(Fact::GlobMeta.arguments(), &[ArgForm::GlobId]);
        for (form, good, bad) in [
            (
                ArgForm::PathId,
                ["passwd", "hosts_equiv"],
                ["bin_dirs", "/etc/passwd", "", "Passwd"],
            ),
            (
                ArgForm::GlobId,
                ["bin_dirs", "sudoers_d"],
                ["passwd", "/bin", "", "bin_dirs "],
            ),
        ] {
            assert!(good.iter().all(|w| form.check(w)), "{form:?}");
            assert!(!bad.iter().any(|w| form.check(w)), "{form:?}");
        }
        assert_eq!(
            Fact::ConfigValue.arguments(),
            &[ArgForm::ConfigFileId, ArgForm::ConfigKey]
        );
        assert_eq!(Fact::PamStack.arguments(), &[ArgForm::PamService]);
        assert_eq!(Fact::Limits.arguments(), &[ArgForm::LimitItem]);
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
            Fact::ActiveUnits,
            Fact::Accounts,
            Fact::Groups,
            Fact::Shells,
            Fact::RootPath,
            Fact::ShellSettings,
            Fact::SudoDefaults,
            Fact::SudoRules,
            Fact::PackageVersions,
            Fact::AptSources,
        ] {
            assert!(fact.arguments().is_empty(), "{fact:?}");
        }
    }

    /// The facts with a reason for an unknown id are those that can have one.
    #[test]
    fn the_reason_of_an_unknown_id() {
        let ids = [
            Fact::FileMeta,
            Fact::GlobMeta,
            Fact::ConfigValue,
            Fact::PamStack,
        ];
        for fact in Fact::ALL {
            let unknown = fact.is_unknown_id(&["later"]) || fact.is_unknown_id(&["later", "key"]);
            assert_eq!(unknown, ids.contains(&fact), "{fact:?}");
            assert_eq!(fact.unknown_id_reason().is_some(), unknown, "{fact:?}");
        }
    }

    #[test]
    fn an_unknown_id_has_the_form_of_a_table_id() {
        for fact in [Fact::FileMeta, Fact::GlobMeta] {
            for word in ["nologin", "a", "later_2", &"a".repeat(64)] {
                assert!(fact.is_unknown_id(&[word]), "{fact:?} {word:?}");
            }
            for word in [
                "",
                "Nologin",
                "_x",
                "2x",
                "a-b",
                "a;id",
                "/etc/x",
                &"a".repeat(65),
            ] {
                assert!(!fact.is_unknown_id(&[word]), "{fact:?} {word:?}");
            }
            assert!(!fact.is_unknown_id(&[]));
            assert!(!fact.is_unknown_id(&["nologin", "later"]));
        }
        // A key of the table is known. A key of the other table is not.
        assert!(!Fact::FileMeta.is_unknown_id(&["passwd"]));
        assert!(Fact::GlobMeta.is_unknown_id(&["passwd"]));
        // The keys and services of today have the form that a later one has.
        for (id, key) in CONFIG_KEYS {
            assert!(valid_table_id(id) && valid_config_key(key), "{id} {key}");
            assert!(!Fact::ConfigValue.is_unknown_id(&[id, key]), "{id} {key}");
        }
        for service in PAM_SERVICES {
            assert!(valid_pam_service(service), "{service}");
            assert!(!Fact::PamStack.is_unknown_id(&[service]), "{service}");
        }
        let long = "a".repeat(64);
        let longer = "a".repeat(65);
        for (id, key, unknown) in [
            ("faillock", "dir", true),
            ("faillock", "minlen", true),
            ("limits", "core", true),
            ("later", "$Key_1.a-b/c", true),
            (&long, &long, true),
            ("Later", "key", false),
            ("later", "", false),
            ("later", "1key", false),
            ("later", "-key", false),
            ("later", "key;id", false),
            ("later", &longer, false),
            (&longer, "key", false),
        ] {
            let got = Fact::ConfigValue.is_unknown_id(&[id, key]);
            assert_eq!(got, unknown, "{id} {key}");
        }
        assert!(!Fact::ConfigValue.is_unknown_id(&["later"]));
        assert!(!Fact::ConfigValue.is_unknown_id(&["later", "key", "key"]));
        for (service, unknown) in [
            ("sshd", true),
            ("later-1_a", true),
            (&long, true),
            (&longer, false),
            ("", false),
            ("Login", false),
            ("-login", false),
            ("../login", false),
            ("/etc/pam.d/login", false),
        ] {
            let got = Fact::PamStack.is_unknown_id(&[service]);
            assert_eq!(got, unknown, "{service}");
        }
        // The other facts take no table id.
        assert!(!Fact::Limits.is_unknown_id(&["Core"]));
        assert!(!Fact::PackageVersion.is_unknown_id(&["nologin"]));
        assert!(!Fact::Pending.is_unknown_id(&["nologin"]));
    }
}
