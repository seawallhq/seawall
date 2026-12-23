//! The SSH server: its settings, `ssh_password_login`, `sshd_match_keywords` and `sshd_option`, and
//! the files of its host keys, `sshd_host_keys`.

use super::file_meta::PATHS_META;
use super::{ArgForm, Arguments, Compares, FactRecord, FieldForm, MAX_OUTPUT, ValueForm};
use crate::args::valid_sshd_keyword;

/// `ssh_password_login`
pub(super) const SSH_PASSWORD_LOGIN: FactRecord = FactRecord {
    name: "ssh_password_login",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm::one_line(|value| matches!(value, "enabled" | "disabled")),
    max_output: MAX_OUTPUT,
};

/// `sshd_host_keys`: `absent`, or lines `<path> <type> <mode> <owner> <group>` as `glob_meta` prints
/// them, one for each host key that the server uses.
pub(super) const SSHD_HOST_KEYS: FactRecord = FactRecord {
    name: "sshd_host_keys",
    implemented: true,
    arguments: Arguments::NONE,
    value: PATHS_META,
    max_output: MAX_OUTPUT,
};

/// `sshd_match_keywords`: `none`, or keywords of the SSH server other than `none`, one per line,
/// sorted and with no repeat.
pub(super) const SSHD_MATCH_KEYWORDS: FactRecord = FactRecord {
    name: "sshd_match_keywords",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm::lines(
        valid_keywords,
        &[FieldForm::Word(valid_sshd_keyword)],
        &[Compares::NotEmpty],
    ),
    max_output: MAX_OUTPUT,
};

/// `sshd_option <keyword>`: the value of an option: one or more lines, each not empty, with no blank
/// at either end and no control character. The words `unset` and `none` are such values, so
/// `not_empty` does not fit it.
pub(super) const SSHD_OPTION: FactRecord = FactRecord {
    name: "sshd_option",
    implemented: true,
    arguments: Arguments {
        forms: &[ArgForm::word(valid_sshd_keyword)],
        takes: "one keyword",
        refusal: "the keyword is not valid",
        fit: None,
    },
    value: ValueForm::lines(valid_option, &[], &[Compares::Number, Compares::List]),
    max_output: MAX_OUTPUT,
};

fn valid_keywords(value: &str) -> bool {
    value == "none" || {
        let lines: Vec<&str> = value.split('\n').collect();
        lines.iter().all(|l| *l != "none" && valid_sshd_keyword(l))
            && lines.windows(2).all(|w| w[0] < w[1])
    }
}

fn valid_option(value: &str) -> bool {
    value
        .split('\n')
        .all(|l| !l.is_empty() && l.trim_matches([' ', '\t']) == l && !l.contains(char::is_control))
}

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_records() {
        shape(
            Fact::SshPasswordLogin,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: false,
                fields: 0,
                arguments: 0,
                unknown_id: None,
            },
        );
        shape(
            Fact::SshdHostKeys,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: true,
                fields: 5,
                arguments: 0,
                unknown_id: None,
            },
        );
        shape(
            Fact::SshdMatchKeywords,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: true,
                fields: 1,
                arguments: 0,
                unknown_id: None,
            },
        );
        shape(
            Fact::SshdOption,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: true,
                fields: 0,
                arguments: 1,
                unknown_id: None,
            },
        );
        takes(Fact::SshdOption, &["banner"], &["Banner"]);
    }

    #[test]
    fn the_values() {
        prints(
            Fact::SshPasswordLogin,
            &["enabled", "disabled"],
            &["", "Enabled", "yes", "enabled\n"],
        );
        prints(
            Fact::SshdHostKeys,
            &[
                "absent",
                "/etc/ssh/ssh_host_ed25519_key file 0600 root root",
                "/k\\040d/key file 0644 nobody 1000\n/srv/key link 0777 root root",
            ],
            &[
                "",
                "none",
                "/srv/key",
                "srv/key file 0600 root root",
                "/srv/k file 0600 root root\n/etc/k file 0600 root root",
                "/srv/k file 0600 root root\n/srv/k file 0600 root root",
                "/srv/k d file 0600 root root",
                "/srv/key file 600 root root",
            ],
        );
        prints(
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
        );
        prints(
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
        );
        has_fields(
            Fact::SshdHostKeys,
            &[
                (1, "/srv/key", true),
                (1, "srv/key", false),
                (2, "link", true),
                (3, "0600", true),
                (4, "root", true),
                (5, "root", true),
                (6, "root", false),
            ],
        );
        has_fields(
            Fact::SshdMatchKeywords,
            &[
                (0, "banner", false),
                (1, "banner", true),
                (1, "none", true),
                (1, "Banner", false),
                (1, "banner\nport", false),
                (2, "banner", false),
            ],
        );
    }
}
