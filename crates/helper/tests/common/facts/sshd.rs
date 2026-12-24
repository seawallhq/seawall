//! The cases of `ssh_password_login`, `sshd_host_keys`, `sshd_match_keywords` and `sshd_option`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

const KEYWORD: &str = "the keyword is not valid";

pub fn cases() -> Vec<FactCases> {
    let mut ssh_password_login = FactCases::new(
        Fact::SshPasswordLogin,
        Counts {
            refused: 1,
            accepted: 1,
            refused_in_batch: 1,
            unknown_ids: 0,
        },
    );
    ssh_password_login.refuse(&["extra"], "ssh_password_login takes no argument");
    ssh_password_login.accept(&[]);

    let mut sshd_host_keys = FactCases::new(
        Fact::SshdHostKeys,
        Counts {
            refused: 1,
            accepted: 1,
            refused_in_batch: 1,
            unknown_ids: 0,
        },
    );
    sshd_host_keys.refuse(&["extra"], "sshd_host_keys takes no argument");
    sshd_host_keys.accept(&[]);

    let mut sshd_match_keywords = FactCases::new(
        Fact::SshdMatchKeywords,
        Counts {
            refused: 1,
            accepted: 1,
            refused_in_batch: 1,
            unknown_ids: 0,
        },
    );
    sshd_match_keywords.refuse(&["extra"], "sshd_match_keywords takes no argument");
    sshd_match_keywords.accept(&[]);

    let mut sshd_option = FactCases::new(
        Fact::SshdOption,
        Counts {
            refused: 20,
            accepted: 3,
            refused_in_batch: 17,
            unknown_ids: 0,
        },
    );
    let count = "sshd_option takes one keyword";
    sshd_option.refuse(&[], count);
    sshd_option.refuse(&["banner", "port"], count);
    // The last word has 42 characters, one too many.
    let long = "a".repeat(42);
    for keyword in [
        "",
        "a",
        "1ab",
        "PermitRootLogin",
        "permit_root",
        "permit-root",
        &long,
    ] {
        sshd_option.refuse(&[keyword], KEYWORD);
    }
    sshd_option.refuse_metas(&["banner"], 0, KEYWORD);
    for keyword in ["permitrootlogin", "ab", &"a".repeat(41)] {
        sshd_option.accept(&[keyword]);
    }
    vec![
        ssh_password_login,
        sshd_host_keys,
        sshd_match_keywords,
        sshd_option,
    ]
}
