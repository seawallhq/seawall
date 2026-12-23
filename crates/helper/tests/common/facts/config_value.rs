//! The cases of `config_value`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

const KEY: &str = "the file id with its key is not valid";

pub fn cases() -> Vec<FactCases> {
    let mut cases = FactCases::new(
        Fact::ConfigValue,
        Counts {
            refused: 32,
            accepted: 46,
            refused_in_batch: 22,
            unknown_ids: 5,
        },
    );
    for words in [&[][..], &["faillock"], &["faillock", "deny", "extra"]] {
        cases.refuse(words, "config_value takes a file id and a key");
    }
    for words in [
        ["shadow", "deny"],
        ["/etc/security/faillock.conf", "deny"],
        ["faillock", "minlen"],
        ["faillock", "Deny"],
        ["faillock", ""],
        ["limits", "core"],
        ["grub_defaults", "GRUB_CMDLINE_LINUX"],
    ] {
        cases.refuse(&words, KEY);
    }
    cases.refuse_metas(&["faillock", "deny"], 0, KEY);
    cases.refuse_metas(&["faillock", "deny"], 1, KEY);
    for (id, key) in protocol::tables::CONFIG_KEYS {
        cases.accept(&[id, key]);
    }
    vec![cases]
}
