//! The argument of `config_value`.

use protocol::args::ArgError;
use protocol::facts::Fact;
use protocol::tables::{CONFIG_FILES, CONFIG_KEYS, ConfigParser};

/// `config_value` takes a file id and one of the keys of that file, checked as a pair.
#[test]
fn config_value_arguments() {
    let check = |words: &[&str]| Fact::ConfigValue.check_arguments(words);
    for (id, key) in CONFIG_KEYS {
        assert_eq!(check(&[id, key]), Ok(()), "{id} {key}");
    }
    for file in CONFIG_FILES {
        for (_, key) in CONFIG_KEYS {
            let listed = CONFIG_KEYS.contains(&(file.id, key));
            assert_eq!(check(&[file.id, key]).is_ok(), listed, "{} {key}", file.id);
        }
        // Every file has a key but these two.
        let has_key = CONFIG_KEYS.iter().any(|(id, _)| *id == file.id);
        assert_eq!(has_key, !matches!(file.id, "grub_defaults" | "limits"));
        assert_eq!(has_key, file.parser != ConfigParser::NoKey, "{}", file.id);
    }
    for (words, got) in [
        (vec![], 0),
        (vec!["faillock"], 1),
        (vec!["faillock", "deny", "deny"], 3),
    ] {
        assert_eq!(check(&words), Err(ArgError::Count { expected: 2, got }));
    }
    for (id, key, index) in [
        ("shadow", "deny", 1),
        ("/etc/security/faillock.conf", "deny", 1),
        ("Faillock", "deny", 1),
        ("", "deny", 1),
        ("faillock\t", "deny", 1),
        ("faillock", "root_unlock_time", 2),
        ("faillock", "Deny", 2),
        ("faillock", "", 2),
        ("faillock", "deny\t", 2),
        ("faillock", "minlen", 2),
        ("rsyslog", "$filecreatemode", 2),
        ("aide", "/usr/sbin/auditd", 2),
        ("limits", "core", 2),
        ("grub_defaults", "GRUB_CMDLINE_LINUX", 2),
    ] {
        assert_eq!(
            check(&[id, key]),
            Err(ArgError::Form { index }),
            "{id} {key}"
        );
    }
}
