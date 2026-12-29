//! `grub_password`: whether `grub.cfg` asks for a password.
//!
//! The reader looks at lines and not at the script. It does not follow a `source` line, and a line
//! in a block that GRUB does not run counts too. The one exception is the block that the Red Hat family
//! has in each `grub.cfg`. GRUB runs it only when `user.cfg` has a password.

use super::is_space;

/// The words that can stand before a command on its line.
const KEYWORDS: [&str; 7] = ["if", "elif", "while", "until", "then", "else", "do"];

/// The variable of the hash that `grub2-setpassword` of the Red Hat family writes to `user.cfg`.
const USER_PASSWORD: &str = "GRUB2_PASSWORD";

/// The words of each command, without comment lines. A `{` opens a block, so a text with variables such
/// as `${user}` needs [`plain_variables`] first.
fn commands(text: &str) -> impl Iterator<Item = Vec<&str>> {
    text.lines()
        .filter(|line| !line.trim_start_matches(is_space).starts_with('#'))
        .flat_map(|line| line.split([';', '{']))
        .map(|command| command.split(is_space).filter(|w| !w.is_empty()).collect())
}

/// The text with `$user}` for `${user}`.
fn plain_variables(text: &str) -> String {
    text.replace("${", "$")
}

/// Whether the value of a setting has more than quotes.
fn has_text(value: &str) -> bool {
    value.contains(|c: char| !matches!(c, '"' | '\''))
}

/// Whether `grub.cfg` uses the password of `user.cfg`. Then [`password`] needs [`user_password`].
pub fn uses_user_cfg(text: &str) -> bool {
    commands(&plain_variables(text)).any(|words| words.iter().any(|w| w.contains(USER_PASSWORD)))
}

/// Whether the text of `user.cfg` sets a password. The last line that sets it counts.
pub fn user_password(text: &str) -> bool {
    let set = |words: Vec<&str>| match words[..] {
        ["set", setting, ..] | [setting, ..] => {
            let value = setting.strip_prefix(USER_PASSWORD)?.strip_prefix('=')?;
            Some(has_text(value))
        }
        [] => None,
    };
    commands(&plain_variables(text)).filter_map(set).last() == Some(true)
}

/// `set` when the file has a password and names a superuser, else `unset`. With no superuser, GRUB
/// asks for no password. Never a password or a hash. When `user_password` is false, the lines of
/// `if [ -n "${GRUB2_PASSWORD}" ]` do not count.
pub fn password(text: &str, user_password: bool) -> &'static str {
    let text = plain_variables(text);
    let (mut password, mut superusers) = (false, false);
    // How many `if` are open since the start of the block that does not count.
    let mut skipped = 0;
    for mut words in commands(&text) {
        let opened = words.iter().filter(|w| **w == "if").count();
        let keywords = words.iter().take_while(|w| KEYWORDS.contains(w)).count();
        words.drain(..keywords);
        if skipped > 0 {
            skipped += opened;
            skipped -= usize::from(words.first() == Some(&"fi"));
            continue;
        }
        match words[..] {
            ["[", "-n", word, ..] if !user_password && word.contains(USER_PASSWORD) => {
                skipped = opened;
            }
            ["password" | "password_pbkdf2", _, _, ..] => password = true,
            ["unset", "superusers", ..] => superusers = false,
            ["set", setting, ..] | [setting, ..] => {
                if let Some(users) = setting.strip_prefix("superusers=") {
                    superusers = has_text(users);
                }
            }
            [] => {}
        }
    }
    if password && superusers {
        "set"
    } else {
        "unset"
    }
}
