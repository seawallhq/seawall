//! `grub_password`: whether `grub.cfg` asks for a password.
//!
//! The reader looks at lines and not at the script. It does not follow a `source` line, and a line
//! in a block that GRUB does not run counts too.

use super::is_space;

/// The words that can stand before a command on its line.
const KEYWORDS: [&str; 7] = ["if", "elif", "while", "until", "then", "else", "do"];

/// `set` when the file has a password and names a superuser, else `unset`. With no superuser, GRUB
/// asks for no password. Never a password or a hash.
pub fn password(text: &str) -> &'static str {
    let (mut password, mut superusers) = (false, false);
    for line in text.lines() {
        if line.trim_start_matches(is_space).starts_with('#') {
            continue;
        }
        // A `{` opens a block, but not the one of a variable such as `${user}`.
        for command in line.replace("${", "$").split([';', '{']) {
            let words: Vec<&str> = command
                .split(is_space)
                .filter(|w| !w.is_empty())
                .skip_while(|w| KEYWORDS.contains(w))
                .collect();
            match words[..] {
                ["password" | "password_pbkdf2", _, _, ..] => password = true,
                ["unset", "superusers", ..] => superusers = false,
                ["set", setting, ..] | [setting, ..] => {
                    if let Some(users) = setting.strip_prefix("superusers=") {
                        superusers = users.contains(|c: char| !matches!(c, '"' | '\''));
                    }
                }
                [] => {}
            }
        }
    }
    if password && superusers {
        "set"
    } else {
        "unset"
    }
}
