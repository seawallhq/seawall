//! The advice of a check, split into its sentences.
//!
//! The library has the advice as one text. The page shows each sentence from the first action on as a
//! line of its own, so that a choice does not look like the next step. A line gets a number only when
//! the text itself gives the order and holds no choice. No word is dropped, changed or moved.

use serde_json::{Value, json};

/// The words that begin an action, beside "Otherwise" and "To".
const ACTIONS: [&str; 28] = [
    "First",
    "Then",
    "Add",
    "Change",
    "Check",
    "Compare",
    "Decide",
    "Edit",
    "Find",
    "Fix",
    "Give",
    "Install",
    "Keep",
    "Lock",
    "Look",
    "Make",
    "Move",
    "Plan",
    "Put",
    "Read",
    "Reinstall",
    "Remove",
    "Run",
    "Set",
    "Stop",
    "Test",
    "Upgrade",
    "Write",
];
/// The words that can begin a condition before an action.
const CONDITIONS: [&str; 6] = ["When", "If", "On", "With", "For", "Without"];
/// The words that begin a sentence about one of several cases.
const CASES: [&str; 5] = ["On", "With", "Without", "For", "From"];
/// A text with one of these words, or with "do not", can hold a choice or another order.
const NO_ORDER: [&str; 12] = [
    "when",
    "if",
    "otherwise",
    "instead",
    "else",
    "unless",
    "either",
    "or",
    "choice",
    "first",
    "before",
    "keep",
];

/// Where a sentence stands on the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mark {
    /// In the text above the lines.
    Text,
    /// On a line of its own.
    Line,
    /// On a line with this number.
    Number(usize),
}

/// The parts of an advice in the answer, in their order.
pub(crate) fn answer(advice: &str) -> Value {
    let parts = split(advice).into_iter().map(|(mark, text)| match mark {
        Mark::Text => json!({"as": "text", "text": text}),
        Mark::Line => json!({"as": "item", "text": text}),
        Mark::Number(number) => json!({"as": "step", "number": number, "text": text}),
    });
    parts.collect()
}

fn split(advice: &str) -> Vec<(Mark, &str)> {
    let parts = sentences(advice);
    let Some(begin) = parts.iter().position(|part| begins(part)) else {
        return parts.into_iter().map(|part| (Mark::Text, part)).collect();
    };
    let steps = steps(&parts, begin);
    parts
        .into_iter()
        .enumerate()
        .map(|(index, part)| {
            let step = steps.iter().position(|step| *step == index);
            let mark = match step {
                Some(step) => Mark::Number(step + 1),
                None if index < begin => Mark::Text,
                None => Mark::Line,
            };
            (mark, part)
        })
        .collect()
}

/// The text cut at each space after the end of a sentence.
fn sentences(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut from = 0;
    for (at, _) in text.match_indices(' ') {
        let next = text[at + 1..].chars().next();
        if text[from..at].ends_with(['.', '!', '?']) && next.is_some_and(|c| !c.is_whitespace()) {
            parts.push(&text[from..at]);
            from = at + 1;
        }
    }
    parts.push(&text[from..]);
    parts
}

/// Whether the text begins with a word of the list and a space. It gives the text behind them.
fn after_word<'a>(text: &'a str, words: &[&str], same: fn(&str, &str) -> bool) -> Option<&'a str> {
    let (word, rest) = text.split_once(' ')?;
    words.iter().any(|known| same(known, word)).then_some(rest)
}

/// Whether the text begins with a step word.
fn is_action(text: &str, same: fn(&str, &str) -> bool) -> bool {
    let otherwise = |rest: &str| {
        rest.split_once(' ')
            .is_some_and(|(word, _)| word.bytes().all(|b| b.is_ascii_alphabetic()))
    };
    after_word(text, &ACTIONS, same).is_some()
        || after_word(text, &["Otherwise"], same).is_some_and(otherwise)
        || after_word(text, &["To"], same).is_some_and(ends_with_comma)
}

/// Whether a space follows the first comma.
fn ends_with_comma(text: &str) -> bool {
    text.split_once(',')
        .is_some_and(|(_, rest)| rest.starts_with(' '))
}

/// Whether the sentence is an action, also when a condition stands before it.
fn begins(part: &str) -> bool {
    let after = after_word(part, &CONDITIONS, str::eq).and_then(|rest| rest.split_once(", "));
    is_action(part, str::eq_ignore_ascii_case)
        || after.is_some_and(|(condition, action)| {
            !condition.contains(',') && is_action(action, str::eq_ignore_ascii_case)
        })
}

/// The places of the sentences that get a number. It is empty when the text gives no order, or when
/// it can hold a choice.
fn steps(parts: &[&str], begin: usize) -> Vec<usize> {
    let mut steps = vec![begin];
    let then = parts.iter().enumerate();
    steps.extend(
        then.filter(|(_, part)| part.starts_with("Then "))
            .map(|(index, _)| index),
    );
    let rest = &parts[begin..];
    let choice = rest.iter().enumerate().any(|(index, part)| {
        let part = match index {
            0 => part.strip_prefix("First ").unwrap_or(part),
            _ => part,
        };
        after_word(part, &CASES, str::eq).is_some() || has_no_order(part)
    });
    let in_order = steps.get(1) == Some(&(begin + 1)) && is_action(parts[begin], str::eq);
    if in_order && !choice {
        steps
    } else {
        Vec::new()
    }
}

fn has_no_order(part: &str) -> bool {
    let part = part.to_lowercase();
    let words: Vec<&str> = part
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .collect();
    words.iter().any(|word| NO_ORDER.contains(word))
        || words.windows(2).any(|pair| pair == ["do", "not"])
}

#[cfg(test)]
mod tests {
    use checks::Library;

    use super::*;

    /// The parts as the page shows them, one on each line.
    fn shown(id: &str) -> String {
        let library = Library::built_in().unwrap();
        let parts = split(library.check(id).unwrap().advice());
        let lines = parts.into_iter().map(|(mark, text)| match mark {
            Mark::Text => format!("  {text}\n"),
            Mark::Line => format!("- {text}\n"),
            Mark::Number(number) => format!("{number} {text}\n"),
        });
        lines.collect()
    }

    /// A choice gets the number of a next step, a sentence is lost, or a command is cut at a dot. A
    /// person reads each new text that gets numbers before it comes into this list.
    #[test]
    fn only_an_order_without_a_choice_gets_numbers() {
        let library = Library::built_in().unwrap();
        let mut numbered = Vec::new();
        for id in library.ids() {
            let advice = library.check(id).unwrap().advice();
            let parts = split(advice);
            let texts: Vec<&str> = parts.iter().map(|(_, text)| *text).collect();
            assert_eq!(texts.join(" "), advice, "{id}");
            if parts
                .iter()
                .any(|(mark, _)| matches!(mark, Mark::Number(_)))
            {
                numbered.push(id);
            }
        }
        assert_eq!(
            numbered,
            [
                "accounts-last-change-past",
                "accounts-root-gid0",
                "files-journalctl",
                "ssh-host-public-keys"
            ]
        );

        for (id, wanted) in [
            ("cron-active", CRON),
            ("at-allow-exists", AT),
            ("logging-rsyslog-active", RSYSLOG),
            ("ssh-host-public-keys", HOST_KEYS),
        ] {
            assert_eq!(shown(id), wanted, "{id}");
        }
    }

    const CRON: &str = "\
\x20 The scheduler cron does not run, or does not start at boot.
\x20 Jobs such as log rotation and backups can stop unnoticed.
- First read /etc/crontab, /etc/cron.d and the users' crontabs: a job that a person stopped this way runs again.
- Then run systemctl enable --now cron.service, and systemctl unmask cron.service before it when the unit is masked.
- If nothing needs cron, run apt purge cron instead.
- On Ubuntu this also removes the package ubuntu-standard, which only names other packages.
- On Ubuntu 22.04 it deletes /etc/crontab, and a removal without a purge masks the unit, so the finding stays.
";
    const AT: &str = "\
\x20 The package at is installed, but /etc/at.allow does not exist, or Seawall does not accept it.
\x20 The list must be a real file, not a link, with the owner root, the group daemon and a mode such as 0640.
\x20 When at cannot read the list, it follows /etc/at.deny: every user that this file does not name can schedule a job.
- Remove the package when nobody needs it.
- Otherwise write /etc/at.allow with one user name per line.
- Then run chown root:daemon /etc/at.allow and chmod 0640 /etc/at.allow.
- Users who are not listed can no longer schedule a job, so list each account whose jobs you want to keep.
";
    const RSYSLOG: &str = "\
\x20 rsyslog does not run or does not start at boot, so its log files get no new lines now or after the next reboot.
- When the unit is masked, first run systemctl unmask rsyslog.service.
- A mask stays when the package is removed, and then nothing else is left to do.
- Otherwise run systemctl enable --now rsyslog.service.
- When it does not stay active, run systemctl status rsyslog.service and rsyslogd -N1 to find the cause.
- When the server keeps its logs in the journal only, run apt purge rsyslog instead: apt remove leaves its configuration, which the other checks still read.
";
    const HOST_KEYS: &str = "\
\x20 Accounts other than root can change a host public key file, or root does not own it.
\x20 Who can change it can put another key there, and a person who copies it to check this server then trusts the wrong one.
1 To fix it, run chown root:root and chmod 0644 on each file that the finding names.
2 Then run ssh-keygen -y -f on the private key and compare its output with the file.
- The SSH server needs no reload.
- A symbolic link always has mode 0777, and chmod changes only the file behind it: put a file in its place.
";
}
