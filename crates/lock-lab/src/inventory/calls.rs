//! The complete list of the kernel calls that a lock allows, made from the TEXT of the lock and the
//! groups of the systemd that runs. The running unit is not asked, so the inventory compares two
//! lists that were made in two ways.

use std::collections::{BTreeMap, BTreeSet};

/// The members of each group, by its name with the `@`.
pub type Groups = BTreeMap<String, BTreeSet<String>>;

/// The text without the colour marks that some versions of systemd write into a pipe too.
fn plain(line: &str) -> String {
    let mut out = String::new();
    let mut rest = line;
    while let Some((before, after)) = rest.split_once("\u{1b}[") {
        out.push_str(before);
        rest = after.trim_start_matches(|c: char| c.is_ascii_digit() || c == ';');
        rest = rest.strip_prefix('m').unwrap_or(rest);
    }
    out + rest
}

/// Reads the output of `systemd-analyze syscall-filter`.
pub fn groups(text: &str) -> Result<Groups, String> {
    let mut groups = Groups::new();
    let mut current = None;
    for line in text.lines().map(plain) {
        let word = line.trim();
        if line.starts_with('@') {
            groups.entry(word.to_string()).or_default();
            current = Some(word.to_string());
        } else if line.starts_with('#') {
            // The calls that are in no group follow.
            current = None;
        } else if line.starts_with(' ')
            && !word.is_empty()
            && !word.starts_with('#')
            && let Some(members) = current.as_ref().and_then(|name| groups.get_mut(name))
        {
            members.insert(word.to_string());
        }
    }
    if groups.is_empty() {
        return Err("systemd-analyze syscall-filter: no group in the output".to_string());
    }
    Ok(groups)
}

fn add(
    name: &str,
    groups: &Groups,
    open: &mut Vec<String>,
    to: &mut BTreeSet<String>,
) -> Result<(), String> {
    if !name.starts_with('@') {
        to.insert(name.to_string());
        return Ok(());
    }
    if open.iter().any(|n| n == name) {
        return Err(format!("the group {name} holds itself"));
    }
    let members = groups
        .get(name)
        .ok_or_else(|| format!("unknown group {name}"))?;
    open.push(name.to_string());
    for member in members {
        add(member, groups, open, to)?;
    }
    open.pop();
    Ok(())
}

/// Every call that the lines `SystemCallFilter=` of a lock allow, in the order of the lines.
pub fn expand(lock: &str, groups: &Groups) -> Result<BTreeSet<String>, String> {
    let mut have = BTreeSet::new();
    for line in lock.lines() {
        let Some(value) = line.trim().strip_prefix("SystemCallFilter=") else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            have.clear();
            continue;
        }
        let (taken, names) = match value.strip_prefix('~') {
            Some(names) => (true, names),
            None => (false, value),
        };
        let mut set = BTreeSet::new();
        for name in names.split_whitespace() {
            add(name, groups, &mut Vec::new(), &mut set)?;
        }
        if taken {
            have.retain(|call| !set.contains(call));
        } else {
            add("@default", groups, &mut Vec::new(), &mut set)?;
            have.append(&mut set);
        }
    }
    Ok(have)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "\u{1b}[0;1m@default\u{1b}[0m\n    # Always\n    exit\n@io\n    read\n    @more\n@more\n    write\n\n# Ungrouped\n    odd\n";

    #[test]
    fn the_lines_of_a_lock_count_in_their_order() {
        let groups = groups(TEXT).unwrap();
        for (lock, calls) in [
            // A group in a group, and the group that systemd always adds.
            ("SystemCallFilter=@io", "exit read write"),
            // A later line gives a call back.
            (
                "SystemCallFilter=@io\nSystemCallFilter=~@more read\nSystemCallFilter=write",
                "exit write",
            ),
            // The other order takes it away.
            (
                "SystemCallFilter=@io\nSystemCallFilter=write\nSystemCallFilter=~@more read",
                "exit",
            ),
            // A line that takes away, before any other, gives nothing.
            (
                "SystemCallFilter=~read\nSystemCallFilter=write",
                "exit write",
            ),
            ("SystemCallFilter=@io\nSystemCallFilter=", ""),
        ] {
            let have: Vec<_> = expand(lock, &groups).unwrap().into_iter().collect();
            assert_eq!(have.join(" "), calls, "{lock}");
        }
        assert_eq!(
            expand("SystemCallFilter=@new", &groups),
            Err("unknown group @new".to_string())
        );
        assert!(!groups["@more"].contains("odd"));
    }
}
