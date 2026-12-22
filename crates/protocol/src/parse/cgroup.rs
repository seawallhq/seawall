//! The unit that owns a process, from `/proc/<pid>/cgroup`, for `listening_ports`.

use super::lines;

/// The longest name of a systemd unit.
const MAX_UNIT_LEN: usize = 255;

/// Whether the text is the full name of a service or scope unit, such as `ssh.service`.
pub fn valid_unit(name: &str) -> bool {
    let stem = name
        .strip_suffix(".service")
        .or_else(|| name.strip_suffix(".scope"));
    stem.is_some_and(|s| !s.is_empty())
        && name.len() <= MAX_UNIT_LEN
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b":_.\\@-".contains(&c))
}

/// The unit of the `0::` line, the line of cgroup v2: the first part of its path that ends in
/// `.service` or `.scope`. A service can make folders of any name inside its own, so an inner part
/// never counts. `None` when there is no such line or part, or the name is not [`valid_unit`].
pub fn unit(cgroup: &str) -> Option<&str> {
    let path = lines(cgroup).find_map(|line| line.strip_prefix("0::"))?;
    path.split('/')
        .find(|part| part.ends_with(".service") || part.ends_with(".scope"))
        .filter(|part| valid_unit(part))
}
