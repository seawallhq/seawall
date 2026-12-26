//! The unit that a control group belongs to, for `listening_ports`.

/// The longest name of a systemd unit.
const MAX_UNIT_LEN: usize = 255;

/// The kinds of units that can own a socket.
const SUFFIXES: [&str; 3] = [".service", ".scope", ".socket"];

/// Whether the text is the full name of a service, scope or socket unit, such as `ssh.service`.
pub fn valid_unit(name: &str) -> bool {
    let stem = SUFFIXES.iter().find_map(|kind| name.strip_suffix(kind));
    stem.is_some_and(|s| !s.is_empty())
        && name.len() <= MAX_UNIT_LEN
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b":_.\\@-".contains(&c))
}

/// The unit of the path of a control group, as `ss --cgroup` prints it: the first part that ends in
/// `.service`, `.scope` or `.socket`. A service can make folders of any name inside its own, so an inner
/// part never counts. `None` when there is no such part, or the name is not [`valid_unit`].
pub fn unit(path: &str) -> Option<&str> {
    path.split('/')
        .find(|part| SUFFIXES.iter().any(|kind| part.ends_with(kind)))
        .filter(|part| valid_unit(part))
}
