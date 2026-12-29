//! The read of `parts`: which parts of Seawall the target has.

use std::path::Path;

use protocol::tables::{PART_STATES, PARTS, UNITS_DIR, WANTS_DIR};

use super::{Cannot, Host, type_word};

/// Looks for the two unit files of each socket and for the link that starts the socket with the target.
/// A link can outlive its unit file, so it is not enough alone. Nothing is followed: an entry of another
/// type counts as not there.
pub(super) fn parts(host: &dyn Host) -> Result<String, Cannot> {
    let mut lines = Vec::new();
    for (part, sockets) in PARTS {
        let mut there = Vec::new();
        for socket in sockets {
            for (path, kind) in [
                (format!("{WANTS_DIR}/seawall-{socket}.socket"), "link"),
                (format!("{UNITS_DIR}/seawall-{socket}.socket"), "file"),
                (format!("{UNITS_DIR}/seawall-{socket}@.service"), "file"),
            ] {
                let meta = host
                    .lstat(Path::new(&path))
                    .map_err(|_| Cannot(format!("{path} cannot be looked at")))?;
                there.push(meta.is_some_and(|meta| type_word(meta.kind) == kind));
            }
        }
        let [installed, partly, absent] = PART_STATES;
        let state = match (there.contains(&true), there.contains(&false)) {
            (true, false) => installed,
            (true, true) => partly,
            _ => absent,
        };
        lines.push(format!("{part} {state}"));
    }
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;
    use rustix::fs::FileType;

    use crate::inspect::testing::*;

    const UNITS: &str = "/etc/systemd/system";

    fn with_file(fake: Fake, name: &str) -> Fake {
        fake.meta(format!("{UNITS}/{name}"), FileType::RegularFile, 0o644, 0)
    }

    fn with_link(fake: Fake, socket: &str) -> Fake {
        let path = format!("{UNITS}/sockets.target.wants/seawall-{socket}.socket");
        fake.meta(path, FileType::Symlink, 0o777, 0)
    }

    fn with_socket(fake: Fake, socket: &str) -> Fake {
        let fake = with_file(fake, &format!("seawall-{socket}.socket"));
        with_link(
            with_file(fake, &format!("seawall-{socket}@.service")),
            socket,
        )
    }

    /// The states of the first four parts. The fixes are absent on each of these machines.
    fn states(fake: &Fake) -> String {
        let value = fake.read(Fact::Parts, None).unwrap();
        let states: Vec<&str> = value.lines().filter_map(|l| l.split(' ').nth(1)).collect();
        assert_eq!(states[4..], ["absent"; 3], "{value}");
        states[..4].join(" ")
    }

    #[test]
    fn a_part_needs_every_file_of_every_socket() {
        assert_eq!(states(&Fake::new()), "absent absent absent absent");
        let checks = || with_socket(Fake::new(), "check");
        assert_eq!(states(&checks()), "installed absent absent absent");
        // One of the two sockets of a part.
        let one = with_socket(checks(), "files");
        assert_eq!(states(&one), "installed partly absent absent");
        let both = with_socket(one, "read-ssh");
        assert_eq!(states(&both), "installed installed absent absent");
        // A link that is left after its unit file, and a unit file with no link.
        let link = with_link(checks(), "read-firewall");
        assert_eq!(states(&link), "installed absent partly absent");
        let file = with_file(checks(), "seawall-check-root.socket");
        assert_eq!(states(&file), "installed absent absent partly");
        // A masked unit is a link in the place of the file.
        let masked = with_socket(checks(), "check-root").meta(
            format!("{UNITS}/seawall-check-root.socket"),
            FileType::Symlink,
            0o777,
            0,
        );
        assert_eq!(states(&masked), "installed absent absent partly");
    }

    /// A folder that cannot be read never looks like a part that is not there.
    #[test]
    fn a_closed_folder_is_an_error() {
        let path = format!("{UNITS}/sockets.target.wants/seawall-files.socket");
        let fake = Fake::new().unreadable(&path);
        assert_eq!(
            fake.read(Fact::Parts, None).unwrap_err(),
            format!("{path} cannot be looked at")
        );
    }
}
