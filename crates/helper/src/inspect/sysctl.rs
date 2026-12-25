//! The reads of `sysctl` and `sysctl_persisted`: a file of `/proc/sys`, and the files that
//! `systemd-sysctl` reads at boot.

use std::path::Path;

use protocol::parse::{config, sysctl_d};

use super::{Cannot, Host, existing};
use crate::fsops::Kind;

/// The folders of `systemd-sysctl`, in its order. Of two files with one name, the one in the first
/// folder counts. The last one is the fourth on a system whose `/usr` is merged.
const FOLDERS: [&str; 5] = [
    "/etc/sysctl.d",
    "/run/sysctl.d",
    "/usr/local/lib/sysctl.d",
    "/usr/lib/sysctl.d",
    "/lib/sysctl.d",
];

pub(super) fn sysctl(host: &dyn Host, key: &str) -> Result<String, Cannot> {
    let path = format!("/proc/sys/{}", key.replace('.', "/"));
    Ok(match existing(host, &path)? {
        Some(value) => sysctl_d::one_line(&value),
        None => "absent".to_string(),
    })
}

pub(super) fn sysctl_persisted(host: &dyn Host, key: &str) -> Result<String, Cannot> {
    let file_error = |_| Cannot::new("a sysctl.d file cannot be read");
    let mut folders = Vec::new();
    for folder in FOLDERS {
        match host.list_config(Path::new(folder)) {
            Ok(names) => folders.push((folder, names)),
            Err(e) if e.is_missing() => {}
            Err(_) => return Err(Cannot(format!("{folder} cannot be read"))),
        }
    }
    let mut texts = Vec::new();
    for path in config::by_name(&folders, ".conf") {
        let path = Path::new(&path);
        // A link to the null device or to nothing has no line, and still hides the files of its
        // name in the later folders.
        if !matches!(
            host.kind(path).map_err(file_error)?,
            None | Some(Kind::Null)
        ) {
            texts.push(host.read_config(path).map_err(file_error)?);
        }
    }
    Ok(sysctl_d::persisted(key, &texts)?)
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use crate::inspect::testing::*;

    const KEY: &str = "net.ipv4.ip_forward";
    const PATH: &str = "/proc/sys/net/ipv4/ip_forward";

    #[test]
    fn sysctl_reads_proc() {
        let read = |fake: Fake| fake.read(Fact::Sysctl, Some(KEY));
        assert_eq!(
            read(Fake::new().file(PATH, "4\t4  1\n")),
            Ok("4 4 1".into())
        );
        assert_eq!(read(Fake::new().file(PATH, "\n")), Ok("empty".into()));
        assert_eq!(read(Fake::new()), Ok("absent".into()));
        for fake in [Fake::new().denied(PATH), Fake::new().folder(PATH, &[])] {
            assert_eq!(read(fake), Err(format!("{PATH} cannot be read")));
        }
    }

    /// Which files count, and in which order. The rules between the lines are the parser's.
    #[test]
    fn sysctl_persisted_reads_the_folders() {
        let line = |value: u32| format!("{KEY} = {value}\n");
        let read = |fake: &Fake| fake.read(Fact::SysctlPersisted, Some(KEY));
        // No folder, and the file that the program reads only through a link in a folder.
        let fake = Fake::new().file("/etc/sysctl.conf", &line(9));
        assert_eq!(read(&fake), Ok("unset".into()));
        // The names decide the order, not the folders.
        let fake = fake
            .folder("/usr/lib/sysctl.d", &["50-a.conf", "90-b.conf", "99.txt"])
            .file("/usr/lib/sysctl.d/50-a.conf", &line(1))
            .file("/usr/lib/sysctl.d/90-b.conf", &line(2))
            .file("/usr/lib/sysctl.d/99.txt", &line(3))
            .folder("/run/sysctl.d", &["70-c.conf"])
            .file("/run/sysctl.d/70-c.conf", &line(4));
        assert_eq!(read(&fake), Ok("2".into()));
        // The file of the same name in an earlier folder.
        let fake = fake
            .folder("/usr/local/lib/sysctl.d", &["90-b.conf"])
            .file("/usr/local/lib/sysctl.d/90-b.conf", &line(5));
        assert_eq!(read(&fake), Ok("5".into()));
        // A link to nothing, then one to the null device, hides them.
        let fake = fake.folder("/etc/sysctl.d", &["90-b.conf"]);
        assert_eq!(read(&fake), Ok("4".into()));
        let fake = fake.null("/etc/sysctl.d/90-b.conf");
        assert_eq!(read(&fake), Ok("4".into()));
    }

    #[test]
    fn sysctl_persisted_reasons() {
        let reason = |fake: Fake| fake.read(Fact::SysctlPersisted, Some(KEY)).unwrap_err();
        let fake = || Fake::new().folder("/etc/sysctl.d", &["a.conf"]);
        assert_eq!(
            reason(fake().denied("/lib/sysctl.d")),
            "/lib/sysctl.d cannot be read"
        );
        for fake in [
            fake().denied("/etc/sysctl.d/a.conf"),
            fake().folder("/etc/sysctl.d/a.conf", &[]),
        ] {
            assert_eq!(reason(fake), "a sysctl.d file cannot be read");
        }
    }
}
