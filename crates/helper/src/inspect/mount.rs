//! The reads of `mount` and `mount_persisted`: `findmnt`, the mount units of systemd and
//! `/etc/fstab`. No read mounts anything.

use std::path::Path;

use protocol::parse::{findmnt, fstab, systemd_cat, systemd_show};
use protocol::tables::{Program, mount_point_of};

use super::{Cannot, Host, optional, run_ok};

const FSTAB: &str = "/etc/fstab";

/// The folders of unit files that come before that of the distribution, the first one first. A unit
/// of the generator, made of a line of [`FSTAB`], comes before one of [`LOCAL`].
const ETC: &str = "/etc/systemd/system/";
const RUNTIME: &str = "/run/systemd/system/";
const GENERATOR: &str = "/run/systemd/generator/";
const LOCAL: &str = "/usr/local/lib/systemd/system/";

fn path_of(id: &str) -> Result<&'static str, Cannot> {
    mount_point_of(id).ok_or_else(|| Cannot::new("the mount id is not known"))
}

pub(super) fn mount(host: &dyn Host, id: &str) -> Result<String, Cannot> {
    let path = path_of(id)?;
    let args = ["-rn", "-o", "ID,PARENT,TARGET,FSTYPE,OPTIONS"];
    let out = run_ok(host, Program::Findmnt, &args, "findmnt failed")?;
    Ok(findmnt::mount(&out, path)?)
}

/// systemd mounts at boot from the mount unit, which its generator can make of a line of
/// `/etc/fstab`. Only `/dev/shm` has no unit.
pub(super) fn mount_persisted(host: &dyn Host, id: &str) -> Result<String, Cannot> {
    let path = path_of(id)?;
    if path == "/dev/shm" {
        return Ok(fstab::dev_shm(&optional(host, FSTAB)?)?);
    }
    let unit = unit_of(path);
    let show = [
        "show",
        "--no-pager",
        "-p",
        "LoadState,FragmentPath,UnitFileState,NeedDaemonReload,WantedBy,RequiredBy",
        "--",
        &unit,
    ];
    let state = run_ok(host, Program::Systemctl, &show, "systemctl show failed")?;
    if has_new_source(host, path, &unit, systemd_show::fragment_path(&state)?)? {
        return Err(systemd_show::NEEDS_RELOAD.into());
    }
    if !systemd_show::mounts_at_boot(&state)? {
        return Ok("none".to_string());
    }
    let cat = ["cat", "--no-pager", "--", &unit];
    let files = run_ok(host, Program::Systemctl, &cat, "systemctl cat failed")?;
    Ok(systemd_cat::mount_options(&files)?)
}

/// Whether a source that comes before `fragment`, the file of the loaded unit, is there. systemd reads
/// it at the next boot. `NeedDaemonReload` does not show it, because it compares only the files that
/// systemd loaded.
fn has_new_source(host: &dyn Host, path: &str, unit: &str, fragment: &str) -> Result<bool, Cannot> {
    let has_unit = |folder: &str| {
        host.exists_or_link(&Path::new(folder).join(unit))
            .map_err(|_| Cannot::new("a folder of unit files cannot be read"))
    };
    if fragment.starts_with(ETC) {
        return Ok(false);
    }
    if has_unit(ETC)? {
        return Ok(true);
    }
    if fragment.starts_with(RUNTIME) || fragment.starts_with(GENERATOR) {
        return Ok(false);
    }
    if fstab::has_line(&optional(host, FSTAB)?, path) {
        return Ok(true);
    }
    Ok(!fragment.starts_with(LOCAL) && has_unit(LOCAL)?)
}

/// The mount unit of a path of the table. None of them has a character that systemd escapes.
fn unit_of(path: &str) -> String {
    format!("{}.mount", path.trim_start_matches('/').replace('/', "-"))
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use super::*;
    use crate::inspect::testing::*;

    const FINDMNT: &str = "findmnt -rn -o ID,PARENT,TARGET,FSTYPE,OPTIONS";
    const SHOW: &str = "systemctl show --no-pager -p LoadState,FragmentPath,UnitFileState,NeedDaemonReload,WantedBy,RequiredBy -- var-log.mount";
    const CAT: &str = "systemctl cat --no-pager -- var-log.mount";
    const STATE: &str = "LoadState=loaded\nFragmentPath=/run/systemd/generator/var-log.mount\nUnitFileState=generated\nNeedDaemonReload=no\nWantedBy=\nRequiredBy=local-fs.target\n";
    const UNIT: &str =
        "# /run/systemd/generator/var-log.mount\n[Mount]\nOptions=nodev,password=x\n";

    #[test]
    fn mount_reads_findmnt() {
        for distribution in DISTRIBUTIONS {
            let listing = fixture("findmnt", &format!("{distribution}.findmnt"));
            let fake = Fake::new().program(FINDMNT, 0, &listing);
            assert_eq!(
                fake.read(Fact::Mount, Some("dev_shm")).as_deref(),
                Ok("tmpfs rw,nosuid,nodev,noexec,relatime,<blanked>"),
                "{distribution}"
            );
            assert_eq!(
                fake.read(Fact::Mount, Some("var_tmp")).as_deref(),
                Ok("not-separate"),
                "{distribution}"
            );
        }
        for fake in [
            Fake::new(),
            Fake::new().program(FINDMNT, 1, "2 1 / ext4 rw\n"),
            Fake::new().signal(FINDMNT),
        ] {
            assert_eq!(
                fake.read(Fact::Mount, Some("tmp")).unwrap_err(),
                "findmnt failed"
            );
        }
        let empty = Fake::new().program(FINDMNT, 0, "");
        assert_eq!(
            empty.read(Fact::Mount, Some("tmp")).unwrap_err(),
            "findmnt printed an unexpected form"
        );
    }

    #[test]
    fn mount_persisted_reads_the_unit() {
        let read = |fake: &Fake| fake.read(Fact::MountPersisted, Some("var_log"));
        let fake = Fake::new().program(SHOW, 0, STATE).program(CAT, 0, UNIT);
        assert_eq!(read(&fake).as_deref(), Ok("nodev,<blanked>"));
        assert_eq!(*fake.ran.borrow(), [SHOW, CAT]);
        // Without a unit file systemctl cat exits 1, so it does not run.
        let by_hand = "LoadState=loaded\nFragmentPath=\nUnitFileState=\nNeedDaemonReload=no\nWantedBy=\nRequiredBy=\n";
        let fake = Fake::new().program(SHOW, 0, by_hand);
        assert_eq!(read(&fake).as_deref(), Ok("none"));
        assert_eq!(*fake.ran.borrow(), [SHOW]);

        let shown = || Fake::new().program(SHOW, 0, STATE);
        for (fake, reason) in [
            (Fake::new(), "systemctl show failed"),
            (Fake::new().program(SHOW, 1, STATE), "systemctl show failed"),
            (Fake::new().signal(SHOW), "systemctl show failed"),
            (
                Fake::new().program(SHOW, 0, "LoadState=loaded\n"),
                "systemctl show printed an unexpected form",
            ),
            (
                Fake::new().program(SHOW, 0, &STATE.replace("Reload=no", "Reload=yes")),
                "the mount unit differs from its files: run systemctl daemon-reload",
            ),
            (shown(), "systemctl cat failed"),
            (shown().program(CAT, 1, UNIT), "systemctl cat failed"),
            (shown().signal(CAT), "systemctl cat failed"),
            (
                shown().program(CAT, 0, ""),
                "systemctl cat printed an unexpected form",
            ),
            (
                shown().program(CAT, 0, &UNIT.replace("generator", "system")),
                "the mount unit has a unit file or drop-in below /run, which is gone after a boot",
            ),
        ] {
            assert_eq!(read(&fake).unwrap_err(), reason);
        }
    }

    /// systemd reports no change when a new source comes before the one that it loaded.
    #[test]
    fn a_new_source_needs_a_reload() {
        const ETC_UNIT: &str = "/etc/systemd/system/var-log.mount";
        const LOCAL_UNIT: &str = "/usr/local/lib/systemd/system/var-log.mount";
        const LIB_UNIT: &str = "/usr/lib/systemd/system/var-log.mount";
        const LINE: &str = "tmpfs /var/log/ tmpfs defaults 0 0\n";
        let generated = "/run/systemd/generator/var-log.mount";
        let reload =
            Err("the mount unit differs from its files: run systemctl daemon-reload".to_string());
        let value = || Ok("nodev".to_string());
        for (fragment, files, want) in [
            (LIB_UNIT, &[(FSTAB, LINE)][..], reload.clone()),
            (LIB_UNIT, &[(ETC_UNIT, "")], reload.clone()),
            (LIB_UNIT, &[(LOCAL_UNIT, "")], reload.clone()),
            (
                LOCAL_UNIT,
                &[(LOCAL_UNIT, ""), (FSTAB, LINE)],
                reload.clone(),
            ),
            (generated, &[(FSTAB, LINE), (ETC_UNIT, "")], reload.clone()),
            // systemd found the partition by itself, and a line comes before that.
            (
                "/run/systemd/generator.late/var-log.mount",
                &[(FSTAB, LINE)],
                reload.clone(),
            ),
            // The loaded unit is the first source, whatever comes after it.
            (
                ETC_UNIT,
                &[(ETC_UNIT, ""), (FSTAB, LINE), (LOCAL_UNIT, "")],
                value(),
            ),
            (generated, &[(FSTAB, LINE), (LOCAL_UNIT, "")], value()),
            (LOCAL_UNIT, &[(LOCAL_UNIT, "")], value()),
            // A line for another folder.
            (LIB_UNIT, &[(FSTAB, "tmpfs /var tmpfs defaults\n")], value()),
        ] {
            let state = STATE.replace(generated, fragment);
            let unit = format!("# {fragment}\n[Mount]\nOptions=nodev\n");
            let fake = files.iter().fold(
                Fake::new().program(SHOW, 0, &state).program(CAT, 0, &unit),
                |fake, (path, text)| fake.file(path, text),
            );
            let got = fake.read(Fact::MountPersisted, Some("var_log"));
            assert_eq!(got, want, "{fragment} {files:?}");
        }
        // A unit that systemd does not know yet is no `none`.
        let unknown = "LoadState=not-found\nFragmentPath=\nUnitFileState=\nNeedDaemonReload=no\nWantedBy=\nRequiredBy=\n";
        let fake = || Fake::new().program(SHOW, 0, unknown);
        let read = |fake: Fake| fake.read(Fact::MountPersisted, Some("var_log"));
        assert_eq!(read(fake()).as_deref(), Ok("none"));
        assert_eq!(read(fake().file(FSTAB, LINE)), reload);
        assert_eq!(
            read(fake().denied(FSTAB)).unwrap_err(),
            "/etc/fstab cannot be read"
        );
        assert_eq!(
            read(fake().denied(ETC_UNIT)).unwrap_err(),
            "a folder of unit files cannot be read"
        );
    }

    #[test]
    fn the_unit_of_each_mount_id() {
        for (id, unit) in [
            ("home", "home"),
            ("tmp", "tmp"),
            ("var", "var"),
            ("var_log_audit", "var-log-audit"),
            ("var_tmp", "var-tmp"),
        ] {
            let fake = Fake::new();
            assert!(fake.read(Fact::MountPersisted, Some(id)).is_err());
            let ran = fake.ran.borrow();
            assert!(ran[0].ends_with(&format!(" -- {unit}.mount")), "{ran:?}");
        }
    }

    #[test]
    fn mount_persisted_dev_shm_reads_fstab() {
        let read = |fake: &Fake| fake.read(Fact::MountPersisted, Some("dev_shm"));
        assert_eq!(read(&Fake::new()).as_deref(), Ok("nosuid,nodev"));
        let fake = Fake::new().file(FSTAB, "tmpfs /dev/shm tmpfs defaults,noexec 0 0\n");
        assert_eq!(read(&fake).as_deref(), Ok("defaults,noexec"));
        assert!(fake.ran.borrow().is_empty());
        assert_eq!(
            read(&Fake::new().denied(FSTAB)).unwrap_err(),
            "/etc/fstab cannot be read"
        );
        let two = "tmpfs /dev/shm tmpfs nodev\n".repeat(2);
        assert_eq!(
            read(&Fake::new().file(FSTAB, &two)).unwrap_err(),
            "/etc/fstab has more than one line for /dev/shm"
        );
    }
}
