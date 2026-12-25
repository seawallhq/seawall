//! The read of `kmod`: `/proc/modules`, and what `modprobe` would do.

use std::path::Path;

use protocol::facts::Fact;
use protocol::parse::modprobe_d;
use protocol::tables::Program;

use super::{Cannot, Host, required};
use crate::fsops::Kind;

const MODULES: &str = "/proc/modules";

pub(super) fn kmod(host: &dyn Host, name: &str) -> Result<String, Cannot> {
    let loaded = if modprobe_d::is_loaded(name, &required(host, MODULES)?)? {
        "loaded"
    } else {
        "not-loaded"
    };
    Ok(format!("{loaded} {}", state(host, name)?))
}

/// Whether the module can load. `-n` loads nothing and runs no command. Without `--show-depends`, a
/// loaded module and a built-in one both print nothing. No reason holds the error text, because it
/// can quote a line of `modprobe.d`.
fn state(host: &dyn Host, name: &str) -> Result<&'static str, Cannot> {
    let failed = || Cannot::new("modprobe failed");
    let (out, stderr) = host
        .run_with_stderr(
            Program::Modprobe,
            // A module name can start with `-`.
            &["-n", "-v", "--show-depends", "--", name],
        )
        .map_err(|_| failed())?;
    match out.code {
        Some(0) => Ok(modprobe_d::state(name, &out.text())?),
        Some(1) if modprobe_d::not_found(&String::from_utf8_lossy(&stderr)) => {
            if has_modules(host) {
                Ok("absent")
            } else {
                Err(Cannot::new("the modules of the running kernel are missing"))
            }
        }
        _ => Err(failed()),
    }
}

/// Whether the modules of the running kernel are there. Without them, `modprobe` finds no module at
/// all, such as after an upgrade that removed the running kernel.
fn has_modules(host: &dyn Host) -> bool {
    let release = host.kernel_release();
    let index = format!("/lib/modules/{release}/modules.dep.bin");
    Fact::KernelRelease.can_print(&release)
        && matches!(host.kind(Path::new(&index)), Ok(Some(Kind::File)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspect::testing::*;

    const COMMAND: &str = "modprobe -n -v --show-depends -- usb-storage";
    const INDEX: &str = "/lib/modules/6.8.0-155-generic/modules.dep.bin";
    const NOT_FOUND: &[u8] = b"modprobe: FATAL: Module usb-storage not found in directory /lib/modules/6.8.0-155-generic\n";

    fn machine() -> Fake {
        Fake::new().file(MODULES, "usb_storage 1 0 - Live 0x0\n")
    }

    fn read(fake: Fake) -> Result<String, String> {
        fake.read(Fact::Kmod, Some("usb-storage"))
    }

    #[test]
    fn kmod_joins_the_two_sources() {
        let fake = machine().program(COMMAND, 0, "install /bin/false \n");
        assert_eq!(read(fake), Ok("loaded disabled".into()));
        let fake = Fake::new()
            .file(MODULES, "")
            .program(COMMAND, 0, "insmod /a/usb-storage.ko \n");
        assert_eq!(read(fake), Ok("not-loaded loadable".into()));
    }

    #[test]
    fn kmod_is_absent_only_with_the_modules_of_the_kernel() {
        let missing = |fake: Fake| fake.answers(COMMAND, vec![Answer::failed(1, NOT_FOUND)]);
        assert_eq!(
            read(missing(machine()).file(INDEX, "")),
            Ok("loaded absent".into())
        );
        assert_eq!(
            read(missing(machine())).unwrap_err(),
            "the modules of the running kernel are missing"
        );
    }

    #[test]
    fn kmod_reasons() {
        for fake in [
            Fake::new(),
            Fake::new().denied(MODULES),
            Fake::new().folder(MODULES, &[]),
        ] {
            assert_eq!(
                read(fake).unwrap_err(),
                "/proc/modules is missing or unreadable"
            );
        }
        let secret = b"modprobe: ERROR: options a key=seawall-fixture-secret-1\n";
        for fake in [
            machine(),
            machine().signal(COMMAND),
            machine().answers(COMMAND, vec![Answer::failed(1, secret)]),
            machine().answers(COMMAND, vec![Answer::failed(2, NOT_FOUND)]),
        ] {
            assert_eq!(read(fake.file(INDEX, "")).unwrap_err(), "modprobe failed");
        }
    }
}
