//! The reads of `unit` and `active_units`: the output of `systemctl show`.

use protocol::names::answers_unit;
use protocol::parse::systemd_show;
use protocol::tables::Program;

use super::{Cannot, Host, no_known_name, run_ok};

const SYSTEMCTL_SHOW: &str = "systemctl show failed";

pub(super) fn unit(host: &dyn Host, name: &str) -> Result<String, Cannot> {
    if !answers_unit(name, host.family()) {
        return Err(no_known_name(name));
    }
    let out = run_ok(
        host,
        Program::Systemctl,
        &[
            "show",
            "--no-pager",
            "-p",
            "LoadState,UnitFileState,ActiveState",
            // A unit name can start with `-`, as `-.mount` does.
            "--",
            name,
        ],
        SYSTEMCTL_SHOW,
    )?;
    Ok(systemd_show::unit(&out)?)
}

pub(super) fn active_units(host: &dyn Host) -> Result<String, Cannot> {
    let out = run_ok(
        host,
        Program::Systemctl,
        &[
            "show",
            "--no-pager",
            "-p",
            "Id,Type,ActiveState,SubState,NRestarts",
            "--type=service",
            "--state=active,reloading,refreshing,activating,failed",
            // No shell runs, so the pattern reaches systemctl as it is.
            "*",
        ],
        SYSTEMCTL_SHOW,
    )?;
    Ok(systemd_show::active_units(&out)?)
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use crate::inspect::testing::*;

    #[test]
    fn unit_reads_the_fixtures() {
        for (machine, want) in [
            ("debian-clean", "enabled active"),
            ("ubuntu-clean", "disabled active"),
        ] {
            let text = fixture("systemd_show", &format!("{machine}.units"));
            let block = text
                .split("\n\n")
                .find(|b| b.starts_with("Id=ssh.service\n"))
                .unwrap();
            let fake = Fake::new().program(SHOW_SSH, 0, &format!("{block}\n"));
            assert_eq!(
                fake.read(Fact::Unit, Some("ssh.service")).unwrap(),
                want,
                "{machine}"
            );
        }
        let root = "systemctl show --no-pager -p LoadState,UnitFileState,ActiveState -- -.mount";
        let fake = Fake::new().program(
            root,
            0,
            "LoadState=loaded\nActiveState=active\nUnitFileState=\n",
        );
        assert_eq!(fake.read(Fact::Unit, Some("-.mount")).unwrap(), "- active");
    }

    #[test]
    fn active_units_reads_the_fixtures() {
        for (machine, count) in [("debian-clean", 40), ("ubuntu-clean", 59)] {
            let fake = Fake::new().program(
                SHOW_SERVICES,
                0,
                &fixture("systemd_show", &format!("{machine}.active-services")),
            );
            let value = fake.read(Fact::ActiveUnits, None).unwrap();
            assert_eq!(value.lines().count(), count, "{machine}");
            assert!(
                value
                    .lines()
                    .any(|l| l.starts_with("systemd-journald.service ")
                        && l.ends_with(" active running 0")),
                "{machine}"
            );
            assert!(!value.contains("seawall-fixture-secret"), "{machine}");
        }
    }

    #[test]
    fn unit_and_active_units_reasons() {
        for (command, fact, argument) in [
            (SHOW_SSH, Fact::Unit, Some("ssh.service")),
            (SHOW_SERVICES, Fact::ActiveUnits, None),
        ] {
            for fake in [
                Fake::new(),
                Fake::new().program(command, 1, ""),
                Fake::new().signal(command),
            ] {
                assert_eq!(
                    fake.read(fact, argument).unwrap_err(),
                    "systemctl show failed",
                    "{fact:?}"
                );
            }
            let form = Fake::new().program(command, 0, "ActiveState=active\n");
            assert_eq!(
                form.read(fact, argument).unwrap_err(),
                "systemctl show printed an unexpected form",
                "{fact:?}"
            );
            // A state that the fact does not have.
            let unknown = Fake::new().program(
                command,
                0,
                "Id=a.service\nType=other\nLoadState=loaded\nUnitFileState=other\n\
                 ActiveState=active\nSubState=running\nNRestarts=0\n",
            );
            assert_eq!(
                unknown.read(fact, argument).unwrap_err(),
                "the value has an unexpected form",
                "{fact:?}"
            );
        }
        let empty = |command, fact, argument| {
            Fake::new()
                .program(command, 0, "")
                .read(fact, argument)
                .unwrap_err()
        };
        assert_eq!(
            empty(SHOW_SSH, Fact::Unit, Some("ssh.service")),
            "systemctl show printed an unexpected form"
        );
        assert_eq!(
            empty(SHOW_SERVICES, Fact::ActiveUnits, None),
            "systemctl show listed no active service"
        );
    }

    #[test]
    fn active_units_has_its_own_output_limit() {
        // Each line of the value has 96 bytes, its line feed included.
        let services = |n: usize| {
            let text: String = (0..n)
                .map(|i| {
                    format!(
                        "Id=s{i:062}.service\nType=simple\nActiveState=active\n\
                         SubState=running\nNRestarts=0\n\n"
                    )
                })
                .collect();
            Fake::new()
                .program(SHOW_SERVICES, 0, &text)
                .read(Fact::ActiveUnits, None)
        };
        let value = services(1000).unwrap();
        assert_eq!(value.len() + 1, 96_000);
        assert_eq!(value.lines().count(), 1000);
        assert_eq!(
            services(3000).unwrap_err(),
            "the value has an unexpected form"
        );
    }
}
