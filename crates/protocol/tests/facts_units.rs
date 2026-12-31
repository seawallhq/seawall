//! The arguments of `active_units` and `unit`, and the parsers of the facts on
//! recorded outputs and on inline cases.

use crate::common;

use protocol::facts::Fact;
use protocol::parse::ParseError;
use protocol::parse::systemd_show::{self, active_units};

use common::{
    each_file_has_a_secret, fixture, holds_no_secret, takes_no_argument, takes_one_argument,
};

#[test]
fn arguments() {
    takes_one_argument(Fact::Unit, "ssh.service", "ssh");
    takes_no_argument(Fact::ActiveUnits);
}

/// The output of one unit from the fixture that holds many: the block with this `Id`.
fn unit_block(name: &str, id: &str) -> String {
    let text = fixture("systemd_show", name);
    let blocks: Vec<&str> = text
        .split("\n\n")
        .filter(|block| block.lines().any(|l| l == format!("Id={id}")))
        .collect();
    assert_eq!(blocks.len(), 1, "{name}: {id}");
    format!("{}\n", blocks[0])
}

#[test]
fn fixtures_unit() {
    for (id, debian, ubuntu) in [
        // The block that holds the fake secret.
        ("avahi-daemon.service", "not-found", "not-found"),
        ("ssh.service", "enabled active", "disabled active"),
        ("cron.service", "not-found", "enabled active"),
        ("apt-daily.timer", "masked inactive", "masked inactive"),
        ("systemd-journald.service", "static active", "static active"),
        ("tmp.mount", "static active", "not-found"),
        // The block of `ctrl-alt-del.target`, an alias.
        ("reboot.target", "disabled inactive", "disabled inactive"),
    ] {
        for (name, want) in [
            ("debian-clean.units", debian),
            ("ubuntu-clean.units", ubuntu),
        ] {
            assert_eq!(
                systemd_show::unit(&unit_block(name, id)).as_deref(),
                Ok(want),
                "{name} {id}"
            );
        }
    }
    for name in ["debian-clean.units", "ubuntu-clean.units"] {
        let text = fixture("systemd_show", name);
        let mut count = 0;
        for block in text.split("\n\n") {
            let value = systemd_show::unit(block).unwrap();
            assert!(Fact::Unit.can_print(&value), "{name}: {value}");
            count += 1;
        }
        assert_eq!(count, 55, "{name}");
    }
}

#[test]
fn fixtures_active_units() {
    for (name, count, escaped) in [
        (
            "debian-clean.active-services",
            40,
            r"systemd-fsck@dev-disk-by\x2dpartuuid-083b0276\x2de603\x2d4f0b\x2da94e\x2d727e30dcf611.service oneshot active exited 0",
        ),
        (
            "ubuntu-clean.active-services",
            59,
            r"systemd-fsck@dev-disk-by\x2dlabel-BOOT.service oneshot active exited 0",
        ),
    ] {
        let value = active_units(&fixture("systemd_show", name)).unwrap();
        let lines: Vec<&str> = value.split('\n').collect();
        assert_eq!(lines.len(), count, "{name}");
        assert!(lines.contains(&escaped), "{name}");
        assert!(lines.is_sorted_by_key(|l| l.split(' ').next()), "{name}");
        assert!(Fact::ActiveUnits.can_print(&value), "{name}");
    }
}

const SHOW_FORM: ParseError = ParseError("systemctl show printed an unexpected form");

fn unit_show(load: &str, file: &str, active: &str) -> String {
    format!("LoadState={load}\nActiveState={active}\nUnitFileState={file}\n")
}

#[test]
fn systemd_unit() {
    for (load, file, active, want) in [
        ("loaded", "enabled", "active", "enabled active"),
        ("loaded", "", "active", "- active"),
        ("masked", "masked", "active", "masked active"),
        ("not-found", "", "inactive", "not-found"),
        // The file of the unit was deleted while it runs, or after it failed.
        ("not-found", "", "active", "- active"),
        ("not-found", "", "failed", "- failed"),
    ] {
        let value = systemd_show::unit(&unit_show(load, file, active)).unwrap();
        assert_eq!(value, want);
        assert!(Fact::Unit.can_print(&value), "{value}");
    }
    // The properties are read by name, and others are skipped.
    assert_eq!(
        systemd_show::unit(
            "UnitFileState=static\nExecStart={ a=b }\nActiveState=active\nLoadState=loaded"
        )
        .as_deref(),
        Ok("static active")
    );
    let one = unit_show("loaded", "enabled", "active");
    for text in [
        String::new(),
        "\n\n".to_string(),
        format!("{one}\n{one}"),
        format!("{one}no property\n"),
        format!("{one}ActiveState=active\n"),
        one.replace("LoadState=loaded\n", ""),
        one.replace("ActiveState=active\n", ""),
        one.replace("UnitFileState=enabled\n", ""),
    ] {
        assert_eq!(systemd_show::unit(&text), Err(SHOW_FORM), "{text:?}");
    }
    // An unknown state is not a value of the fact.
    let unknown = systemd_show::unit(&unit_show("loaded", "enabled", "sleeping")).unwrap();
    assert!(!Fact::Unit.can_print(&unknown));
}

fn service_show(name: &str, kind: &str, active: &str, sub: &str, restarts: &str) -> String {
    format!("Type={kind}\nNRestarts={restarts}\nId={name}\nActiveState={active}\nSubState={sub}\n")
}

#[test]
fn systemd_active_units() {
    let own = |name: &str, active| {
        service_show(&format!("{name}.service"), "simple", active, "running", "0")
    };
    let text = [
        service_show("loop.service", "simple", "activating", "auto-restart", "2"),
        service_show("broken.service", "oneshot", "failed", "failed", "0"),
        // A running service whose file was deleted has no type.
        service_show("Gone.service", "", "active", "running", "0"),
        // A service that reloads or refreshes still runs.
        service_show(
            "reload.service",
            "notify-reload",
            "reloading",
            "reload",
            "9",
        ),
        service_show(
            "refresh.service",
            "simple",
            "refreshing",
            "refresh-extensions",
            "0",
        ),
        // This service ended between the list and its properties.
        service_show("ended.service", "oneshot", "inactive", "dead", "0"),
        service_show("ending.service", "simple", "deactivating", "stop", "0"),
        // Seawall's own connections, of which one is this read. systemd 257 has the longer form.
        own("seawall-check@7-162-997", "active"),
        own("seawall-fix-ssh@0-163_4711-996", "activating"),
        // The services that the check service asks.
        own("seawall-files@3-170-994", "active"),
        own("seawall-check-root@4-171-994", "active"),
        own("seawall-read-ssh@5-172-994", "active"),
        own("seawall-read-firewall@6-173-994", "active"),
        // The services that the firewall fix and the SSH fix ask.
        own("seawall-guard-firewall@12-3456-990", "active"),
        own("seawall-guard-ssh@13-3457-0", "active"),
        // One that failed, and services that only look like one.
        own("seawall-check@8-164-997", "failed"),
        own("seawall-check@", "active"),
        own("seawall-check@x", "active"),
        own("seawall-other@1-2-3", "active"),
    ]
    .join("\n");
    let value = active_units(&text).unwrap();
    assert_eq!(
        value,
        "Gone.service - active running 0\n\
         broken.service oneshot failed failed 0\n\
         loop.service simple activating auto-restart 2\n\
         refresh.service simple refreshing refresh-extensions 0\n\
         reload.service notify-reload reloading reload 9\n\
         seawall-check@.service simple active running 0\n\
         seawall-check@8-164-997.service simple failed running 0\n\
         seawall-check@x.service simple active running 0\n\
         seawall-other@1-2-3.service simple active running 0"
    );
    assert!(Fact::ActiveUnits.can_print(&value));

    let one = service_show("a.service", "simple", "active", "running", "0");
    for text in [
        format!("{one}no property\n"),
        format!("{one}Id=b.service\n"),
        format!("{one}\nId=b.service\n"),
        one.replace("Id=a.service\n", ""),
        one.replace("Type=simple\n", ""),
        one.replace("ActiveState=active\n", ""),
        one.replace("SubState=running\n", ""),
        one.replace("NRestarts=0\n", ""),
    ] {
        assert_eq!(active_units(&text), Err(SHOW_FORM), "{text:?}");
    }
    let none = Err(ParseError("systemctl show listed no active service"));
    for text in [
        String::new(),
        "\n".to_string(),
        service_show("a.service", "simple", "deactivating", "stop-sigterm", "0"),
    ] {
        assert_eq!(active_units(&text), none, "{text:?}");
    }
    // A service listed twice, and an unknown type, are not values of the fact.
    for text in [
        format!("{one}\n{one}"),
        service_show("a.service", "other", "active", "running", "0"),
    ] {
        assert!(!Fact::ActiveUnits.can_print(&active_units(&text).unwrap()));
    }
}

#[test]
fn no_secret_in_any_output() {
    each_file_has_a_secret("systemd_show");
    holds_no_secret(|text| {
        // `unit` reads one block, and the secret is in the first one.
        let first = text.split_once("\n\n").map_or(text, |(first, _)| first);
        vec![
            format!("{:?}", active_units(text)),
            format!("{:?}", systemd_show::unit(text)),
            format!("{:?}", systemd_show::unit(first)),
        ]
    });
}
