//! The arguments of `mount` and `mount_persisted`, and their parsers on recorded outputs and on
//! inline cases.

use crate::common;

use protocol::facts::Fact;
use protocol::parse::findmnt::{OPTION_FLAGS, mount, print_options};
use protocol::parse::fstab::dev_shm;
use protocol::parse::systemd_cat::mount_options;
use protocol::parse::systemd_show::mounts_at_boot;
use protocol::parse::{ParseError, findmnt};
use protocol::tables::MOUNT_POINTS;

use common::{
    TOKEN, cuts, each_file_has_a_secret, fixture, fixture_names, takes_one_argument, value_or_error,
};

const DISTRIBUTIONS: [&str; 2] = ["debian-13", "ubuntu-24.04"];

#[test]
fn arguments() {
    takes_one_argument(Fact::Mount, "var_log", "/var/log");
    takes_one_argument(Fact::MountPersisted, "dev_shm", "dev-shm");
}

#[test]
fn the_recorded_mounts() {
    let names = fixture_names("findmnt", "");
    assert_eq!(names.len(), 4);
    for name in names {
        let listing = fixture("findmnt", &name);
        for (path, want) in [
            (
                "/dev/shm",
                "tmpfs rw,nosuid,nodev,noexec,relatime,<blanked>",
            ),
            ("/tmp", "tmpfs rw,nosuid,nodev,noexec,relatime"),
            ("/var", "tmpfs rw,relatime"),
            // Listed before the mount on `/var` that it is on.
            ("/var/log", "tmpfs rw,nodev,relatime"),
            // The mount on `/var` hides one with `noexec`.
            ("/var/tmp", "not-separate"),
            ("/home", "cifs rw,nodev,<blanked>,<blanked>"),
        ] {
            let got = mount(&listing, path).unwrap();
            assert_eq!(got, want, "{name} {path}");
            assert!(Fact::Mount.can_print(&got), "{got}");
        }
    }
}

#[test]
fn the_mount_of_a_folder() {
    for (listing, want) in [
        // The later mount is on the earlier one.
        ("3 2 /tmp tmpfs rw,nodev\n4 3 /tmp ext4 rw\n", "ext4 rw"),
        // Another folder, below or with the same start.
        (
            "3 2 /tmp/a tmpfs rw\n4 2 /tmpx tmpfs rw\n5 2 /tmp\\x20a tmpfs rw\n",
            "not-separate",
        ),
        // A mount on `/` after the boot hides nothing from the processes that run.
        ("3 2 /tmp tmpfs rw\n4 2 / ext4 ro\n", "tmpfs rw"),
        ("3 2 /tmp fuse.sshfs rw\n", "fuse.sshfs rw"),
        ("3 2 /tmp fuse.A rw\n", "<blanked> rw"),
        ("3 2 /tmp -x rw\n", "<blanked> rw"),
    ] {
        // An initramfs mounts some folders before the root.
        for listing in [
            format!("2 1 / ext4 rw\n{listing}"),
            format!("{listing}2 1 / ext4 rw\n"),
        ] {
            let got = mount(&listing, "/tmp").unwrap();
            assert_eq!(got, want, "{listing:?}");
            assert!(Fact::Mount.can_print(&got), "{got}");
        }
    }
    // A mount on `/var` that hides the one on `/var/log` and an earlier one on `/var`, and then one
    // more on `/var/log`.
    let hidden =
        "2 1 / ext4 rw\n3 2 /var tmpfs rw\n4 3 /var/log tmpfs rw,noexec\n5 3 /var tmpfs rw\n";
    assert_eq!(mount(hidden, "/var/log").unwrap(), "not-separate");
    let again = format!("{hidden}6 5 /var/log tmpfs rw,nodev\n");
    assert_eq!(mount(&again, "/var/log").unwrap(), "tmpfs rw,nodev");
    // `mount --move` of a disk to `/var`, which keeps its place before the mount that it hides.
    let moved = "2 1 / ext4 rw\n3 2 /var tmpfs rw\n4 2 /var/log tmpfs rw,noexec\n";
    assert_eq!(mount(moved, "/var/log").unwrap(), "not-separate");
    let long = "a".repeat(64);
    for (kind, want) in [
        (&long, &long),
        (&format!("{long}a"), &"<blanked>".to_string()),
    ] {
        let got = mount(&format!("2 1 / ext4 rw\n3 2 /tmp {kind} rw"), "/tmp");
        assert_eq!(got, Ok(format!("{want} rw")));
    }
    for listing in [
        "",
        "\n",
        "2 1 / ext4\n",
        "2 1 / ext4 rw x\n",
        "2 1 / ext4 rw\n\n3 2 /a b c\n",
        "x 1 / ext4 rw\n",
        "2 x / ext4 rw\n",
        // One id twice, no root, a parent that is not there, and a loop.
        "2 1 / ext4 rw\n2 1 / ext4 rw\n",
        "3 2 /tmp tmpfs rw\n",
        "2 1 / ext4 rw\n4 3 /tmp tmpfs rw\n",
        "2 1 / ext4 rw\n3 4 /tmp tmpfs rw\n4 3 /tmp tmpfs rw\n",
        // Two mounts on one folder of the same mount.
        "2 1 / ext4 rw\n3 2 /tmp tmpfs rw\n4 2 /tmp tmpfs rw\n",
    ] {
        assert_eq!(
            mount(listing, "/tmp"),
            Err(ParseError("findmnt printed an unexpected form")),
            "{listing:?}"
        );
    }
}

#[test]
fn the_options_that_print() {
    assert!(OPTION_FLAGS.is_sorted());
    for (options, want) in [
        ("rw,nodev", "rw,nodev"),
        ("nodev,defaults", "nodev,defaults"),
        // The later one of two opposite flags wins.
        ("nodev,dev", "dev"),
        ("dev,rw,nodev", "rw,nodev"),
        ("nosuid,suid,noexec,exec", "suid,exec"),
        ("size=1k,mode=755", "<blanked>,<blanked>"),
        // A flag with a value, in other letters, or inside a text.
        ("nodev=1,NODEV,xnodev", "<blanked>,<blanked>,<blanked>"),
        ("context=\"a,nodev,b\",ro", "<blanked>,ro"),
        ("a=\"b,nodev", "<blanked>"),
        (" nodev , ro,", "nodev,ro"),
        ("", "defaults"),
        (",", "defaults"),
    ] {
        let got = print_options(options);
        assert_eq!(got, want, "{options:?}");
        assert!(Fact::MountPersisted.can_print(&got), "{got}");
    }
}

#[test]
fn the_recorded_unit_with_its_drop_in() {
    for distribution in DISTRIBUTIONS {
        let text = fixture("systemd_cat", &format!("{distribution}.boot-efi"));
        assert_eq!(
            mount_options(&text).as_deref(),
            Ok("<blanked>,nodev,nosuid,noexec,<blanked>"),
            "{distribution}"
        );
        // The unit alone, without the drop-in.
        let (unit, _) = text.split_once("# /etc/").unwrap();
        assert!(!mount_options(unit).unwrap().contains("nodev"));
    }
}

#[test]
fn the_options_of_a_unit() {
    const UNIT: &str = "# /etc/systemd/system/tmp.mount\n[Mount]\nOptions=nodev\n";
    const DROP_IN: &str = "\n# /etc/systemd/system/tmp.mount.d/a.conf\n";
    for (text, want) in [
        (String::new(), "nodev"),
        (format!("{DROP_IN}[Mount]\nOptions=ro\n"), "ro"),
        // An empty setting takes the earlier one away.
        (format!("{DROP_IN}[Mount]\nOptions=\n"), "defaults"),
        (
            format!("{DROP_IN}[Mount]\nOptions=ro\nOptions=noexec\n"),
            "noexec",
        ),
        (
            format!("{DROP_IN}[Mount]\n Options = ro , nosuid \n"),
            "ro,nosuid",
        ),
        // Only the setting of its section counts.
        (
            format!("{DROP_IN}[Unit]\nOptions=ro\n[Install]\nOptions=ro\n"),
            "nodev",
        ),
        (
            format!("{DROP_IN}[Mount]\nTmpOptions=ro\n;Options=ro\n#Options=ro\n"),
            "nodev",
        ),
        // A setting over several lines, also with a comment between them.
        (
            format!("{DROP_IN}[Mount]\nOptions=ro,\\\n# x\n  nosuid,\\\nnoexec\n"),
            "ro,nosuid,noexec",
        ),
        (format!("{DROP_IN}[Mount]\nWhat=a\\\nOptions=ro\n"), "nodev"),
        (
            "\n# /run/systemd/generator/tmp.mount.d/a.conf\n[Mount]\nOptions=ro\n".to_string(),
            "ro",
        ),
        // A comment that is no path of a unit.
        (
            format!("{DROP_IN}[Mount]\n# /run/x and more\nOptions=ro\n"),
            "ro",
        ),
    ] {
        let got = mount_options(&format!("{UNIT}{text}"));
        assert_eq!(got.as_deref(), Ok(want), "{text:?}");
    }
    let form = "systemctl cat printed an unexpected form";
    let runtime =
        "the mount unit has a unit file or drop-in below /run, which is gone after a boot";
    for (text, reason) in [
        (String::new(), form),
        ("No files found for tmp.mount.\n".to_string(), form),
        ("[Mount]\nOptions=ro\n".to_string(), form),
        (
            "# /etc/systemd/system/tmp.mount\n[Unit]\nA=b\n".to_string(),
            form,
        ),
        (format!("{UNIT}text\n"), form),
        (format!("{UNIT}[Mount\n"), form),
        // A setting before any section of its file.
        (format!("{UNIT}{DROP_IN}Options=ro\n"), form),
        (UNIT.replace("Options", "# /etc/x.conf\nOptions"), form),
        // The file ends in a backslash.
        (format!("{UNIT}What=a\\{DROP_IN}"), form),
        (UNIT.replace("/etc/", "/run/"), runtime),
        (
            format!("{UNIT}{}[Mount]\n", DROP_IN.replace("/etc/", "/run/")),
            runtime,
        ),
        // The file before it has no line feed at its end, so no empty line follows it.
        (
            format!(
                "{UNIT}{}[Mount]\n",
                DROP_IN.trim_start().replace("/etc/", "/run/")
            ),
            runtime,
        ),
        (
            UNIT.replace("/etc/systemd/system", "/run/systemd/generator.x"),
            runtime,
        ),
    ] {
        assert_eq!(mount_options(&text), Err(ParseError(reason)), "{text:?}");
    }
}

/// The properties of a mount unit, in an order that systemctl can have.
fn state(load: &str, fragment: &str, file: &str, wanted_by: &str, required_by: &str) -> String {
    format!(
        "RequiredBy={required_by}\nWantedBy={wanted_by}\nLoadState={load}\nFragmentPath={fragment}\nUnitFileState={file}\nNeedDaemonReload=no\n"
    )
}

#[test]
fn the_units_that_a_boot_mounts() {
    const UNIT: &str = "/etc/systemd/system/tmp.mount";
    for (load, fragment, file, wanted_by, required_by, want) in [
        ("not-found", "", "", "", "", false),
        ("masked", "/dev/null", "masked", "x.target", "", false),
        // A mount that is there now, with no unit file.
        ("loaded", "", "", "", "local-fs.target", false),
        ("loaded", UNIT, "disabled", "", "", false),
        // `basic.target` requires the folder `/var/tmp`, so its disabled unit mounts at each boot.
        ("loaded", UNIT, "disabled", "", "basic.target", true),
        (
            "loaded",
            UNIT,
            "enabled-runtime",
            "local-fs.target",
            "",
            false,
        ),
        ("loaded", UNIT, "static", "", "", false),
        ("loaded", UNIT, "static", "local-fs.target", "", true),
        ("loaded", UNIT, "static", "", "x.service", true),
        ("loaded", UNIT, "enabled", "local-fs.target", "", true),
        // A line of /etc/fstab, with `noauto` and without it, and one that a service needs.
        ("loaded", UNIT, "generated", "", "", false),
        ("loaded", UNIT, "generated", "", "local-fs.target", true),
        ("loaded", UNIT, "generated", "", "needd.service", true),
    ] {
        let text = state(load, fragment, file, wanted_by, required_by);
        assert_eq!(mounts_at_boot(&text), Ok(want), "{text}");
    }
    let good = state("loaded", UNIT, "enabled", "local-fs.target", "");
    let form = "systemctl show printed an unexpected form";
    let unknown = "the mount unit has a state that says nothing about a boot";
    for (text, reason) in [
        (
            good.replace("Reload=no", "Reload=yes"),
            "the mount unit differs from its files: run systemctl daemon-reload",
        ),
        (
            state(
                "masked",
                "/run/systemd/system/tmp.mount",
                "masked-runtime",
                "",
                "",
            ),
            "the mount unit is masked until the next boot only",
        ),
        (state("loaded", UNIT, "transient", "x.target", ""), unknown),
        (state("loaded", UNIT, "", "x.target", ""), unknown),
        // A service that only a timer starts can require the mount.
        (state("loaded", UNIT, "disabled", "", "x.service"), unknown),
        (
            state("bad-setting", UNIT, "enabled", "x.target", ""),
            unknown,
        ),
        (good.replace("Reload=no", "Reload="), form),
        (format!("{good}LoadState=loaded\n"), form),
        (format!("{good}\n{good}"), form),
        (String::new(), form),
    ] {
        assert_eq!(mounts_at_boot(&text), Err(ParseError(reason)), "{text}");
    }
    for name in [
        "LoadState",
        "FragmentPath",
        "UnitFileState",
        "NeedDaemonReload",
        "WantedBy",
        "RequiredBy",
    ] {
        let text = good.replace(&format!("{name}="), "Other=");
        assert_eq!(mounts_at_boot(&text), Err(ParseError(form)), "{name}");
    }
    let units = fixture("systemd_show", "made.mount-units");
    let got: Vec<_> = units.split("\n\n").map(mounts_at_boot).collect();
    assert_eq!(got, [Ok(true), Ok(true), Ok(false), Ok(false)]);
}

#[test]
fn dev_shm_after_a_boot() {
    for distribution in DISTRIBUTIONS {
        let text = fixture("fstab", &format!("{distribution}.fstab"));
        assert_eq!(
            dev_shm(&text).as_deref(),
            Ok("nosuid,nodev"),
            "{distribution}"
        );
    }
    let made = fixture("fstab", "made.fstab");
    assert_eq!(dev_shm(&made).as_deref(), Ok("defaults,noexec,<blanked>"));
    for (text, want) in [
        ("", "nosuid,nodev"),
        (
            "# tmpfs /dev/shm tmpfs ro 0 0\n #a /dev/shm tmpfs ro\n",
            "nosuid,nodev",
        ),
        (
            "tmpfs /dev/shm2 tmpfs ro 0 0\n/dev/shm /a none bind 0 0\n",
            "nosuid,nodev",
        ),
        (
            "tmpfs\t/dev/shm/\ttmpfs\tdefaults,noexec\t0 0\n",
            "defaults,noexec",
        ),
        ("tmpfs /dev/shm tmpfs noauto,nodev", "noauto,nodev"),
        ("tmpfs /dev/shm tmpfs ,", "defaults"),
        ("tmpfs //dev/./shm tmpfs ro 0 0\n", "ro"),
    ] {
        assert_eq!(dev_shm(text).as_deref(), Ok(want), "{text:?}");
    }
    for (text, reason) in [
        (
            "tmpfs /dev/shm tmpfs nodev\ntmpfs /dev/shm tmpfs nodev\n",
            "/etc/fstab has more than one line for /dev/shm",
        ),
        (
            "tmpfs /dev/shm tmpfs\n",
            "the line of /etc/fstab for /dev/shm has no options",
        ),
        (
            "tmpfs /dev/shm\n",
            "the line of /etc/fstab for /dev/shm has no options",
        ),
    ] {
        assert_eq!(dev_shm(text), Err(ParseError(reason)), "{text:?}");
    }
}

#[test]
fn no_secret_in_any_output() {
    for folder in ["findmnt", "fstab", "systemd_cat"] {
        each_file_has_a_secret(folder);
        for name in fixture_names(folder, "") {
            // Also the files of another parser, and cut ones.
            for text in cuts(&fixture(folder, &name)) {
                for (_, path) in MOUNT_POINTS {
                    value_or_error(Fact::Mount, findmnt::mount(&text, path));
                }
                value_or_error(Fact::MountPersisted, mount_options(&text));
                value_or_error(Fact::MountPersisted, dev_shm(&text));
                assert!(!format!("{:?}", mounts_at_boot(&text)).contains(TOKEN));
            }
        }
    }
}
