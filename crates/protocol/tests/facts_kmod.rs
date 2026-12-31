//! The argument of `kmod`, and its parsers.

use crate::common;

use protocol::facts::Fact;
use protocol::parse::ParseError;
use protocol::parse::modprobe_d::{is_loaded, not_found, state};

use common::{TOKEN, fixture, takes_one_argument};

#[test]
fn arguments() {
    takes_one_argument(Fact::Kmod, "usb-storage", "usb.storage");
}

/// The outputs of `modprobe`, in the forms that it printed on five releases.
#[test]
fn what_modprobe_would_do() {
    const OWN: &str = "insmod /lib/modules/6.8/kernel/t2.ko.zst \n";
    const OTHER: &str = "insmod /lib/modules/6.8/kernel/dep.ko \n";
    let install = |command: &str| format!("install {command} \n");
    for (output, want) in [
        (OWN.to_string(), "loadable"),
        // Its dependency comes first, and a module after it changes nothing.
        (format!("{OTHER}{OWN}"), "loadable"),
        (format!("{OWN}{}", install("/bin/false")), "loadable"),
        (format!("{}{OWN}", install("/bin/false")), "loadable"),
        // Disabled, alone, after its dependencies, and with the options of the module.
        (install("/bin/false"), "disabled"),
        (install("/usr/bin/true"), "disabled"),
        (format!("{OTHER}{}", install("/bin/false")), "disabled"),
        (install("/bin/false a=1 b=x,y:z"), "disabled"),
        // A command that can load the module after all.
        (
            install("/bin/false || /sbin/modprobe --ignore-install t2"),
            "loadable",
        ),
        (install("/bin/true; insmod t2.ko"), "loadable"),
        (install("/bin/false $CMDLINE_OPTS"), "loadable"),
        (install("/bin/false a=(b)"), "loadable"),
        (install("/bin/falsely"), "loadable"),
        (install("/sbin/modprobe --ignore-install t2"), "loadable"),
        (install(""), "loadable"),
        (
            format!("{}{}", install("/bin/false"), install("/bin/echo x")),
            "loadable",
        ),
        // A dependency has a command that loads it, and the module itself is disabled.
        (
            format!(
                "{}{OTHER}{}",
                install("/sbin/modprobe --ignore-install dep"),
                install("/bin/false")
            ),
            "disabled",
        ),
        // `alias t2 off` in a file of `modprobe.d`: another alias still loads the module.
        (String::new(), "loadable"),
        // An alias: of a module, with a disabled module before it, and of a built-in one.
        (OTHER.to_string(), "loadable"),
        (format!("{}{OTHER}", install("/bin/false")), "loadable"),
        ("builtin foo_b\n".to_string(), "absent"),
        // Built in, also after a dependency that is not.
        ("builtin t2\n".to_string(), "absent"),
        (format!("{OTHER}builtin t2\n"), "absent"),
        (format!("builtin foo_b\n{OTHER}"), "loadable"),
    ] {
        assert_eq!(state("t2", &output), Ok(want), "{output:?}");
    }
    for name in ["u-v", "u_v"] {
        for output in [
            "insmod /a/u-v.ko.xz \ninstall /bin/false \n",
            "insmod /a/u_v.ko.gz \ninstall /bin/false \n",
        ] {
            assert_eq!(state(name, output), Ok("loadable"), "{name} {output:?}");
        }
        assert_eq!(state(name, "insmod /a/b.ko \nbuiltin u_v\n"), Ok("absent"));
    }
    for output in [
        "\n",
        "insmod\n",
        "insmod /a/t2\n",
        "insmod /a/.ko\n",
        "remove /bin/false\n",
        "insmod /a/t2.ko \n\ninstall /bin/false\n",
        "options t2 a=1\n",
    ] {
        assert!(state("t2", output).is_err(), "{output:?}");
    }
}

#[test]
fn the_loaded_modules() {
    for distribution in ["debian-13", "ubuntu-24.04"] {
        let text = fixture("modprobe_d", &format!("{distribution}.modules"));
        for (name, want) in [
            ("binfmt_misc", true),
            ("binfmt-misc", true),
            ("binfmt", false),
            ("sctp", false),
        ] {
            assert_eq!(is_loaded(name, &text), Ok(want), "{distribution} {name}");
        }
    }
    assert_eq!(is_loaded("a", ""), Ok(false));
    for text in ["a\n", "a x 0 - Live 0x0\n", "b 1 0 - Live 0x0\n\n", "b 1 0"] {
        let error = ParseError("/proc/modules has an unexpected form");
        assert_eq!(is_loaded("a", text), Err(error), "{text:?}");
    }
}

/// The recorded outputs, and the options of a module, which no value and no error holds.
#[test]
fn the_outputs_of_the_releases() {
    for (file, name, want) in [
        ("debian-13.sctp.modprobe", "sctp", "loadable"),
        ("ubuntu-24.04.sctp.modprobe", "sctp", "loadable"),
        (
            "ubuntu-24.04.usb-storage.modprobe",
            "usb-storage",
            "loadable",
        ),
        ("made.options.modprobe", "wifi", "disabled"),
        ("made.options.modprobe", "cfg80211", "loadable"),
        ("made.builtin.modprobe", "squashfs", "absent"),
    ] {
        let text = fixture("modprobe_d", file);
        assert_eq!(state(name, &text), Ok(want), "{file} {name}");
        let error = state(name, &text.replace("insmod ", "other ")).map_err(|e| e.to_string());
        assert!(!format!("{error:?}").contains(TOKEN), "{file}");
    }
    for distribution in ["debian-13", "ubuntu-24.04"] {
        let text = fixture("modprobe_d", &format!("{distribution}.cramfs.stderr"));
        assert!(not_found(&text), "{distribution}");
    }
    assert!(!not_found(
        "modprobe: ERROR: could not insert 'a': Unknown symbol"
    ));
}
