//! The readers of `/proc` and of systemd on generated input.
//! CONTRIBUTING.md, "Add a reader", says how to add one and how to run more inputs.

use std::collections::BTreeMap;

use generated_input::proptest::collection::vec;
use generated_input::proptest::prelude::*;
use generated_input::{check, edited};
use lock_lab::inventory::proc::{self, Mapping, Mount, Opened};
use lock_lab::inventory::{calls, commands_outside, list::List};
use lock_lab::transcript::{Ran, commands, without_numbers};

/// The inputs of each property.
const CASES: u32 = 256;

/// The most lines of a built text.
const LINES: usize = 6;

/// Calls a reader with its text, within the limits of time and memory.
fn read<T: PartialEq + std::fmt::Debug>(
    name: &'static str,
    text: &str,
    reader: impl Fn(&str) -> T,
) -> T {
    generated_input::read(name, text, || reader(text))
}

/// A path as the kernel can have it: with blanks, backslashes and marks of other lines.
fn paths() -> impl Strategy<Value = String> {
    "(/[a-z \\\\:=;-]{1,8}){1,3}".prop_map(|p| p.trim_end().to_string())
}

/// The kernel writes these bytes of a mount point as `\` and three octal digits.
fn escaped(path: &str) -> String {
    path.replace('\\', "\\134").replace(' ', "\\040")
}

#[test]
fn each_mount_comes_back() {
    let mount = (
        any::<u32>(),
        paths(),
        "[a-z0-9]{1,6}",
        any::<[bool; 4]>(),
        0_usize..3,
    )
        .prop_map(
            |(id, point, kind, [writable, programs, suid, devices], optional)| {
                let mount = Mount {
                    id: id.into(),
                    point,
                    kind,
                    writable,
                    programs,
                    suid,
                    devices,
                };
                let mark = |is: bool, yes: &str, no: &str| if is { yes } else { no }.to_string();
                let line = format!(
                    "{id} 1 8:1 / {} {}{}{}{}{} - {} /dev/a rw,seclabel",
                    escaped(&mount.point),
                    mark(writable, "rw", "ro"),
                    mark(suid, "", ",nosuid"),
                    mark(devices, "", ",nodev"),
                    mark(programs, ",relatime", ",noexec,relatime"),
                    " shared:3".repeat(optional),
                    mount.kind
                );
                (mount, line)
            },
        );
    check(CASES, vec(mount, 1..=LINES), |built| {
        let (mounts, lines): (Vec<_>, Vec<_>) = built.into_iter().unzip();
        let text = lines.join("\n") + "\n";
        prop_assert_eq!(read("mounts", &text, proc::mounts), Ok(mounts));
        Ok(())
    });
}

#[test]
fn each_mapping_comes_back() {
    let mapping = (
        any::<u32>(),
        1_u64..1 << 20,
        any::<[bool; 2]>(),
        any::<(u8, u8)>(),
        prop_oneof![Just(String::new()), Just("[heap]".to_string()), paths()],
    )
        .prop_map(|(start, pages, [writable, shared], (major, minor), name)| {
            let start = u64::from(start) << 12;
            let mapping = Mapping {
                start,
                end: start + (pages << 12),
                writable,
                shared,
                device: (major.into(), minor.into()),
                name,
            };
            let line = format!(
                "{:08x}-{:08x} r{}-{} 00000000 {major:02x}:{minor:02x} 77 {:>12}{}",
                mapping.start,
                mapping.end,
                if writable { 'w' } else { '-' },
                if shared { 's' } else { 'p' },
                "",
                mapping.name
            );
            (mapping, line)
        });
    check(CASES, vec(mapping, 0..=LINES), |built| {
        let (mappings, lines): (Vec<_>, Vec<_>) = built.into_iter().unzip();
        prop_assert_eq!(read("maps", &lines.join("\n"), proc::maps), Ok(mappings));
        Ok(())
    });
}

#[test]
fn an_open_file_keeps_its_way_and_its_mount() {
    let input = (0_u32..3, 0_u32..1 << 20, any::<Option<u32>>());
    check(CASES, input, |(way, more, mount)| {
        let mut text = format!("pos:\t0\nflags:\t0{:o}\n", more << 2 | way);
        if let Some(mount) = mount {
            text += &format!("mnt_id:\t{mount}\n");
        }
        text += "ino:\t9\n";
        let opened = Opened {
            read: way != 1,
            write: way != 0,
            mount: mount.map(u64::from),
        };
        prop_assert_eq!(read("fdinfo", &text, proc::fdinfo), Ok(opened));
        Ok(())
    });
}

#[test]
fn each_command_of_a_unit_comes_back() {
    let command = (
        "Exec(Start|Stop|Reload)",
        paths(),
        // The arguments can look like the end of the line.
        "[a-z ;={}]{0,12}( ; status=0 \\})?",
        "exited|killed|\\(null\\)",
        0_u8..=255,
    )
        .prop_map(|(setting, program, arguments, code, status)| {
            let line = format!(
                "{setting}={{ path={program} ; argv[]={program} {arguments} ; ignore_errors=no ; \
                 start_time=[n/a] ; stop_time=[n/a] ; pid=7 ; code={code} ; status={status} }}"
            );
            let ran = Ran {
                setting,
                program,
                code,
                status: status.to_string(),
            };
            (ran, line)
        });
    check(CASES, vec(command, 0..=LINES), |built| {
        let (ran, lines): (Vec<_>, Vec<_>) = built.into_iter().unzip();
        prop_assert_eq!(read("commands", &lines.join("\n"), commands), Ok(ran));
        Ok(())
    });
}

#[test]
fn an_edited_text_gives_one_result() {
    let texts = [
        "40 1 0:5 / /a\\040b rw,noexec shared:1 - tmpfs none rw\n",
        "aaaa0000-aaaa1000 rw-s 00001000 08:1f 55     /a b (deleted)\n",
        "pos:\t0\nflags:\t0100001\nmnt_id:\t40\n",
        "ExecStop={ path=/a ; argv[]=/a b ; ignore_errors=no ; code=exited ; status=203 }\n",
        "ExecStop=+/a \\\n b ; \"\\x2b/é\" '\\053' \\; \\U0000002b/d\n",
        "Num RefCount Protocol Flags Type St Inode Path\n0: 2 0 00010000 0001 01 11 @a  b\n",
        "h\n0: 0100007F:0050 00000000:0000 0A 0:0 0:0 0 0 0 9\n",
        "Name:\ta\nState:\tS\nPPid:\t1\nUid:\t1 1 1 1\nGid:\t1 1 1 1\nGroups:\t\nCapPrm:\t0\nCapBnd:\tff\n",
        "@default\n    exit\n@io\n    read\n    @default\n",
        r#"{"every service": {"every role": {"rw": [{"is": "/a.*", "why": "b"}]}}}"#,
    ];
    let texts = texts.map(str::to_string).to_vec();
    check(CASES, edited(texts), |text| {
        let _ = read("mounts", &text, proc::mounts);
        let _ = read("maps", &text, proc::maps);
        let _ = read("fdinfo", &text, proc::fdinfo);
        let _ = read("commands", &text, commands);
        let _ = read("commands outside", &text, commands_outside);
        let _ = read("names", &text, proc::names);
        let _ = read("status", &text, proc::status);
        let _ = read("ports", &text, |t| {
            let tables = BTreeMap::from([("tcp", t.to_string()), ("udp", t.to_string())]);
            (proc::ports(&tables), proc::sockets(&tables))
        });
        let _ = read("groups", &text, |t| {
            calls::groups(t).and_then(|g| calls::expand("SystemCallFilter=@io", &g))
        });
        let _ = read("journal", &text, without_numbers);
        let _ = read("list", &text, |t| List::parse(t).map(|l| l.len()));
        Ok(())
    });
}
