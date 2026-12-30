//! The program on a server in a folder. The range case `setup` measures the real `useradd` and systemd.

#![cfg(target_os = "linux")]

mod common;

use std::fs::{self, File};
use std::io::{BufReader, Cursor, Read};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use common::{Fake, assert_same};
use protocol::recipe::HELPER_PATH;
use setup::install::{LOCK_FILE, TEMPORARY};
use setup::parts::{KEY_FILE, PARTS, READ_HOME, SSH_DIR, TARGET_DIR};
use setup::system::System;
use setup::{by_hand, look::Look, screen};

const CHECK_SOCKET: &str = "/etc/systemd/system/seawall-check.socket";

/// How many servers a test uses at the same time.
const THREADS: usize = 4;

/// A person who takes the commands must get the server that the text of the program describes.
#[test]
fn same_result() {
    let (program, hand) = (Fake::new(), Fake::new());
    for (at, part) in PARTS.iter().enumerate() {
        new_lock_file(&program);
        program.install(&[at]).unwrap();
        hand.by_hand(at);
        assert_same(&program.state(), &hand.state(), part.name);
        assert_eq!(program.calls(), hand.calls(), "{}", part.name);
        // Each form takes the server of the other one as installed.
        for fake in [&program, &hand] {
            let look = Look::new(fake, &fake.sources().unwrap()).unwrap();
            assert!(look.installed(at), "{}", part.name);
        }
    }
}

/// Input that does something before the person types, such as the commands in another terminal.
struct During<F: FnMut()> {
    act: F,
    text: Cursor<Vec<u8>>,
}

impl<F: FnMut()> Read for During<F> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        (self.act)();
        self.text.read(buffer)
    }
}

#[test]
fn only_install_changes_something() {
    let none: &[usize] = &[];
    // The answers, the questions that they get, and the parts that are there after them.
    for (answers, questions, parts) in [
        ("", 1, none),
        ("\n", 1, none),
        ("y\n", 2, none),
        ("no\n", 1, none),
        ("YES\nno\n", 2, none),
        ("commands\n", 2, none),
        ("yes\nyes\nyes\nyes\n", 4, none),
        ("yes\nyes\nyes\nyes\nyes\n", 4, none),
        ("yes\n\n\n\ninstall\n", 4, &[0]),
        ("yes\nno\ncommands\nyes\nno\ninstall\n", 5, &[0, 2]),
    ] {
        let fake = Fake::new();
        let before = fake.state();
        let shown = ask(&fake, answers, || {});
        assert_eq!(
            shown.matches("Install this part?").count(),
            questions,
            "{answers:?}"
        );
        assert_eq!(fake.state() == before, parts.is_empty(), "{answers:?}");
        let look = Look::new(&fake, &fake.sources().unwrap()).unwrap();
        let there: Vec<usize> = (0..PARTS.len()).filter(|&at| look.installed(at)).collect();
        assert_eq!(there, parts, "{answers:?}");
    }
    // Yes to part 1, commands of part 2. Before the install they cannot work, and the text says so.
    // After it, they do.
    let later = Fake::new();
    let shown = ask(&later, "yes\ncommands\nno\nno\nno\ninstall\n", || {});
    assert_eq!(shown.matches(LATER).count(), 1, "{shown}");
    assert!(!shown.contains("If you ran these commands"), "{shown}");
    later.by_hand(1);
    let both = Fake::new();
    both.install(&[0, 1]).unwrap();
    assert_same(
        &later.state(),
        &both.state(),
        "the commands of part 2 later",
    );
    // A person makes part 1 by hand, before the start or while the program waits for the answer.
    let before = Fake::new();
    before.by_hand(0);
    let shown = ask(&before, "commands\nno\nno\nno\n", || {});
    assert_eq!(shown.matches("Install this part?").count(), 4);
    assert!(!shown.contains(LATER), "{shown}");
    // An earlier run can have ended before its calls, so the screen names them.
    let call = "runuser -u seawall-read -- /usr/local/sbin/seawall-helper ask inspect os_release";
    assert!(shown.contains(call), "{shown}");
    let during = Fake::new();
    let shown = ask(&during, "no\nyes\nno\nno\ninstall\n", || {
        if !during.exists(KEY_FILE) {
            during.by_hand(0);
        }
    });
    assert_eq!(shown.matches("Install this part?").count(), 4);
    assert!(during.exists("/run/seawall-target/files.sock"));
}

/// The first command of a whole part fails when its account is there, and the person then stops. So the
/// commands of a part that is there in part have only the steps that are missing.
#[test]
fn the_commands_finish_a_part() {
    let fake = Fake::new();
    fake.install(&[0, 1]).unwrap();
    let whole = fake.state();
    fs::remove_file(fake.path("/run/active/seawall-read-ssh.socket")).unwrap();
    fs::remove_file(fake.path("/run/seawall-target/files.sock")).unwrap();
    let shown = ask(&fake, "commands\nno\nno\nno\n", || {});
    let commands = shown.split_once("# INSTALL\n").unwrap().1;
    let commands = commands.split_once("# CHECK\n").unwrap().0;
    let out = fake.shell(&["set -e".to_string(), commands.to_string()]);
    assert!(out.status.success(), "{out:?}");
    assert_same(&fake.state(), &whole, "the part is whole");
}

/// What the commands of a part say while the part that they need is not installed.
const LATER: &str = "Do not run these commands yet";

fn ask(fake: &Fake, answers: &str, act: impl FnMut()) -> String {
    let mut output = Vec::new();
    let text = Cursor::new(answers.as_bytes().to_vec());
    let mut input = BufReader::new(During { act, text });
    screen::run(fake, &fake.sources().unwrap(), &mut input, &mut output).unwrap();
    String::from_utf8(output).unwrap()
}

/// A script or an agent with a pipe must not answer in the place of a person.
#[test]
fn without_a_terminal() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_seawall-setup"))
        .arg("web-1.setup")
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    let error = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(1), "{error}");
    let refused = "terminal_required: the standard input is not a terminal";
    assert!(error.contains(refused), "{error}");
}

type Row = (&'static str, fn(&Fake), &'static str, &'static str);

/// What this version did not leave stays as it is. Each row changes a server with part 1 and gives the
/// reason of the refusal and a part of its text.
#[test]
fn the_look_refuses() {
    let rows: [Row; 16] = [
        (
            "a user that is not root",
            |f| f.is_root.set(false),
            "not_root",
            "as root",
        ),
        (
            "a server without nft",
            |f| fs::remove_file(f.path("/usr/sbin/nft")).unwrap(),
            "program_missing",
            "nftables",
        ),
        (
            "an account in another group",
            |f| {
                let group = fs::read_to_string(f.path("/etc/group")).unwrap();
                f.write(
                    "/etc/group",
                    &group.replace("adm:x:4:", "adm:x:4:seawall-read"),
                );
            },
            "account_differs",
            "gpasswd -d seawall-read adm",
        ),
        (
            "an account with another shell",
            |f| {
                let passwd = fs::read_to_string(f.path("/etc/passwd")).unwrap();
                f.write(
                    "/etc/passwd",
                    &passwd.replace("/usr/sbin/nologin", "/bin/sh"),
                );
            },
            "account_differs",
            "login shell",
        ),
        (
            "an account with a password",
            |f| {
                let shadow = fs::read_to_string(f.path("/etc/shadow")).unwrap();
                f.write(
                    "/etc/shadow",
                    &shadow.replace("seawall-read:*", "seawall-read:!"),
                );
            },
            "account_differs",
            "usermod -p '*' seawall-read",
        ),
        (
            "a group without its account",
            |f| {
                let group = fs::read_to_string(f.path("/etc/group")).unwrap();
                f.write("/etc/group", &format!("{group}seawall-files:x:990:\n"));
            },
            "account_differs",
            "groupdel seawall-files",
        ),
        (
            "a link in the place of a file",
            |f| {
                fs::rename(f.path(CHECK_SOCKET), f.path("/etc/moved")).unwrap();
                std::os::unix::fs::symlink(f.path("/etc/moved"), f.path(CHECK_SOCKET)).unwrap();
            },
            "file_differs",
            CHECK_SOCKET,
        ),
        (
            "a helper of another version",
            |f| f.write(HELPER_PATH, "another version"),
            "file_differs",
            UPGRADE,
        ),
        (
            "a helper of another version beside the fixes",
            |f| {
                let passwd = fs::read_to_string(f.path("/etc/passwd")).unwrap();
                let write =
                    "seawall-write:x:980:980::/etc/seawall-target/login/seawall-write:/bin/sh\n";
                f.write("/etc/passwd", &(passwd + write));
                f.write(HELPER_PATH, "another version");
            },
            "file_differs",
            "Replace an earlier helper",
        ),
        (
            "a unit that others can write",
            |f| f.mode(CHECK_SOCKET, 0o666),
            "file_differs",
            CHECK_SOCKET,
        ),
        (
            "another key",
            |f| f.write(KEY_FILE, "ssh-ed25519 AAAA another\n"),
            "file_differs",
            "step 5",
        ),
        (
            "a login folder of another account",
            |f| f.own(&f.path(READ_HOME), 1000, 1000).unwrap(),
            "file_differs",
            READ_HOME,
        ),
        (
            "the permission rule of an earlier version",
            |f| f.write("/etc/sudoers.d/seawall", ""),
            "file_differs",
            "Replace an earlier helper",
        ),
        (
            "a lock file that is a link",
            |f| {
                fs::remove_file(f.path(LOCK_FILE)).unwrap();
                std::os::unix::fs::symlink(f.path("/etc/passwd"), f.path(LOCK_FILE)).unwrap();
            },
            "io_error",
            LOCK_FILE,
        ),
        (
            "a helper that SHA256SUMS does not name",
            |f| {
                let name = format!("/source/seawall-helper-{}", std::env::consts::ARCH);
                f.write(&name, "another build");
            },
            "file_differs",
            "seawall-helper-",
        ),
        (
            "a changed unit file in the folder of the version",
            |f| f.write("/source/seawall-check-root@.service", "[Service]\n"),
            "file_differs",
            "seawall-check-root@.service",
        ),
    ];
    for (name, change, reason, text) in rows {
        let fake = Fake::new();
        fake.install(&[0]).unwrap();
        new_lock_file(&fake);
        change(&fake);
        let before = fake.state();
        let stop = fake.install(&[0, 1]).unwrap_err();
        assert_eq!(stop.reason, reason, "{name}: {stop}");
        assert!(stop.text.contains(text), "{name}: {stop}");
        assert_same(&fake.state(), &before, name);
    }
}

/// The section of the guide for a server that has only parts of this program.
const UPGRADE: &str = "Replace the helper of the setup program";

/// The guide's way to another version must not bring a part that the person declined.
#[test]
fn the_upgrade_keeps_the_choice() {
    let guide = include_str!("../../../helper/install.md");
    let section = guide.split_once(&format!("### {UPGRADE}\n")).unwrap().1;
    let section = section.split("\n## ").next().unwrap();
    let blocks = section.split("```sh\n").skip(1);
    let commands: Vec<String> = blocks
        .map(|block| block.split("```").next().unwrap().to_string())
        .filter(|block| block.contains("install -o root"))
        .collect();

    let fake = Fake::new();
    fake.install(&[0, 1]).unwrap();
    let whole = fake.state();
    fake.write(HELPER_PATH, "another version");
    for unit in PARTS[..2].iter().flat_map(|part| part.units) {
        for (name, _) in unit.files() {
            fake.write(&format!("/etc/systemd/system/{name}"), "another version");
        }
    }
    // A restart that fails leaves no start link, so the program does not call the part installed.
    let group = fs::read_to_string(fake.path("/etc/group")).unwrap();
    fake.write("/etc/group", &group.replace("seawall-read:", "gone:"));
    fake.shell(&commands);
    let link = "/etc/systemd/system/sockets.target.wants/seawall-check.socket";
    assert!(!fake.exists(link));
    fake.write("/etc/group", &group);
    let out = fake.shell(&commands);
    assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
    assert_same(&fake.state(), &whole, "the parts of before");
    for socket in ["check", "files", "read-ssh"] {
        // systemd reads the new units before the sockets start again.
        let calls = format!("systemctl daemon-reload\nsystemctl restart seawall-{socket}.socket\n");
        assert!(fake.calls().contains(&calls), "{}", fake.calls());
    }
}

/// "Installed" must not stand above a part that gives no answer.
#[test]
fn a_failed_read_is_an_error() {
    let fake = Fake::new();
    fake.write("/no-answer", "");
    let stop = fake.install(&[0]).unwrap_err();
    assert_eq!(stop.reason, "call_failed", "{stop}");
    fs::remove_file(fake.path("/no-answer")).unwrap();
    let whole = Fake::new();
    whole.install(&[0]).unwrap();
    assert_same(&fake.state(), &whole.state(), "the part stays");
}

/// A change of a server, and how often its first socket then starts.
type Change<'a> = (&'a dyn Fn(&Fake), usize);

/// A run that ends at any place, as after a kill, leaves a server that the next run brings to the
/// same result.
#[test]
fn a_second_run_goes_on() {
    let whole = Fake::new();
    whole.install(&[0, 1]).unwrap();
    let whole = whole.state();
    let next = AtomicUsize::new(0);
    let stops = || {
        loop {
            let stop = next.fetch_add(1, Ordering::Relaxed);
            let fake = Fake::new();
            fake.stop_at.set(Some(stop));
            let first = catch_unwind(AssertUnwindSafe(|| fake.install(&[0, 1])));
            fake.stop_at.set(None);
            new_lock_file(&fake);
            fake.install(&[0, 1]).unwrap();
            assert_same(&fake.state(), &whole, &format!("stop {stop}"));
            if first.is_ok() {
                break;
            }
        }
    };
    // The runs mostly wait for the disk, so some go at the same time.
    thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(stops);
        }
    });
    // Each account, folder, file and call of systemctl has at least one.
    let stops = next.into_inner();
    assert!(stops > 20 + THREADS, "{stops}");

    // The commands by hand stopped before they filled in the key file, a folder got another mode, or a
    // unit went away: systemd must read the new one, although its link and its socket are still there.
    let service = "/etc/systemd/system/seawall-check@.service";
    let remove = |f: &Fake| fs::remove_file(f.path(service)).unwrap();
    let stopped = |f: &Fake| {
        f.by_hand(1);
        fs::remove_file(f.path("/run/active/seawall-read-ssh.socket")).unwrap();
    };
    // A start does nothing for a socket that runs, so only a restart brings its file back.
    let no_file = |f: &Fake| fs::remove_file(f.path("/run/seawall-target/check.sock")).unwrap();
    let changes: [Change; 5] = [
        (&no_file, 2),
        (&|f| f.write(KEY_FILE, ""), 1),
        (&|f| f.mode(READ_HOME, 0o700), 1),
        (&remove, 2),
        // One socket of two does not run. Its link and its socket file are still there.
        (&stopped, 1),
    ];
    for (change, starts) in changes {
        let fake = Fake::new();
        fake.by_hand(0);
        change(&fake);
        fake.install(&[0, 1]).unwrap();
        assert_same(&fake.state(), &whole, "a change");
        let calls = fake.calls();
        let start = "systemctl daemon-reload\nsystemctl restart seawall-check.socket\n\
                     systemctl enable seawall-check.socket\n";
        assert_eq!(calls.matches(start).count(), starts, "{calls}");
    }

    // The unit of a socket that runs went away, and the run that writes it again ends at any place. Its
    // link and its socket file are still there and it runs, so none of them shows that the restart is
    // still to do.
    let part = Fake::new();
    part.install(&[0]).unwrap();
    let part = part.state();
    let goes_on = |what: &str, first: &dyn Fn(&Fake) -> bool| {
        let fake = Fake::new();
        fake.by_hand(0);
        remove(&fake);
        fake.write("/log/calls", "");
        let ended = first(&fake);
        new_lock_file(&fake);
        // The service is the last file of the step. Without it, each call was before the last write.
        if !fake.exists(service) {
            fake.write("/log/calls", "");
        }
        fake.install(&[0]).unwrap();
        assert_same(&fake.state(), &part, what);
        let calls = fake.calls();
        let after = calls.split_once("systemctl daemon-reload\n");
        let restart = "systemctl restart seawall-check.socket\n";
        assert!(
            after.is_some_and(|(_, after)| after.contains(restart)),
            "{what}: {calls}"
        );
        ended
    };
    for stop in 0.. {
        let killed = |fake: &Fake| {
            fake.stop_at.set(Some(stop));
            let first = catch_unwind(AssertUnwindSafe(|| fake.install(&[0])));
            fake.stop_at.set(None);
            first.is_ok()
        };
        if goes_on(&format!("a new unit, stop {stop}"), &killed) {
            break;
        }
    }
    for count in 0.. {
        // A person who stops after some of the commands.
        let some = |fake: &Fake| {
            let sources = fake.sources().unwrap();
            let look = Look::new(fake, &sources).unwrap();
            let commands = by_hand::install(look.to_do(0), &sources.setup);
            let out = fake.shell(&commands[..count]);
            assert!(out.status.success(), "{out:?}");
            count == commands.len()
        };
        if goes_on(&format!("a new unit, {count} commands"), &some) {
            break;
        }
    }
}

/// A file that no run has locked. A program that another test starts at this moment can hold the lock of
/// the old one for a moment.
fn new_lock_file(fake: &Fake) {
    let _ = fs::remove_file(fake.path(LOCK_FILE));
    fake.write(LOCK_FILE, "");
}

#[test]
fn a_second_run_at_once_is_refused() {
    let fake = Fake::new();
    let before = fake.state();
    let lock = File::create(fake.path(LOCK_FILE)).unwrap();
    lock.try_lock().unwrap();
    let stop = fake.install(&[0]).unwrap_err();
    assert_eq!(stop.reason, "setup_running");
    assert_same(&fake.state(), &before, "refused");
}

/// systemd or `sshd` could read a half file.
#[test]
fn an_interrupted_write_leaves_no_half_file() {
    let fake = Fake::new();
    let write = || setup::install::write_file(&fake, CHECK_SOCKET, b"whole", "root", 0o644);
    fake.stop_at.set(Some(0));
    assert!(catch_unwind(AssertUnwindSafe(write)).is_err());
    fake.stop_at.set(None);
    assert!(!fake.exists(CHECK_SOCKET));
    let left = format!("/etc/systemd/system/{TEMPORARY}seawall-check.socket");
    assert!(fake.exists(&left));
    // An error removes its file.
    fs::remove_file(fake.path(&left)).unwrap();
    fs::create_dir(fake.path(CHECK_SOCKET)).unwrap();
    assert!(write().is_err());
    assert!(!fake.exists(&left));
}

/// The UNDO takes back what the part made and nothing else.
#[test]
fn the_undo_keeps_what_is_not_its_own() {
    let undo = |fake: &Fake, at: usize| fake.shell(&by_hand::undo(&PARTS[at]));

    let fake = Fake::new();
    let empty = fake.state();
    fake.by_hand(0);
    let first = fake.state();
    for (at, part) in PARTS.iter().enumerate().skip(1) {
        fake.by_hand(at);
        // The other way round, the UNDO of part 1 changes nothing.
        let before = fake.state();
        let out = undo(&fake, 0);
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&out.stdout).contains("Nothing was changed"));
        assert_same(&fake.state(), &before, "refused");
        undo(&fake, at);
        assert_same(&fake.state(), &first, part.name);
    }
    fake.write(&format!("{SSH_DIR}/{TEMPORARY}authorized_keys"), "half");
    fake.write(
        &format!("/usr/local/sbin/{TEMPORARY}seawall-helper"),
        "half",
    );
    // The second time finds nothing, and that is no error.
    for _ in 0..2 {
        let out = undo(&fake, 0);
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        assert_same(&fake.state(), &empty, "after the UNDO");
    }

    // What the guide and the fixes made, and whether the helper stays for it.
    let boot_unit = "/etc/systemd/system/seawall-firewall.service";
    let drop_in = "/etc/systemd/system/nftables.service.d/seawall.conf";
    let rows = [
        ("/etc/seawall-target/approvers", "alice", false),
        ("/etc/seawall-target/nftables/port_22.nft", "table", false),
        (
            "/etc/seawall-target/login/seawall-write/.ssh/authorized_keys",
            "key",
            false,
        ),
        (
            "/etc/systemd/system/seawall-fix-ssh.socket",
            "[Socket]",
            true,
        ),
        (boot_unit, "[Unit]", true),
        (drop_in, "[Service]", true),
        ("/var/lib/seawall-pending/ssh/plan-1", "plan", true),
        ("/timers", "echo a timer", true),
        ("/timers", "exit 1", true),
        // systemd lists only the timers whose names the command asks for.
        (
            "/timers",
            "case \"$*\" in *seawall-undo-ssh@*) echo a timer ;; esac",
            true,
        ),
        (
            "/timers",
            "case \"$*\" in *seawall-undo-firewall@*) echo a timer ;; esac",
            true,
        ),
    ];
    let keeps = |(path, text, helper_stays): (&str, &str, bool)| {
        let fake = Fake::new();
        fake.by_hand(0);
        fs::create_dir_all(fake.path(path).parent().unwrap()).unwrap();
        fake.write(path, text);
        let out = undo(&fake, 0);
        let shown = String::from_utf8_lossy(&out.stdout).into_owned();
        assert_eq!(fs::read_to_string(fake.path(path)).unwrap(), text);
        assert_eq!(fake.exists(HELPER_PATH), helper_stays, "{path}: {shown}");
        let folder_stays = path.starts_with(TARGET_DIR);
        assert_eq!(fake.exists(TARGET_DIR), folder_stays, "{path}: {shown}");
        let kept = shown.contains("Kept ");
        assert_eq!(kept, helper_stays || folder_stays, "{path}: {shown}");
        assert!(
            !fake.exists(READ_HOME) && !fake.exists(CHECK_SOCKET),
            "{path}"
        );
    };
    thread::scope(|scope| {
        for rows in rows.chunks(rows.len().div_ceil(THREADS)) {
            scope.spawn(|| rows.iter().copied().for_each(keeps));
        }
    });
}
