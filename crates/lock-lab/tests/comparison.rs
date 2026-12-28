//! The comparison with the reviewed list: a made-up service that has nothing but what the list
//! allows, and one more thing in each row.

use std::collections::{BTreeMap, BTreeSet};

use lock_lab::inventory::judge::{RoleFacts, SETTINGS, UnitFacts, View, judge, unseen};
use lock_lab::inventory::list::List;
use lock_lab::inventory::proc::{Mount, Status};

/// The rights that nginx has at most: `net_bind_service`, `setuid`, `setgid`, `chown`,
/// `dac_override` and `kill`.
const LIMIT: u64 = 1 << 10 | 1 << 7 | 1 << 6 | 1 | 1 << 1 | 1 << 5;

const SYS_ADMIN: u64 = 1 << 21;

fn texts(texts: &[&str]) -> Vec<String> {
    texts.iter().map(|t| (*t).to_string()).collect()
}

fn mount(point: &str, writable: bool, programs: bool) -> Mount {
    Mount {
        id: 1,
        point: point.to_string(),
        kind: "ext4".to_string(),
        writable,
        programs,
        suid: true,
        devices: false,
    }
}

fn unit() -> UnitFacts {
    let list = List::tracked().unwrap();
    let allowed = list.allowed("nginx", "main").unwrap();
    let setting = |entry: &String| {
        let (name, value) = entry.split_once('=').unwrap();
        (
            name.to_string(),
            value.split('|').next().unwrap().to_string(),
        )
    };
    UnitFacts {
        filter: texts(&["read", "write"]),
        settings: allowed.settings.iter().map(setting).collect(),
        outside: texts(&["ExecStartPre=+/usr/bin/touch /run/nginx.pid"]),
    }
}

fn worker() -> RoleFacts {
    RoleFacts {
        role: "worker",
        status: Status {
            name: "nginx".to_string(),
            uids: [33; 4],
            gids: [33; 4],
            limit: LIMIT,
            no_gain: "1".to_string(),
            filter: "2".to_string(),
            ..Status::default()
        },
        accounts: texts(&["www-data"]),
        groups: texts(&["www-data"]),
        root: "/".to_string(),
        mounts: vec![
            mount("/", false, false),
            mount("/tmp", true, false),
            mount("/var/log/nginx", true, false),
            mount("/usr/sbin/nginx", false, true),
        ],
        ports: BTreeSet::from(["tcp 80".to_string()]),
        spaces: texts(&["net", "pid"]),
        signals: BTreeSet::from(["php-fpm8.4(www-data)".to_string()]),
        files: texts(&["/dev/null (open to read)"]),
        handles: texts(&["pipe", "socket tcp"]),
        view: View {
            writable_folders: texts(&["/tmp"]),
            writable_files: texts(&["/var/log/nginx/access.log"]),
            sockets: texts(&["/run/mysqld/mysqld.sock (may connect)"]),
            devices: texts(&["/dev/null"]),
            programs: BTreeMap::from([("/usr/sbin".to_string(), texts(&["nginx"]))]),
            names: BTreeMap::from([("/var/lib".to_string(), Some(texts(&["nginx"])))]),
            ..View::default()
        },
        ..RoleFacts::default()
    }
}

fn verdict(list: &List, unit: &UnitFacts, worker: &RoleFacts) -> Vec<String> {
    let want = BTreeSet::from(["read", "write", "bpf"].map(str::to_string));
    judge(list, "nginx", &want, unit, std::slice::from_ref(worker)).unwrap()
}

#[test]
fn the_tracked_list_is_whole() {
    // An entry that is lost makes a service not clean. One that is added needs a review.
    assert_eq!(List::tracked().unwrap().len(), 215);
}

#[test]
fn one_thing_more_than_the_list_is_named() {
    type Change = fn(&mut RoleFacts);
    let list = List::tracked().unwrap();
    assert_eq!(verdict(&list, &unit(), &worker()), Vec::<String>::new());
    let rows: [(&str, Change); 32] = [
        ("account games", |w| w.accounts.push("games".into())),
        ("group adm", |w| w.groups.push("adm".into())),
        ("right sys_admin", |w| w.status.permitted = SYS_ADMIN),
        ("upper limit sys_admin", |w| w.status.limit |= SYS_ADMIN),
        ("rw mount /run", |w| {
            w.mounts.push(mount("/run", true, false))
        }),
        ("program mount /opt", |w| {
            w.mounts.push(mount("/opt", false, true))
        }),
        ("writable folder /var/log/nginx", |w| {
            // Only the mount is on the list of the worker, and not the right of its account.
            w.view.writable_folders.push("/var/log/nginx".into());
        }),
        ("writable file /etc/a", |w| {
            w.view.writable_files.push("/etc/a".into())
        }),
        ("program /usr/sbin/a", |w| {
            w.view.programs.insert("/usr/sbin".into(), texts(&["a"]));
        }),
        ("socket /run/a.sock (may connect)", |w| {
            w.view.sockets.push("/run/a.sock (may connect)".into());
        }),
        ("pipe /run/a (may write)", |w| {
            w.view.pipes.push("/run/a (may write)".into())
        }),
        ("socket name @a (datagram)", |w| {
            w.names.insert("@a (datagram)".into());
        }),
        ("device /dev/sda", |w| {
            w.view.devices.push("/dev/sda".into())
        }),
        ("open file /a (open to write)", |w| {
            w.files.push("/a (open to write)".into())
        }),
        ("mapped file /a (open to read and write)", |w| {
            w.mapped.push("/a (open to read and write)".into());
        }),
        ("open without a path anon_inode:inotify", |w| {
            w.handles.push("anon_inode:inotify".into());
        }),
        ("may signal a(root)", |w| {
            w.signals.insert("a(root)".into());
        }),
        ("shares with the system mnt", |w| {
            w.spaces.push("mnt".into())
        }),
        ("shares with the system /tmp", |w| {
            w.view.same_folders.push("/tmp".into())
        }),
        ("in view /var/lib/ mysql", |w| {
            w.view
                .names
                .insert("/var/lib".into(), Some(texts(&["mysql"])));
        }),
        // What no entry can allow.
        ("a worker as root", |w| w.status.uids[2] = 0),
        ("no filter or may gain rights", |w| {
            w.status.no_gain = "0".into()
        }),
        ("no filter or may gain rights", |w| {
            w.status.filter = "0".into()
        }),
        ("writable and startable /tmp", |w| {
            w.mounts.push(mount("/tmp", true, true));
            w.mounts.remove(1);
        }),
        ("unknown type /a (type 150000)", |w| {
            w.view.unknown.push("/a (type 150000)".into());
        }),
        ("process in view a", |w| {
            w.processes.insert("a".into());
        }),
        ("kernel folder in view /sys", |w| {
            w.view.kernel_folders.push("/sys".into())
        }),
        ("in view /home", |w| {
            w.view.names.insert("/home".into(), Some(texts(&["a"])));
        }),
        // A pattern matches a whole text only: one starts and one ends like an allowed one.
        ("writable folder /tmp/a", |w| {
            w.view.writable_folders.push("/tmp/a".into())
        }),
        ("writable folder /srv/tmp", |w| {
            w.view.writable_folders.push("/srv/tmp".into())
        }),
        ("open without a path a pipe", |w| {
            w.handles.push("a pipe".into())
        }),
        ("device /dev/nulls", |w| {
            w.view.devices.push("/dev/nulls".into())
        }),
    ];
    for (thing, change) in rows {
        let mut worker = worker();
        change(&mut worker);
        let verdict = verdict(&list, &unit(), &worker);
        let named = |v: &String| v.ends_with(&format!(": {thing}"));
        assert!(verdict.iter().any(named), "{thing}: {verdict:?}");
        // A writable mount where programs start is named for each of the two.
        let known = ["program mount", "writable and startable"];
        let mut others = verdict.iter().filter(|v| !named(v));
        let other = others.find(|v| !known.iter().any(|k| v.contains(k)));
        assert_eq!(other, None, "{thing}");
    }
}

#[test]
fn a_new_port_is_named_only_by_a_list_with_fixed_ports() {
    let mut worker = worker();
    worker.ports.insert("udp 5999".to_string());
    let tracked = List::tracked().unwrap();
    assert!(verdict(&tracked, &unit(), &worker).is_empty());
    let fixed = List::parse(&tracked.with_ports_only(&["tcp 80"])).unwrap();
    let named = verdict(&fixed, &unit(), &worker);
    assert_eq!(named, ["worker nginx(www-data): port udp 5999"]);
}

#[test]
fn a_right_to_connect_counts_and_less_is_clean() {
    let list = List::tracked().unwrap();
    let socket = |right: &str| format!("/run/php/php8.4-fpm.sock ({right})");
    let named = |service: &str, role: &'static str, right: &str| {
        let mut facts = worker();
        facts.role = role;
        facts.view.sockets = vec![socket(right)];
        let verdict = judge(&list, service, &BTreeSet::new(), &unit(), &[facts]).unwrap();
        verdict.iter().any(|v| v.contains(": socket "))
    };
    // The list has "no right to connect" for PostgreSQL and "may connect" for nginx.
    assert!(!named("postgresql", "main", "no right to connect"));
    assert!(named("postgresql", "main", "may connect"));
    assert!(!named("nginx", "worker", "may connect"));
    assert!(!named("nginx", "worker", "no right to connect"));
}

#[test]
fn a_looser_unit_is_named() {
    type Change = fn(&mut UnitFacts);
    let list = List::tracked().unwrap();
    let rows: [(&str, Change); 11] = [
        // Not in the complete list of the lock, and not among the calls to watch.
        ("call getpid", |u| u.filter.push("getpid".into())),
        // In the complete list, and still without a reason.
        ("call to watch without a reason bpf", |u| {
            u.filter.push("bpf:1".into())
        }),
        ("no list of calls", |u| u.filter.clear()),
        ("no list of calls", |u| u.filter = texts(&["~bpf"])),
        ("outside the lock ExecStop=+/bin/a", |u| {
            u.outside.push("ExecStop=+/bin/a".into())
        }),
        ("setting UMask is 0022, the list says 0027", |u| {
            u.settings.insert("UMask".into(), "0022".into());
        }),
        ("setting ProtectClock is empty, the list says yes", |u| {
            u.settings.remove("ProtectClock");
        }),
        ("setting RestrictRealtime is no, the list says yes", |u| {
            u.settings.insert("RestrictRealtime".into(), "no".into());
        }),
        (
            "setting RestrictAddressFamilies is AF_INET AF_PACKET, the list says AF_INET AF_INET6 AF_UNIX",
            |u| {
                u.settings
                    .insert("RestrictAddressFamilies".into(), "AF_INET AF_PACKET".into());
            },
        ),
        (
            "setting RestrictAddressFamilies is ~AF_PACKET, the list says AF_INET AF_INET6 AF_UNIX",
            |u| {
                u.settings
                    .insert("RestrictAddressFamilies".into(), "~AF_PACKET".into());
            },
        ),
        (
            "setting SystemCallArchitectures is empty, the list says native",
            |u| {
                u.settings
                    .insert("SystemCallArchitectures".into(), String::new());
            },
        ),
    ];
    for (thing, change) in rows {
        let mut unit = unit();
        change(&mut unit);
        let verdict = verdict(&list, &unit, &worker());
        assert!(verdict.iter().any(|v| v == thing), "{thing}: {verdict:?}");
    }
    // A stricter mask is clean, and so is a value that newer versions of systemd have.
    let mut stricter = unit();
    stricter.settings.insert("UMask".into(), "0077".into());
    stricter
        .settings
        .insert("ProtectControlGroups".into(), "strict".into());
    assert!(verdict(&list, &stricter, &worker()).is_empty());
}

#[test]
fn a_setting_without_an_entry_is_named() {
    let list = r#"{"every service": {"every role": {}}, "nginx": {"main": {}}}"#;
    let list = List::parse(list).unwrap();
    let verdict = judge(&list, "nginx", &BTreeSet::new(), &unit(), &[]).unwrap();
    let without = verdict
        .iter()
        .filter(|v| v.ends_with("has no entry"))
        .count();
    assert_eq!(without, SETTINGS.len());
}

#[test]
fn a_role_that_nobody_saw_is_named() {
    let list = List::tracked().unwrap();
    let seen = |roles: &[&'static str], root: bool| {
        let facts = |role: &&'static str| RoleFacts { role, ..worker() };
        let roles: Vec<_> = roles.iter().map(facts).collect();
        unseen(&list, "postgresql", &roles, root).unwrap()
    };
    assert!(seen(&["main", "worker", "start"], false).is_empty());
    assert_eq!(
        seen(&["main", "start"], false),
        ["role worker was not seen"]
    );
    assert_eq!(
        seen(&["main", "worker"], false),
        ["role start was not seen"]
    );
    // The main process is root already, so it has all that a start command has.
    assert!(seen(&["main", "worker"], true).is_empty());
}
