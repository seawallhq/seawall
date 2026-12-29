//! A server in a folder: its files, its programs as stand-ins, and the `helper/` folder of the version.
//! The installer and the commands for `/bin/sh` use the same stand-ins, so their results compare.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, Metadata};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use protocol::sums::sha256_hex;
use setup::look::{Look, Sources};
use setup::parts::{KEY_FILE, PARTS, Unit};
use setup::system::{System, run_within};
use setup::{Stop, by_hand, install};

pub const KEY: &str = "AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea";

/// The folders of a server before the install.
const FOLDERS: [&str; 9] = [
    "/etc/sudoers.d",
    "/etc/systemd/system/sockets.target.wants",
    "/usr/local/sbin",
    "/usr/sbin",
    // A file for each socket that runs.
    "/run/active",
    "/var/lib",
    "/shim",
    "/source",
    "/log",
];

/// The stand-ins of the programs. `@R@` is the folder of the server. A command by hand has it in each path,
/// so they take it out before they write a line.
const PROGRAMS: [(&str, &str); 9] = [
    (
        "/usr/sbin/useradd",
        r#"line="useradd $*"
printf '%s\n' "$line" | sed 's|@R@||g' >>@R@/log/calls
password='!'
while [ $# -gt 1 ]; do
  case $1 in
    --home-dir) home=$(printf '%s' "$2" | sed 's|@R@||'); shift ;;
    --shell) shell=$2; shift ;;
    --password) password=$2; shift ;;
  esac
  shift
done
if grep -q "^$1:" @R@/etc/passwd; then echo "$1 exists" >&2; exit 9; fi
id=$((900 + $(wc -l <@R@/etc/passwd)))
echo "$1:x:$id:" >>@R@/etc/group
echo "$1:$password:20000::::::" >>@R@/etc/shadow
echo "$1:x:$id:$id::$home:$shell" >>@R@/etc/passwd"#,
    ),
    (
        "/usr/sbin/userdel",
        r#"for file in passwd group shadow; do
  sed -i "/^$1:/d" @R@/etc/$file
done"#,
    ),
    ("/usr/sbin/groupdel", r#"sed -i "/^$1:/d" @R@/etc/group"#),
    (
        "/usr/sbin/systemctl",
        r#"units=@R@/etc/systemd/system
start() {
  mkdir -p @R@/run/seawall-target
  name=${1#seawall-}
  : >@R@/run/seawall-target/${name%.socket}.sock
  group=$(sed -n 's/^SocketGroup=//p' $units/$1)
  grep -q "^$group:" @R@/etc/group || { echo "no group $group" >&2; exit 1; }
  : >@R@/run/active/$1
}
if [ "$1" = is-active ]; then
  shift 2
  for unit; do if [ -e @R@/run/active/$unit ]; then exit 0; fi; done
  exit 3
fi
echo "systemctl $*" >>@R@/log/calls
case $1 in
  enable)
    shift
    now=
    if [ "$1" = --now ]; then now=1; shift; fi
    for unit; do
      [ -e $units/$unit ] || { echo "no $unit" >&2; exit 1; }
      ln -sf /etc/systemd/system/$unit $units/sockets.target.wants/$unit
    done
    # A start does nothing for a socket that runs, also when its file is gone.
    for unit; do
      if [ -n "$now" ] && [ ! -e @R@/run/active/$unit ]; then start $unit; fi
    done ;;
  restart) shift; for unit; do start $unit; done ;;
  disable) rm -f $units/sockets.target.wants/$3 @R@/run/active/$3 ;;
  list-timers) if [ -e @R@/timers ]; then . @R@/timers; fi ;;
esac"#,
    ),
    (
        "/usr/sbin/runuser",
        r#"[ "$1 $2 $3 $5 $6" = "-u seawall-read -- ask inspect" ] && [ -x "@R@$4" ] &&
[ ! -e @R@/no-answer ]"#,
    ),
    ("/usr/sbin/sshd", ""),
    ("/usr/sbin/ss", ""),
    ("/usr/sbin/nft", ""),
    // Only root can give a file away, so this one writes the owner down.
    (
        "/shim/install",
        r#"folder=
while getopts do:g:m: option; do
  case $option in
    d) folder=1 ;;
    o) owner=$OPTARG ;;
    g) group=$OPTARG ;;
    m) mode=$OPTARG ;;
  esac
done
shift $((OPTIND - 1))
[ "$owner" = root ] || exit 1
gid=$(sed -n "s/^$group:x:\([0-9]*\):.*/\1/p" @R@/etc/group)
[ -n "$gid" ] || { echo "no group $group" >&2; exit 1; }
if [ -n "$folder" ]; then
  /usr/bin/install -d -m "$mode" "$@" || exit 1
  for path; do echo "$gid $path" >>@R@/log/owners; done
  exit 0
fi
/usr/bin/install -m "$mode" "$@" || exit 1
for target; do :; done
for path; do
  if [ -d "$target" ]; then
    [ "$path" = "$target" ] || echo "$gid $target$(basename "$path")" >>@R@/log/owners
  else
    echo "$gid $target" >>@R@/log/owners
  fi
done"#,
    ),
];

/// What the test sees of a path: its type, mode, owner, group and content.
type Entry = (char, u32, (u32, u32), String);

pub type State = BTreeMap<String, Entry>;

/// Fails with the paths that differ, and what each server has there.
#[track_caller]
pub fn assert_same(found: &State, right: &State, what: &str) {
    let paths: BTreeSet<&String> = found.keys().chain(right.keys()).collect();
    let differ: Vec<_> = paths
        .into_iter()
        .map(|path| (path, found.get(path), right.get(path)))
        .filter(|(_, found, right)| found != right)
        .collect();
    assert!(differ.is_empty(), "{what}: {differ:#?}");
}

/// A server in a folder of its own, which goes with it.
pub struct Fake {
    pub root: PathBuf,
    /// The owners by path, because only root can give a file away. Every other file is of root.
    owners: RefCell<HashMap<PathBuf, (u32, u32)>>,
    /// The number of the action before which the run ends as if somebody killed it.
    pub stop_at: Cell<Option<usize>>,
    pub is_root: Cell<bool>,
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Fake {
    pub fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("setup-{}-{n}", std::process::id()));
        let fake = Self {
            root,
            owners: RefCell::default(),
            stop_at: Cell::new(None),
            is_root: Cell::new(true),
        };
        for folder in FOLDERS {
            fs::create_dir_all(fake.path(folder)).unwrap();
        }
        let root = fake.root.to_str().unwrap();
        for (path, text) in PROGRAMS {
            fake.write(path, &format!("#!/bin/sh\n{}\n", text.replace("@R@", root)));
            fake.mode(path, 0o755);
        }
        fake.write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
        fake.write("/etc/group", "root:x:0:\nadm:x:4:\n");
        fake.write("/etc/shadow", "root:*:20000:0:99999:7:::\n");
        for (name, text) in PARTS.iter().flat_map(|p| p.units).flat_map(Unit::files) {
            fake.write(&format!("/source/{name}"), text);
        }
        let mut sums = String::new();
        for arch in protocol::sums::Arch::ALL {
            let helper = format!("#!/bin/sh\n# the helper for {}\n", arch.name());
            fake.write(&format!("/source/{}", arch.file_name()), &helper);
            sums += &format!("{}  {}\n", sha256_hex(helper.as_bytes()), arch.file_name());
        }
        fake.write("/source/SHA256SUMS", &sums);
        fake.write(
            "/source/web-1.setup",
            &format!("seawall-setup 1\ntarget web-1\nread_key ssh-ed25519 {KEY}\n"),
        );
        fake
    }

    pub fn write(&self, path: &str, text: &str) {
        fs::write(self.path(path), text).unwrap();
    }

    pub fn mode(&self, path: &str, mode: u32) {
        fs::set_permissions(self.path(path), fs::Permissions::from_mode(mode)).unwrap();
    }

    pub fn exists(&self, path: &str) -> bool {
        fs::symlink_metadata(self.path(path)).is_ok()
    }

    pub fn sources(&self) -> Result<Sources, Stop> {
        let folder = self.path("/source");
        Sources::read(&folder.join("web-1.setup"), &folder, std::env::consts::ARCH)
    }

    pub fn install(&self, parts: &[usize]) -> Result<(), Stop> {
        install::install(self, &self.sources()?, parts, &mut |_| {})
    }

    /// Runs commands by hand in `/bin/sh`, in the `helper/` folder, with the paths of this server.
    pub fn shell(&self, commands: &[String]) -> Output {
        let root = self.root.to_str().unwrap();
        let mut script = commands.join("\n");
        for path in ["/etc/", "/usr/local/", "/run/", "/var/lib/"] {
            script = script.replace(path, &format!("{root}{path}"));
        }
        let out = Command::new("/bin/sh")
            .args(["-c", &script])
            .current_dir(self.path("/source"))
            .env("PATH", format!("{root}/shim:{root}/usr/sbin:/usr/bin:/bin"))
            .output()
            .unwrap();
        // The later lines win, as the later commands do.
        let owners = fs::read_to_string(self.path("/log/owners")).unwrap_or_default();
        for line in owners.lines() {
            let (gid, path) = line.split_once(' ').unwrap();
            let owner = (0, gid.parse().unwrap());
            self.owners.borrow_mut().insert(PathBuf::from(path), owner);
        }
        // In place, so the file keeps its owner.
        if let Ok(line) = fs::read_to_string(self.path(KEY_FILE)) {
            self.write(KEY_FILE, &line.replace(root, ""));
        }
        out
    }

    /// Runs the printed commands of a part, which must all work.
    pub fn by_hand(&self, part: usize) {
        let sources = self.sources().unwrap();
        let look = Look::new(self, &sources).unwrap();
        let out = self.shell(&by_hand::install(look.to_do(part), &sources.setup));
        let error = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success() && error.is_empty(), "{error}");
    }

    /// Every path of the server with what the test sees of it, and the lines of the accounts.
    pub fn state(&self) -> State {
        let mut state = BTreeMap::new();
        for folder in ["etc", "usr/local", "run", "var"] {
            self.walk(&self.root.join(folder), &mut state);
        }
        state.remove(install::LOCK_FILE);
        state
    }

    fn walk(&self, path: &Path, state: &mut State) {
        let meta = fs::symlink_metadata(path).unwrap();
        let (kind, content) = if meta.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                self.walk(&entry.unwrap().path(), state);
            }
            ('d', String::new())
        } else if meta.is_symlink() {
            ('l', fs::read_link(path).unwrap().display().to_string())
        } else {
            ('f', fs::read_to_string(path).unwrap())
        };
        let name = path.strip_prefix(&self.root).unwrap();
        let name = format!("/{}", name.display());
        let owner = self.owner(&name, &meta);
        state.insert(name, (kind, meta.mode() & 0o7777, owner, content));
    }

    /// The words of `useradd` and `systemctl`, one line for each call.
    pub fn calls(&self) -> String {
        fs::read_to_string(self.path("/log/calls")).unwrap_or_default()
    }

    fn action(&self) {
        match self.stop_at.get() {
            // No message and no cleanup of an error: only what a kill leaves.
            Some(0) => std::panic::resume_unwind(Box::new("killed")),
            Some(left) => self.stop_at.set(Some(left - 1)),
            None => {}
        }
    }
}

impl System for Fake {
    fn path(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    fn is_root(&self) -> bool {
        self.is_root.get()
    }

    fn own(&self, path: &Path, uid: u32, gid: u32) -> io::Result<()> {
        self.action();
        // The file gets its own name later.
        let name = path.file_name().unwrap().to_str().unwrap();
        let path = path.with_file_name(name.trim_start_matches(install::TEMPORARY));
        self.owners.borrow_mut().insert(path, (uid, gid));
        Ok(())
    }

    fn owner(&self, path: &str, _meta: &Metadata) -> (u32, u32) {
        let owners = self.owners.borrow();
        owners.get(&self.path(path)).copied().unwrap_or((0, 0))
    }

    fn run(&self, program: &str, words: &[&str]) -> Result<String, String> {
        self.action();
        let path = self.program(program).unwrap();
        let out = run_within(&path, words, Duration::from_secs(60));
        self.action();
        out
    }
}
