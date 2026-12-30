//! The reads of `file_meta` and `glob_meta`: the `lstat` of the paths behind a table id. The lines of
//! `sshd_host_keys` come from [`lines_of`] too.

use std::collections::BTreeMap;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use protocol::facts::escape;
use protocol::tables::{Program, path_of, patterns_of};

use super::{Cannot, Host, exit_code, no_known_name, type_word};
use crate::files::aide_database;
use crate::fsops::{Loops, Meta};

/// The names of the owners and groups of one fact read. Each id is looked up once.
struct Names<'a> {
    host: &'a dyn Host,
    users: BTreeMap<u32, String>,
    groups: BTreeMap<u32, String>,
}

impl<'a> Names<'a> {
    fn new(host: &'a dyn Host) -> Self {
        Self {
            host,
            users: BTreeMap::new(),
            groups: BTreeMap::new(),
        }
    }

    /// The fields `<type> <mode> <owner> <group>` of a file.
    fn fields(&mut self, meta: Meta) -> Result<String, Cannot> {
        // A passwd line has 7 fields and a group line has 4.
        let owner = name_of(self.host, &mut self.users, "passwd", 7, meta.uid)?;
        let group = name_of(self.host, &mut self.groups, "group", 4, meta.gid)?;
        let kind = type_word(meta.kind);
        Ok(format!("{kind} {:04o} {owner} {group}", meta.mode))
    }
}

/// The name of an id in the database, as one word, or the number when `getent` reports the id as
/// unknown (exit 2). Any other end of `getent` makes the fact unreadable.
fn name_of(
    host: &dyn Host,
    known: &mut BTreeMap<u32, String>,
    database: &str,
    line_fields: usize,
    id: u32,
) -> Result<String, Cannot> {
    if let Some(name) = known.get(&id) {
        return Ok(name.clone());
    }
    let number = id.to_string();
    let name = match exit_code(host, Program::Getent, &[database, &number]) {
        (Some(0), out) => {
            let fields: Vec<&str> = out.split(':').collect();
            if out.contains('\n')
                || fields.len() != line_fields
                || fields[0].is_empty()
                || fields[2] != number
            {
                return Err(Cannot::new("getent printed an unexpected line"));
            }
            escape(fields[0].as_bytes())
        }
        (Some(2), _) => number,
        _ => return Err(Cannot::new("getent failed")),
    };
    known.insert(id, name.clone());
    Ok(name)
}

const LSTAT_FAILED: &str = "lstat failed";

pub(super) fn file_meta(host: &dyn Host, id: &str) -> Result<String, Cannot> {
    // parse_args checked the id.
    let path = path_of(id, host.family()).ok_or_else(|| no_known_name(id))?;
    let mut path = PathBuf::from(path);
    if id == "aide_db" {
        // The configuration of AIDE can name another file.
        path = aide_database(host)?.unwrap_or(path);
    }
    match host.lstat(&path) {
        Ok(Some(meta)) => Names::new(host).fields(meta),
        Ok(None) => Ok("absent".to_string()),
        Err(_) => Err(Cannot::new(LSTAT_FAILED)),
    }
}

pub(super) fn glob_meta(host: &dyn Host, id: &str) -> Result<String, Cannot> {
    // parse_args checked the id.
    let patterns = patterns_of(id, host.family()).ok_or_else(|| no_known_name(id))?;
    let mut paths = Vec::new();
    for pattern in patterns {
        let matches = host
            .glob_existing(pattern, Loops::Skip)
            .map_err(|_| Cannot::new("a folder or file of the pattern cannot be read"))?;
        paths.extend(matches);
    }
    // A file that went away after its folder was listed is left out.
    lines_of(host, &paths)
}

/// One line `<path> <type> <mode> <owner> <group>` for each path that exists, sorted, or `absent`
/// when none does.
pub(super) fn lines_of(host: &dyn Host, paths: &[PathBuf]) -> Result<String, Cannot> {
    let mut names = Names::new(host);
    // By the printed path, so the lines are sorted and no path comes twice.
    let mut files = BTreeMap::new();
    for path in paths {
        match host.lstat(path) {
            Ok(Some(meta)) => {
                files.insert(escape(path.as_os_str().as_bytes()), names.fields(meta)?);
            }
            Ok(None) => {}
            Err(_) => return Err(Cannot::new(LSTAT_FAILED)),
        }
    }
    if files.is_empty() {
        return Ok("absent".to_string());
    }
    let lines: Vec<String> = files
        .into_iter()
        .map(|(path, fields)| format!("{path} {fields}"))
        .collect();
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use protocol::facts::{FILE_TYPES, Fact};
    use protocol::tables::{GLOB_PATTERNS, PATH_FILES};
    use rustix::fs::FileType;

    use super::*;
    use crate::inspect::testing::*;

    const FILE: FileType = FileType::RegularFile;

    #[test]
    fn file_meta_reads_the_path_of_each_id() {
        for (i, (id, path)) in PATH_FILES.iter().enumerate() {
            let mode = 0o600 + u32::try_from(i).unwrap();
            let fake = Fake::new()
                .meta(path.debian, FILE, mode, 0)
                .named(0, "root");
            assert_eq!(
                fake.read(Fact::FileMeta, Some(id)).unwrap(),
                format!("file {mode:04o} root root"),
                "{id}"
            );
            assert_eq!(
                Fake::new().read(Fact::FileMeta, Some(id)).unwrap(),
                "absent"
            );
        }
    }

    /// The database is the one that `dailyaidecheck` takes from its own configuration.
    #[test]
    fn the_database_of_aide_is_the_one_of_its_configuration() {
        const CONF: &str = "/etc/aide/aide.conf";
        const DEFAULTS: &str = "/etc/default/aide";
        let host = || {
            Fake::new()
                .meta("/var/lib/aide/aide.db", FILE, 0o600, 0)
                .meta("/srv/aide.db", FILE, 0o640, 0)
                .named(0, "root")
        };
        let read = |host: Fake| host.read(Fact::FileMeta, Some("aide_db"));
        let packaged = Ok("file 0600 root root".to_string());
        let other = Ok("file 0640 root root".to_string());
        let absent = Ok("absent".to_string());
        for (text, want) in [
            ("database_in=file:/var/lib/aide/aide.db\n", &packaged),
            ("database_in=file:/srv/aide.db\n", &other),
            ("database_in \t= file:/srv/aide.db:x\n", &other),
            ("database_in=file:/srv/gone.db\n", &absent),
            (
                "database_in=file:/srv/aide.db\ndatabase_in=file:/srv/gone.db",
                &other,
            ),
            // The script does not see these lines, and takes the packaged path.
            (" database_in=file:/srv/aide.db\n", &packaged),
            ("#database_in=file:/srv/aide.db\n", &packaged),
            ("database_in=file:@@{DBDIR}/aide.db\n", &packaged),
            ("database_input=file:/srv/aide.db\n", &packaged),
            ("database_out=file:/srv/aide.db\n", &packaged),
        ] {
            assert_eq!(read(host().file(CONF, text)), *want, "{text:?}");
        }
        // The script reads the file that its settings name.
        let moved = |defaults: &str| {
            host()
                .file(DEFAULTS, defaults)
                .file(CONF, "database_in=file:/srv/gone.db\n")
                .file("/srv/a.conf", "database_in=file:/srv/aide.db\n")
        };
        for (defaults, want) in [
            ("CONFIG=\"/srv/a.conf\"\n", &other),
            ("CONFIG='/srv/a.conf'\n", &other),
            ("CONFIG=/etc/aide/aide.conf\nCONFIG=/srv/a.conf\n", &other),
            ("#CONFIG=/srv/a.conf\nMAILTO=root\n", &absent),
        ] {
            assert_eq!(read(moved(defaults)), *want, "{defaults:?}");
        }
        for defaults in [
            "CONFIG=\"$DIR/a.conf\"\n",
            "CONFIG=a.conf\n",
            "CONFIG=\"/srv/a.conf\n",
            "export CONFIG=/srv/a.conf\n",
        ] {
            assert_eq!(
                read(moved(defaults)),
                Err("the path of the aide configuration is not plain".to_string()),
                "{defaults:?}"
            );
        }
        for path in [CONF, DEFAULTS] {
            assert_eq!(
                read(host().denied(path)),
                Err("a configuration file cannot be read".to_string()),
                "{path}"
            );
        }
    }

    #[test]
    fn glob_meta_reads_the_patterns_of_each_id() {
        for (id, patterns) in GLOB_PATTERNS {
            let mut fake = Fake::new().named(0, "root");
            let mut want = Vec::new();
            for (i, pattern) in patterns.debian.iter().enumerate() {
                // Two digits, because the lines are sorted as text.
                let path = format!("/match-{i:02}");
                fake = fake.matching(pattern, &[&path]).meta(&path, FILE, 0o640, 0);
                want.push(format!("{path} file 0640 root root"));
            }
            assert_eq!(
                fake.read(Fact::GlobMeta, Some(id)).unwrap(),
                want.join("\n"),
                "{id}"
            );
            assert_eq!(
                Fake::new().read(Fact::GlobMeta, Some(id)).unwrap(),
                "absent"
            );
        }
    }

    #[test]
    fn each_type_and_mode_prints_its_word() {
        let kinds = [
            FILE,
            FileType::Directory,
            FileType::Symlink,
            FileType::Fifo,
            FileType::Socket,
            FileType::CharacterDevice,
            FileType::BlockDevice,
            FileType::Unknown,
        ];
        assert_eq!(kinds.map(type_word), FILE_TYPES);
        for kind in kinds {
            for (mode, text) in [(0, "0000"), (0o44, "0044"), (0o6755, "6755")] {
                let fake = Fake::new()
                    .meta("/etc/passwd", kind, mode, 0)
                    .named(0, "root");
                assert_eq!(
                    fake.read(Fact::FileMeta, Some("passwd")).unwrap(),
                    format!("{} {text} root root", type_word(kind))
                );
            }
        }
    }

    #[test]
    fn an_id_without_a_name_prints_as_its_number() {
        let fake = Fake::new()
            .meta("/etc/passwd", FILE, 0o644, 4242)
            .program("getent passwd 4242", 2, "")
            .program("getent group 4242", 2, "");
        assert_eq!(
            fake.read(Fact::FileMeta, Some("passwd")).unwrap(),
            "file 0644 4242 4242"
        );
    }

    #[test]
    fn a_lookup_that_fails_makes_the_fact_unreadable() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n";
        let host = |user: Option<Exit>, group: Option<Exit>| {
            let mut fake = Fake::new()
                .meta("/etc/passwd", FILE, 0o644, 0)
                .meta("/bin", FileType::Symlink, 0o777, 0)
                .matching("/bin", &["/bin"]);
            for (command, exit) in [("getent passwd 0", user), ("getent group 0", group)] {
                if let Some(exit) = exit {
                    fake.programs.insert(command.to_string(), exit);
                }
            }
            fake
        };
        let code = |code: i32, out: &str| Some(Exit::Code(code, out.as_bytes().to_vec()));
        let failed = "getent failed";
        let line = "getent printed an unexpected line";
        let cases = [
            // Missing, killed, and exits other than 0 and 2.
            (None, code(0, "root:x:0:"), failed),
            (Some(Exit::Signal), code(0, "root:x:0:"), failed),
            (code(1, ""), code(0, "root:x:0:"), failed),
            (code(3, passwd), code(0, "root:x:0:"), failed),
            (code(0, passwd), None, failed),
            (code(0, passwd), Some(Exit::Signal), failed),
            // A line of another form: empty, cut, without a name, of another id, or two lines.
            (code(0, ""), code(0, "root:x:0:"), line),
            (code(0, "root:x:0"), code(0, "root:x:0:"), line),
            (
                code(0, ":x:0:0:root:/root:/bin/sh"),
                code(0, "root:x:0:"),
                line,
            ),
            (
                code(0, "adm:x:3:0:adm:/root:/bin/sh"),
                code(0, "root:x:0:"),
                line,
            ),
            (code(0, &passwd.repeat(2)), code(0, "root:x:0:"), line),
            (code(0, passwd), code(0, "root:x:0"), line),
            (code(0, passwd), code(0, "root:x:1:"), line),
            (code(0, passwd), code(0, "root:x:0:\nadm:x:0:"), line),
        ];
        for (i, (user, group, want)) in cases.into_iter().enumerate() {
            let fake = host(user, group);
            for (fact, id) in [(Fact::FileMeta, "passwd"), (Fact::GlobMeta, "bin_dirs")] {
                assert_eq!(fake.read(fact, Some(id)).unwrap_err(), want, "case {i}");
            }
        }
        let good = host(code(0, passwd), code(0, "root:x:0:\n"));
        assert_eq!(
            good.read(Fact::FileMeta, Some("passwd")).unwrap(),
            "file 0644 root root"
        );
    }

    #[test]
    fn each_id_is_looked_up_once() {
        let fake = Fake::new()
            .matching("/etc/sudoers.d/*", &["/a", "/b", "/c"])
            .meta("/a", FILE, 0o440, 0)
            .meta("/b", FILE, 0o440, 7)
            .meta("/c", FILE, 0o440, 0)
            .named(0, "root")
            .program("getent passwd 7", 2, "")
            .program("getent group 7", 0, "lp:x:7:\n");
        assert_eq!(
            fake.read(Fact::GlobMeta, Some("sudoers_d")).unwrap(),
            "/a file 0440 root root\n/b file 0440 7 lp\n/c file 0440 root root"
        );
        assert_eq!(
            *fake.ran.borrow(),
            [
                "getent passwd 0",
                "getent group 0",
                "getent passwd 7",
                "getent group 7"
            ]
        );
    }

    #[test]
    fn a_path_that_cannot_be_read_is_never_absent() {
        let file = Fake::new().unreadable("/etc/shadow");
        assert_eq!(
            file.read(Fact::FileMeta, Some("shadow")).unwrap_err(),
            "lstat failed"
        );
        let listed = Fake::new()
            .matching("/etc/sudoers.d/*", &["/etc/sudoers.d/x"])
            .unreadable("/etc/sudoers.d/x");
        assert_eq!(
            listed.read(Fact::GlobMeta, Some("sudoers_d")).unwrap_err(),
            "lstat failed"
        );
        // The second pattern fails after the first one matched.
        let mut closed = Fake::new()
            .matching("/etc/ssl/private", &["/etc/ssl/private"])
            .meta("/etc/ssl/private", FileType::Directory, 0o700, 0)
            .named(0, "root");
        closed.closed.insert("/etc/ssl/private/*".to_string());
        assert_eq!(
            closed
                .read(Fact::GlobMeta, Some("ssl_private"))
                .unwrap_err(),
            "a folder or file of the pattern cannot be read"
        );
    }

    #[test]
    fn a_match_that_went_away_is_left_out() {
        let fake = Fake::new()
            .matching("/etc/sudoers.d/*", &["/gone", "/here"])
            .meta("/here", FILE, 0o440, 0)
            .named(0, "root");
        assert_eq!(
            fake.read(Fact::GlobMeta, Some("sudoers_d")).unwrap(),
            "/here file 0440 root root"
        );
        let all = Fake::new().matching("/etc/sudoers.d/*", &["/gone"]);
        assert_eq!(
            all.read(Fact::GlobMeta, Some("sudoers_d")).unwrap(),
            "absent"
        );
    }

    /// No file name forges a field or a line, and no two paths print alike.
    #[test]
    fn a_name_with_other_bytes_is_escaped() {
        use std::ffi::OsStr;
        let names: [(&[u8], &str); 7] = [
            (b"/d/a b", "/d/a\\040b"),
            (b"/d/a\\040b", "/d/a\\134040b"),
            (
                b"/d/x\n/etc/y file 0644 root root",
                "/d/x\\012/etc/y\\040file\\0400644\\040root\\040root",
            ),
            (b"/d/\xff", "/d/\\377"),
            (b"/d/\xfe", "/d/\\376"),
            ("/d/\u{e9}".as_bytes(), "/d/\\303\\251"),
            (b"/d/\x7f\t~!", "/d/\\177\\011~!"),
        ];
        let mut fake = Fake::new().program("getent passwd 5", 0, "a b\\c:x:5:5::/:/bin/sh\n");
        fake = fake.program("getent group 5", 0, "caf\u{e9}:x:5:\n");
        let mut paths = Vec::new();
        let mut want = Vec::new();
        for (raw, printed) in names {
            let path = PathBuf::from(OsStr::from_bytes(raw));
            fake = fake.meta(&path, FILE, 0o600, 5);
            paths.push(path);
            want.push(format!("{printed} file 0600 a\\040b\\134c caf\\303\\251"));
        }
        fake.matches.insert("/etc/sudoers.d/*".to_string(), paths);
        want.sort();
        assert_eq!(
            fake.read(Fact::GlobMeta, Some("sudoers_d")).unwrap(),
            want.join("\n")
        );
    }

    #[test]
    fn the_lines_of_all_patterns_are_sorted_with_no_path_twice() {
        let fake = Fake::new()
            .matching("/etc/audit/*", &["/m", "/z"])
            .matching("/etc/audit/rules.d/*", &["/a", "/m"])
            .meta("/a", FILE, 0o600, 0)
            .meta("/m", FILE, 0o600, 0)
            .meta("/z", FILE, 0o600, 0)
            .named(0, "root");
        assert_eq!(
            fake.read(Fact::GlobMeta, Some("audit_conf")).unwrap(),
            "/a file 0600 root root\n/m file 0600 root root\n/z file 0600 root root"
        );
    }

    /// A host whose `audit_logs` prints `lines` lines of 64 bytes, the line feed included.
    fn many_files(lines: usize) -> Fake {
        let paths: Vec<PathBuf> = (0..lines)
            .map(|i| PathBuf::from(format!("/{i:042}")))
            .collect();
        let mut fake = Fake::new().named(0, "root");
        for path in &paths {
            fake = fake.meta(path, FILE, 0o600, 0);
        }
        fake.matches.insert("/var/log/audit/*".to_string(), paths);
        fake
    }

    #[test]
    fn a_glob_meta_value_over_its_limit_is_unreadable() {
        // 4096 lines of 64 bytes are 256 KiB with the last line feed.
        let fits = many_files(4096);
        let value = fits.read(Fact::GlobMeta, Some("audit_logs")).unwrap();
        assert_eq!(value.len() + 1, 262_144);
        let over = many_files(4097);
        let reason = "the value has an unexpected form";
        assert_eq!(
            over.read(Fact::GlobMeta, Some("audit_logs")).unwrap_err(),
            reason
        );
        // In a batch, the next entry still reads.
        let out = run_batch(
            &over,
            &[
                entry(Fact::GlobMeta, Some("audit_logs")),
                entry(Fact::FileMeta, Some("passwd")),
            ],
            clock(usize::MAX, Duration::ZERO),
        );
        let line = format!("seawall-helper: cannot read glob_meta: {reason}");
        assert_eq!(
            out,
            format!(
                "#seawall 1 1 {}\n{line}\n#seawall 2 0 6\nabsent\n",
                line.len()
            )
        );
    }
}
