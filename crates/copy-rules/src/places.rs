//! The closed lists: places that never leave, secret stores, databases, settings and kinds of files.
//!
//! Every function here looks at a path only, never at a file.

use crate::path::CleanPath;

/// What the ending or the name of a file says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileKind {
    Code,
    Settings,
    /// A unit of systemd: settings in a known place, and nothing that a program folder lets out.
    Unit,
    Data,
    Compiled,
    Unknown,
}

/// One entry of the table of settings. Class B and the word "judged" both read this table.
enum Setting {
    /// A file, or a folder with all below it.
    Place(&'static str),
    /// An ending of a file, wherever it lies.
    Ending(&'static str),
    /// An ending of a unit of systemd.
    UnitEnding(&'static str),
    /// A whole file name.
    Name(&'static str),
}

use Setting::{Ending, Name, Place, UnitEnding};

const SETTINGS: [Setting; 69] = [
    // nginx, Apache, SSH, PostgreSQL, MariaDB, Postfix and PHP.
    Place("/etc/nginx"),
    Place("/etc/apache2"),
    Place("/etc/ssh"),
    Place("/etc/postgresql"),
    Place("/etc/postgresql-common"),
    Place("/etc/mysql"),
    Place("/etc/postfix"),
    Place("/etc/aliases"),
    Place("/etc/mailname"),
    Place("/etc/php"),
    // Certificates of certbot: the links in `live` and the settings of the renewal.
    Place("/etc/letsencrypt/live"),
    Place("/etc/letsencrypt/renewal"),
    // systemd, cron and sudo.
    Place("/etc/systemd"),
    Place("/etc/default"),
    Place("/etc/environment"),
    Place("/etc/tmpfiles.d"),
    Place("/etc/crontab"),
    Place("/etc/cron.d"),
    Place("/etc/cron.hourly"),
    Place("/etc/cron.daily"),
    Place("/etc/cron.weekly"),
    Place("/etc/cron.monthly"),
    Place("/etc/sudoers"),
    Place("/etc/sudoers.d"),
    Place("/etc/sudo.conf"),
    // Firewall, network and sysctl.
    Place("/etc/nftables.conf"),
    Place("/etc/nftables.d"),
    Place("/etc/ufw"),
    Place("/etc/iptables"),
    Place("/etc/hosts"),
    Place("/etc/hosts.allow"),
    Place("/etc/hosts.deny"),
    Place("/etc/host.conf"),
    Place("/etc/hostname"),
    Place("/etc/resolv.conf"),
    Place("/etc/nsswitch.conf"),
    Place("/etc/gai.conf"),
    Place("/etc/network"),
    Place("/etc/netplan"),
    Place("/etc/sysctl.conf"),
    Place("/etc/sysctl.d"),
    Place("/etc/modules"),
    Place("/etc/modules-load.d"),
    Place("/etc/modprobe.d"),
    // The kinds. `.env` has variants, which `is_env` knows.
    Ending("ini"),
    Ending("toml"),
    Ending("yaml"),
    Ending("yml"),
    Ending("conf"),
    Ending("cnf"),
    Ending("cf"),
    Ending("cfg"),
    Ending("properties"),
    Ending("nft"),
    Name(".htaccess"),
    UnitEnding("service"),
    UnitEnding("socket"),
    UnitEnding("timer"),
    UnitEnding("path"),
    UnitEnding("mount"),
    UnitEnding("automount"),
    UnitEnding("swap"),
    UnitEnding("slice"),
    UnitEnding("scope"),
    UnitEnding("target"),
    UnitEnding("network"),
    UnitEnding("netdev"),
    UnitEnding("link"),
    UnitEnding("nspawn"),
];

/// Settings files with no place for a secret, although they lie below `/etc`.
const WITHOUT_SECRET: [&str; 5] = [
    "/etc/nginx/koi-utf",
    "/etc/nginx/koi-win",
    "/etc/nginx/mime.types",
    "/etc/nginx/win-utf",
    "/etc/ssh/moduli",
];

/// Names of files that say settings or logins, although their kind is code or data.
const SETTINGS_NAMES: [&str; 26] = [
    "appsettings.json",
    "auth.json",
    "config.inc.php",
    "config.js",
    "config.json",
    "config.php",
    "config.py",
    "config.rb",
    "configuration.php",
    "credentials",
    "credentials.json",
    "database.php",
    "local.php",
    "local_settings.py",
    "localsettings.php",
    "login.json",
    "login.php",
    "parameters.php",
    "secrets.json",
    "secrets.php",
    "secrets.py",
    "settings.inc.php",
    "settings.json",
    "settings.php",
    "settings.py",
    "wp-config.php",
];

/// The start of names that say settings, such as `settings.local.php`.
const SETTINGS_STARTS: [&str; 2] = ["config.", "settings."];

/// Endings of data that can also be settings. They count only for the word of a package file.
const SETTINGS_DATA: [&str; 2] = ["json", "xml"];

/// Last endings of a file that is made to be copied, such as `app.conf.default`.
const SAMPLES: [&str; 8] = [
    "default", "dist", "example", "in", "local", "sample", "template", "tmpl",
];

const CODE: [&str; 71] = [
    "awk", "bash", "blade", "c", "cc", "cjs", "clj", "coffee", "cpp", "cs", "css", "dart", "eex",
    "ejs", "erb", "erl", "ex", "exs", "go", "gql", "graphql", "groovy", "h", "haml", "hbs", "hpp",
    "hrl", "htm", "html", "inc", "j2", "java", "jinja", "jinja2", "jl", "js", "jsx", "kt", "kts",
    "less", "liquid", "lua", "mjs", "mustache", "php", "phtml", "pl", "pm", "proto", "psgi", "pug",
    "py", "pyi", "r", "rb", "rs", "sass", "scala", "scss", "sh", "slim", "svelte", "swift", "tcl",
    "tpl", "ts", "tsx", "twig", "vue", "wsgi", "xsl",
];

const DATA: [&str; 63] = [
    "7z", "avi", "bak", "bmp", "bz2", "csv", "dat", "db", "doc", "docx", "dump", "eml", "eot",
    "frm", "gif", "gz", "ibd", "ico", "ics", "jpeg", "jpg", "json", "jsonl", "log", "mbox", "md",
    "mov", "mp3", "mp4", "myd", "myi", "ndjson", "odp", "ods", "odt", "ogg", "old", "otf",
    "parquet", "pdf", "png", "ppt", "pptx", "rar", "rdb", "sql", "sqlite", "sqlite3", "svg", "tar",
    "tgz", "tif", "tiff", "tsv", "ttf", "txt", "vcf", "wav", "webm", "webp", "xls", "xlsx", "xml",
];

const COMPILED: [&str; 20] = [
    "a", "bin", "class", "dll", "dylib", "ear", "elc", "exe", "jar", "ko", "mo", "node", "o",
    "pyc", "pyd", "pyo", "rlib", "so", "war", "wasm",
];

/// The endings that make a file a secret store by its name. `.pgpass` alone counts too.
const SECRET_ENDINGS: [&str; 26] = [
    "bks", "der", "gpg", "htdigest", "htpasswd", "jceks", "jks", "kdb", "kdbx", "key", "keystore",
    "keytab", "netrc", "npmrc", "p12", "p8", "pfx", "pgp", "pgpass", "pk8", "pkcs12", "pkcs8",
    "ppk", "private", "pvk", "pypirc",
];

/// More endings that no line `also` can open. The text of such a file says whether it is a key.
const SECRET_KINDS: [&str; 2] = ["asc", "pem"];

/// Whole names. A file that holds only a key of WireGuard has no mark in its text, so only its name
/// tells.
const SECRET_NAMES: [&str; 4] = [
    ".git-credentials",
    ".my.cnf",
    "credential.secret",
    "privatekey",
];

/// Token files that count only in their folder.
const SECRET_PAIRS: [(&str, &str); 3] = [
    (".aws", "credentials"),
    (".docker", "config.json"),
    (".kube", "config"),
];

/// The kinds of SSH keys, after `id_`.
const SSH_KEYS: [&str; 5] = ["rsa", "dsa", "ecdsa", "ed25519", "xmss"];

/// Places that never leave. The walk does not enter the folders.
const NEVER: [&str; 11] = [
    "/dev",
    "/proc",
    "/run",
    "/swap",
    "/swap.img",
    "/swapfile",
    "/sys",
    "/tmp",
    "/var/crash",
    "/var/lib/apport",
    "/var/lib/systemd/coredump",
];

/// The folders that hold the settings, the approvers and the state of Seawall, in folders whose
/// name starts with `seawall`.
const SEAWALL_IN: [&str; 2] = ["/etc", "/var/lib"];

/// The folders with the hash files, and how the names of these files start.
const HASH_FOLDERS: [&str; 3] = ["/etc", "/etc/security", "/var/backups"];
const HASH_FILES: [&str; 4] = ["gshadow", "nopasswd", "opasswd", "shadow"];

const SECRET_PLACES: [&str; 6] = [
    "/etc/letsencrypt/accounts",
    "/etc/letsencrypt/archive",
    "/etc/letsencrypt/keys",
    "/etc/ssl/private",
    "/root/.ssh",
    "/var/lib/systemd/credential.secret",
];

const DATABASES: [&str; 7] = [
    "/var/lib/mongodb",
    "/var/lib/mysql",
    "/var/lib/mysql-files",
    "/var/lib/mysql-keyring",
    "/var/lib/postgresql",
    "/var/lib/redis",
    "/var/lib/mariadb",
];

/// The files that only a raw database folder holds.
pub(crate) const DATABASE_MARKS: [&str; 3] = ["PG_VERSION", "aria_log_control", "ibdata1"];

const DATA_PLACES: [&str; 14] = [
    HOME,
    "/backup",
    "/backups",
    "/media",
    "/mnt",
    "/root",
    "/var/backups",
    "/var/cache",
    "/var/lib/containerd",
    "/var/lib/containers",
    "/var/lib/docker",
    "/var/log",
    "/var/mail",
    "/var/spool",
];

pub(crate) const HOME: &str = "/home";

/// Folders for uploads, caches, sessions, logs and versions of known frameworks, as parts of a path
/// that follow each other.
const FRAMEWORK_DATA: [&[&str]; 20] = [
    &[".git"],
    &[".hg"],
    &[".svn"],
    &["__pycache__"],
    &["uploads"],
    // WordPress, Laravel and Symfony.
    &["wp-content", "cache"],
    &["wp-content", "upgrade"],
    &["bootstrap", "cache"],
    &["storage", "app"],
    &["storage", "framework"],
    &["storage", "logs"],
    &["var", "cache"],
    &["var", "log"],
    &["var", "sessions"],
    // Drupal, Joomla, Magento and Rails.
    &["sites", "default", "files"],
    &["administrator", "cache"],
    &["administrator", "logs"],
    &["pub", "media"],
    &["tmp", "cache"],
    &["tmp", "sessions"],
];

/// The ending of a file name in lower case. A name such as `.profile` has none.
fn ending(name: &str) -> Option<String> {
    let (stem, ending) = name.rsplit_once('.')?;
    (!stem.is_empty() && !ending.is_empty()).then(|| ending.to_ascii_lowercase())
}

/// `.env` and its variants, such as `.env.local` and `web.env`.
fn is_env(name: &str) -> bool {
    name == ".env" || name.starts_with(".env.") || name.ends_with(".env")
}

/// The kind of a file by its name.
pub(crate) fn file_kind(path: &CleanPath) -> FileKind {
    kind_of(&path.name().to_ascii_lowercase())
}

/// The kind of a file name in lower case.
fn kind_of(name: &str) -> FileKind {
    if is_env(name) {
        return FileKind::Settings;
    }
    let ending = ending(name);
    let is = |kind: &&str| ending.as_deref() == Some(kind);
    for setting in &SETTINGS {
        match setting {
            Ending(kind) if is(kind) => return FileKind::Settings,
            UnitEnding(kind) if is(kind) => return FileKind::Unit,
            Name(whole) if name == *whole => return FileKind::Settings,
            _ => {}
        }
    }
    if CODE.iter().any(&is) {
        FileKind::Code
    } else if DATA.iter().any(&is) {
        FileKind::Data
    } else if COMPILED.iter().any(&is) || is_library(name) {
        FileKind::Compiled
    } else {
        FileKind::Unknown
    }
}

/// A shared library with its version, such as `libx.so.1`.
fn is_library(name: &str) -> bool {
    name.contains(".so.")
}

/// Whether the file has this kind, such as `.csv`.
pub(crate) fn has_kind(path: &CleanPath, kind: &str) -> bool {
    ending(path.name()).is_some_and(|ending| kind.strip_prefix('.') == Some(ending.as_str()))
}

/// Why no line `also` can name this kind.
pub(crate) fn kind_refusal(kind: &str) -> Option<&'static str> {
    let word = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    let Some(ending) = kind
        .strip_prefix('.')
        .filter(|ending| !ending.is_empty() && ending.bytes().all(word))
    else {
        return Some("a kind is a dot and then lower-case letters or digits");
    };
    if SECRET_ENDINGS.contains(&ending) || SECRET_KINDS.contains(&ending) {
        return Some("this kind is a secret");
    }
    COMPILED
        .contains(&ending)
        .then_some("a compiled file needs a line of its own in files")
}

/// The ending of a file as a look shows it, from the closed lists.
pub(crate) fn shown_ending(path: &CleanPath) -> &'static str {
    let name = path.name().to_ascii_lowercase();
    if is_env(&name) {
        return ".env";
    }
    let Some(ending) = ending(&name) else {
        return "other";
    };
    let settings = SETTINGS.iter().filter_map(|setting| match setting {
        Ending(kind) | UnitEnding(kind) => Some(kind),
        Place(_) | Name(_) => None,
    });
    let known = settings.chain(&CODE).chain(&DATA).chain(&COMPILED);
    known
        .copied()
        .find(|kind| *kind == ending)
        .unwrap_or("other")
}

/// Whether the path lies in a known place of settings.
pub(crate) fn settings_place(path: &CleanPath) -> bool {
    SETTINGS
        .iter()
        .any(|setting| matches!(setting, Place(place) if path.within(place)))
}

/// Whether the path has a settings place or a settings kind.
pub(crate) fn is_settings(path: &CleanPath) -> bool {
    settings_place(path) || settings_kind(&path.name().to_ascii_lowercase())
}

fn settings_kind(name: &str) -> bool {
    matches!(kind_of(name), FileKind::Settings | FileKind::Unit)
}

/// Whether a package file has a place for a secret, by its path alone.
pub(crate) fn may_hold_secret(path: &CleanPath, conffile: bool) -> bool {
    if WITHOUT_SECRET.contains(&path.as_str()) {
        return false;
    }
    let name = path.name().to_ascii_lowercase();
    let ending = ending(&name);
    let is = |list: &[&str]| ending.as_deref().is_some_and(|e| list.contains(&e));
    let stem = name.rsplit_once('.').map_or("", |(stem, _)| stem);
    conffile
        || path.within("/etc")
        || is_settings(path)
        || SETTINGS_NAMES.contains(&name.as_str())
        || SETTINGS_STARTS.iter().any(|start| name.starts_with(start))
        || is(&SETTINGS_DATA)
        || (is(&SAMPLES) && settings_kind(stem))
        || secret_place(path)
        || secret_name(path)
}

/// Whether nothing at this path ever leaves.
pub(crate) fn never(path: &CleanPath) -> bool {
    let seawall = |folder: &&str| {
        path.upwards().any(|above| {
            above.name().starts_with("seawall")
                && above.parent().is_some_and(|p| p.as_str() == *folder)
        })
    };
    NEVER.iter().any(|place| path.within(place)) || SEAWALL_IN.iter().any(seawall)
}

/// The name that the kernel gives a core dump: `core`, or `core` with a number.
pub(crate) fn core_dump(path: &CleanPath) -> bool {
    path.name().strip_prefix("core").is_some_and(|rest| {
        let number = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
        rest.is_empty() || rest.strip_prefix('.').is_some_and(number)
    })
}

/// Whether the path is, or lies in, a secret store with a fixed place.
pub(crate) fn secret_place(path: &CleanPath) -> bool {
    let hash_file = path.upwards().any(|above| {
        HASH_FILES.iter().any(|hash| above.name().starts_with(hash))
            && above
                .parent()
                .is_some_and(|p| HASH_FOLDERS.contains(&p.as_str()))
    });
    let host_key = path
        .as_str()
        .strip_prefix("/etc/ssh/")
        .is_some_and(|name| name.starts_with("ssh_host_"));
    hash_file
        || host_key
        || SECRET_PLACES.iter().any(|place| path.within(place))
        || path.parts().any(|part| part == ".ssh")
}

/// Whether the name says that the file holds password hashes: `htpasswd` or `htdigest` between
/// dots, also in a backup such as `.htpasswd.bak`, or a hash file of a system below another folder,
/// such as `/srv/chroot/etc/shadow`.
fn hash_name(path: &CleanPath, name: &str) -> bool {
    let web = name
        .split('.')
        .any(|part| matches!(part.trim_end_matches(['-', '~']), "htdigest" | "htpasswd"));
    let folder = path.parent();
    let folder = folder.as_ref().map_or("", CleanPath::as_str);
    let system = HASH_FOLDERS.iter().any(|end| folder.ends_with(end))
        && HASH_FILES.iter().any(|hash| {
            name.strip_prefix(hash)
                .is_some_and(|tail| !tail.starts_with(|c: char| c.is_ascii_alphabetic()))
        });
    (web && kind_of(name) != FileKind::Code) || system
}

/// Whether the name of a file says that the whole file is a secret.
pub(crate) fn secret_name(path: &CleanPath) -> bool {
    let name = path.name().to_ascii_lowercase();
    let key = name.strip_prefix("id_").is_some_and(|rest| {
        SSH_KEYS.iter().any(|kind| {
            rest.strip_prefix(kind)
                .is_some_and(|tail| !tail.starts_with(|c: char| c.is_ascii_alphabetic()))
        })
    });
    let host_key = name.starts_with("dropbear_") && name.ends_with("_host_key");
    let wireguard = name.ends_with("-privatekey");
    // `.key` alone is a name without an ending.
    let ends = SECRET_ENDINGS.iter().any(|ending| {
        name.strip_suffix(ending)
            .is_some_and(|stem| stem.ends_with('.'))
    });
    let folder = path.parent();
    let folder = folder.as_ref().map_or("", CleanPath::name);
    key || host_key
        || wireguard
        || ends
        || hash_name(path, &name)
        || SECRET_NAMES.contains(&name.as_str())
        || SECRET_PAIRS.contains(&(folder, name.as_str()))
}

/// Whether the path is, or lies in, a raw database folder with a fixed place.
pub(crate) fn database(path: &CleanPath) -> bool {
    DATABASES.iter().any(|place| path.within(place))
}

pub(crate) fn data_place(path: &CleanPath) -> bool {
    DATA_PLACES.iter().any(|place| path.within(place))
}

/// The folder of a framework for uploads, caches, sessions or logs that holds the path. Only the
/// parts of the path below the folder `top` count.
pub(crate) fn framework_folder(path: &CleanPath, top: &CleanPath) -> Option<CleanPath> {
    let mut above: Vec<CleanPath> = path.upwards().filter(|a| a.within(top.as_str())).collect();
    above.reverse();
    above.into_iter().find(|folder| {
        let parts: Vec<&str> = folder.parts().skip(top.parts().count()).collect();
        FRAMEWORK_DATA.iter().any(|end| parts.ends_with(end))
    })
}

/// The top of the place whose files a look counts together: a data place or a database.
pub(crate) fn counted_at(path: &CleanPath) -> Option<CleanPath> {
    path.upwards()
        .find(|above| DATA_PLACES.contains(&above.as_str()) || DATABASES.contains(&above.as_str()))
}

/// Why no line of the rules can open this folder.
pub(crate) fn folder_refusal(folder: &CleanPath) -> Option<&'static str> {
    let holds =
        |place: &&str| CleanPath::parse(place).is_some_and(|place| place.within(folder.as_str()));
    if never(folder) || NEVER.iter().chain(&SEAWALL_IN).any(holds) {
        Some("this folder is, holds or lies in a place that is never copied")
    } else if secret_place(folder)
        || SECRET_PLACES.iter().chain(&HASH_FOLDERS).any(holds)
        || CleanPath::parse("/etc/ssh").is_some_and(|ssh| ssh.within(folder.as_str()))
    {
        Some("this folder is, holds or lies in a secret store")
    } else if database(folder) || DATABASES.iter().any(holds) {
        Some("this folder is, holds or lies in a raw database folder")
    } else if folder.as_str() == HOME {
        Some("name a folder below /home, not /home itself")
    } else {
        None
    }
}

/// Why no line of the rules can name this file.
pub(crate) fn file_refusal(file: &CleanPath) -> Option<&'static str> {
    if file.as_str() == "/" {
        Some("this is no file")
    } else if never(file) || core_dump(file) {
        Some("this file is never copied")
    } else if secret_place(file) || secret_name(file) {
        Some("this file is a secret store")
    } else if database(file) {
        Some("this file lies in a raw database folder")
    } else {
        None
    }
}

/// The places with a guard that a link can move to another folder. The package lists of Debian lie
/// below `/var/lib`, so a link there already stops the read. Another family can have them elsewhere.
pub(crate) fn guarded() -> impl Iterator<Item = CleanPath> {
    let places = SECRET_PLACES.iter().chain(&HASH_FOLDERS).chain(&DATABASES);
    let places = places.chain(&NEVER).chain(&SEAWALL_IN);
    let places = places.chain([&HOME, &"/etc/ssh"]);
    places.filter_map(|place| CleanPath::parse(place))
}

/// The name that stands for every raw database folder.
pub(crate) const ANY_DATABASE: &str = "/var/lib/mysql";

/// One name for each guard that holds at the path. What a link in a guarded place leads to has the
/// guard as a whole, so a fixed name is enough, and links in a circle give no new names.
///
/// Only a link directly below `/home` moves the home of a person. People also link from their home to
/// a program or to `/`.
pub(crate) fn guards(path: &CleanPath) -> impl Iterator<Item = &'static str> {
    let home = path.parent().is_some_and(|above| above.as_str() == HOME);
    let guards = [
        (never(path), "/proc"),
        (secret_place(path), "/etc/ssl/private"),
        (database(path), ANY_DATABASE),
        (home, "/home/-"),
    ];
    guards
        .into_iter()
        .filter_map(|(holds, name)| holds.then_some(name))
}

/// The names that stand for what the name of a link says: a secret file, or a folder with a token
/// file in it.
pub(crate) fn name_guards(path: &CleanPath) -> impl Iterator<Item = &'static str> {
    let folder = match path.name() {
        ".aws" => Some("/.aws"),
        ".docker" => Some("/.docker"),
        ".kube" => Some("/.kube"),
        _ => None,
    };
    let file = secret_name(path).then_some("/-.key");
    file.into_iter().chain(folder)
}
