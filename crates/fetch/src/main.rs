//! seawall-fetch: downloads the security feeds of Debian and Ubuntu and converts them.
//!
//! `seawall-fetch [--config <file>] [--from-file <release id>=<file>]...` reads the `[advisories]`
//! table of the configuration. crates/fetch/README.md gives the exit codes and the files.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::SystemTime;

use advisories::config::AdvisoriesConfig;
use advisories::form::bounded;
use advisories::releases;
use fetch::{FromFile, run};
use rustls::pki_types::CertificateDer;
use rustls_native_certs::CertificateResult;

const USAGE: &str = "usage: seawall-fetch [--config <file>] [--from-file <release id>=<file>]...";
const DEFAULT_CONFIG: &str = "/etc/seawall/config.toml";
const MAX_CONFIG_BYTES: u64 = 64 * 1024;
/// They replace the certificate store of the system, and with it the authorities that the
/// program trusts.
const STORE_VARIABLES: [&str; 2] = ["SSL_CERT_FILE", "SSL_CERT_DIR"];

const FAILED: u8 = 1;
const BAD_CONFIG: u8 = 2;
const BAD_USAGE: u8 = 64;

/// Why the program ends early: the exit code and the reason.
type Stop = (u8, String);

struct Args {
    config: PathBuf,
    files: Vec<FromFile>,
}

fn main() -> ExitCode {
    match fetch(std::env::args_os().skip(1)) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(FAILED),
        Err((code, why)) => {
            let usage = if code == BAD_USAGE {
                format!(", {USAGE}")
            } else {
                String::new()
            };
            say(io::stderr(), format_args!("{}{usage}", bounded(why)));
            ExitCode::from(code)
        }
    }
}

/// Writes one line. A closed stream is no reason to fail: the data is what counts, and the exit
/// code says how it went.
fn say(mut stream: impl Write, line: impl fmt::Display) {
    let _ = writeln!(stream, "seawall-fetch: {line}");
}

/// Writes the failures of a run, one line each. `store` is the line of a certificate store that was
/// read only in part. It comes first, and only with a failure, because it can be the reason.
fn say_failures(mut stream: impl Write, store: Option<&str>, failures: &[String]) {
    if failures.is_empty() {
        return;
    }
    for line in store.into_iter().chain(failures.iter().map(String::as_str)) {
        say(&mut stream, line);
    }
}

/// Runs the program. The answer is whether every asked source gave its data.
fn fetch(args: impl Iterator<Item = OsString>) -> Result<bool, Stop> {
    let args = parse(args).map_err(|why| (BAD_USAGE, why))?;
    let config = read_config(&args.config)
        .and_then(|text| advisories(&text))
        .map_err(|why| (BAD_CONFIG, why))?;
    let sourced = |file: &FromFile| {
        let mut sources = config.sources.iter();
        sources.any(|source| source.release.id == file.release.id)
    };
    if let Some(file) = args.files.iter().find(|file| !sourced(file)) {
        let why = format!("{} has no entry in sources", file.release.id);
        return Err((BAD_USAGE, why));
    }
    let (roots, store) = if args.files.is_empty() {
        roots()?
    } else {
        (Vec::new(), None)
    };

    let say_failures = |failures: &[String]| say_failures(io::stderr(), store.as_deref(), failures);
    let outcome = run(&config, &args.files, &roots, SystemTime::now()).map_err(|error| {
        say_failures(&error.failures);
        (FAILED, error.to_string())
    })?;
    say_failures(&outcome.failures);
    if let Some(generation) = &outcome.generation {
        let releases: Vec<String> = outcome
            .releases
            .iter()
            .map(|(id, entries)| format!("{id} {entries}"))
            .collect();
        say(
            io::stdout(),
            format_args!("generation {generation}, entries: {}", releases.join(", ")),
        );
    } else if outcome.failures.is_empty() {
        say(io::stdout(), "the data did not change");
    }
    Ok(outcome.failures.is_empty())
}

fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Args, String> {
    let mut next = move || {
        let text = |arg: OsString| arg.into_string().map_err(|_| "an argument is not UTF-8");
        args.next().map(text).transpose()
    };
    let mut config = None;
    let mut files: Vec<FromFile> = Vec::new();
    while let Some(option) = next()? {
        match option.as_str() {
            "--config" => {
                let path = next()?.ok_or("--config needs a file")?;
                if config.replace(PathBuf::from(path)).is_some() {
                    return Err("--config comes twice".to_string());
                }
            }
            "--from-file" => {
                let value = next()?.unwrap_or_default();
                let (id, path) = value
                    .split_once('=')
                    .filter(|(_, path)| !path.is_empty())
                    .ok_or("--from-file needs <release id>=<file>")?;
                let release = releases::by_id(id).ok_or_else(|| format!("unknown release {id}"))?;
                if files.iter().any(|file| file.release.id == release.id) {
                    return Err(format!("two files for {id}"));
                }
                files.push(FromFile {
                    release,
                    path: PathBuf::from(path),
                });
            }
            _ => return Err(format!("unknown argument {option}")),
        }
    }
    Ok(Args {
        config: config.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG)),
        files,
    })
}

fn read_config(path: &Path) -> Result<String, String> {
    let read = || {
        let mut bytes = Vec::new();
        File::open(path)?
            .take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)?;
        Ok(bytes)
    };
    let bytes = read().map_err(|error: io::Error| format!("the configuration: {error}"))?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(format!(
            "the configuration has more than {MAX_CONFIG_BYTES} bytes"
        ));
    }
    String::from_utf8(bytes).map_err(|_| "the configuration is not UTF-8".to_string())
}

/// The checked `[advisories]` table of a configuration. The other keys belong to the gateway.
fn advisories(text: &str) -> Result<AdvisoriesConfig, String> {
    let mut config: toml::Table = text
        .parse()
        .map_err(|error: toml::de::Error| format!("the configuration: {}", error.message()))?;
    match config.remove("advisories") {
        None => Ok(AdvisoriesConfig::default()),
        Some(toml::Value::Table(table)) => {
            AdvisoriesConfig::from_table(table).map_err(|error| error.to_string())
        }
        Some(_) => Err("the configuration: advisories is not a table".to_string()),
    }
}

/// The authorities to trust, and the line of a store that was read only in part.
type Roots = (Vec<CertificateDer<'static>>, Option<String>);

/// The authorities of the system's certificate store.
fn roots() -> Result<Roots, Stop> {
    let set = |name: &&str| std::env::var_os(name).is_some();
    if let Some(name) = STORE_VARIABLES.into_iter().find(|name| set(name)) {
        let why = format!("{name} is set, and only the certificate store of the system counts");
        return Err((BAD_CONFIG, why));
    }
    usable(rustls_native_certs::load_native_certs())
}

/// The certificates that were loaded. One is enough, although others can be missing.
fn usable(loaded: CertificateResult) -> Result<Roots, Stop> {
    if loaded.certs.is_empty() {
        let why = match loaded.errors.first() {
            Some(error) => format!("the system has no certificate: {error}"),
            None => "the system has no certificate".to_string(),
        };
        return Err((FAILED, why));
    }
    let store = loaded.errors.first().map(|error| {
        bounded(format_args!(
            "the certificate store of the system was read only in part: {error}"
        ))
    });
    Ok((loaded.certs, store))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_comes_from_a_file_with_other_keys() {
        let default = AdvisoriesConfig::default();
        assert_eq!(advisories("").unwrap(), default);
        assert_eq!(advisories("other = 1\n[more]\nkey = 2\n").unwrap(), default);

        let packaged = include_str!("../../../packaging/config.toml");
        assert!(packaged.contains("\n[advisories]\n"));
        assert_eq!(advisories(packaged).unwrap(), default);

        let text = "other = 1\n[advisories]\nmax_age_days = 3\n[more]\nkey = 2\n";
        assert_eq!(advisories(text).unwrap().max_age_days, 3);

        for (text, says) in [
            ("advisories = 1", "advisories is not a table"),
            ("[[advisories]]", "advisories is not a table"),
            ("[advisories]\nmax_age_days = 0", "max_age_days"),
            ("[advisories", "the configuration: "),
        ] {
            let why = advisories(text).unwrap_err();
            assert!(why.contains(says), "{why}");
        }
    }

    #[test]
    fn a_store_that_is_read_in_part_is_named_with_the_failures() {
        let dir = std::env::temp_dir().join(format!("seawall-fetch-roots-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("one.pem");
        let pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        std::fs::write(&file, pem).unwrap();
        let missing = dir.join("missing");
        let loaded = rustls_native_certs::load_certs_from_paths(Some(&file), Some(&missing));
        std::fs::remove_dir_all(&dir).unwrap();
        let error = loaded.errors[0].to_string();

        let (certs, store) = usable(loaded).unwrap();
        assert_eq!(certs.len(), 1);
        let said = |failures: &[String]| {
            let mut out = Vec::new();
            say_failures(&mut out, store.as_deref(), failures);
            String::from_utf8(out).unwrap()
        };
        assert_eq!(said(&[]), "");
        let line = bounded(format_args!(
            "the certificate store of the system was read only in part: {error}"
        ));
        assert_eq!(
            said(&["debian-12: why".to_string()]),
            format!("seawall-fetch: {line}\nseawall-fetch: debian-12: why\n")
        );
    }
}
