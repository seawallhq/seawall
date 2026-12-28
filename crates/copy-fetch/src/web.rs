//! The way to the archives. [`Web::get`] is the one function that sends a request, so a test that
//! replaces it sees every one.

use std::io::{self, Write};
use std::time::Duration;

use domain::data;
use domain::dns::{Resolver, ResolverConfig};
use domain::net::Policy;
use https::{Checked, Client, HttpsError, Limits, Session};

use crate::request::{Archive, Release};

/// For an `InRelease` or an answer about a package.
pub const SMALL: Limits = Limits {
    bytes: 4 * 1024 * 1024,
    time: Duration::from_secs(60),
};
/// The slowest speed at which a large file still arrives in time, in bytes for each second.
const SLOWEST: u64 = 512 * 1024;

/// For a list or a package of a signed size: 10 minutes, and more for a large file.
pub fn file_limits(size: u64) -> Limits {
    Limits {
        bytes: size,
        time: Duration::from_secs(600 + size / SLOWEST),
    }
}

/// Why an archive gave no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebError {
    /// Status 404: the archive does not have it.
    NotFound,
    Failed(String),
}

/// The one host of a run.
pub trait Web {
    /// Asks the host for `path`, and writes the body of the answer to `out`.
    fn get(&self, path: &str, limits: Limits, out: &mut dyn Write) -> Result<(), WebError>;
}

/// The host of the dated archives of a release.
pub fn host(release: Release) -> &'static str {
    if release.is_debian() {
        "snapshot.debian.org"
    } else {
        "snapshot.ubuntu.com"
    }
}

/// The path below which a host has the dated states of an archive.
pub fn root(archive: Archive) -> &'static str {
    match archive {
        Archive::Debian => "/archive/debian",
        Archive::DebianSecurity => "/archive/debian-security",
        Archive::Ubuntu => "/ubuntu",
    }
}

/// The host on the internet.
pub struct Internet {
    host: &'static str,
    session: Session,
}

impl Internet {
    /// Finds the address of the host with Seawall's own resolver.
    pub fn new(host: &'static str) -> Result<Self, String> {
        let failed = |error: &dyn std::fmt::Display| format!("{host} cannot be reached: {error}");
        let roots = https::system_roots().map_err(|error| failed(&error))?;
        let hints = data::root_hints().map_err(|error| failed(&error))?;
        let hints = hints.into_iter().map(|hint| hint.address);
        let resolver = Resolver::new(ResolverConfig::new(hints, Policy::standard()));
        let checked = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| failed(&error))?
            .block_on(Checked::resolve(&resolver, Policy::standard(), host))
            .map_err(|error| failed(&error))?;
        Ok(Internet {
            host,
            session: Client::new(&roots, SMALL).session(&checked),
        })
    }
}

impl Web for Internet {
    fn get(&self, path: &str, limits: Limits, out: &mut dyn Write) -> Result<(), WebError> {
        let url = format!("https://{}{path}", self.host);
        // A person can read here what the archives were told. A closed stream is no reason to fail.
        let _ = writeln!(io::stderr(), "seawall-copy-fetch: GET {url}");
        match self.session.get(&url, limits, out) {
            Ok(_) => Ok(()),
            Err(HttpsError::Status(404)) => Err(WebError::NotFound),
            Err(error) => Err(WebError::Failed(error.to_string())),
        }
    }
}
