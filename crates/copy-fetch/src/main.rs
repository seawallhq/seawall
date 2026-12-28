//! `seawall-copy-fetch`: the package shelf of a copy. See crates/copy-fetch/README.md.

#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Parser;
use copy_fetch::request::Moment;
use copy_fetch::web::{Internet, Web, host};
use copy_fetch::{answer, keys, request, sandbox};

/// Reads one request on standard input, puts the packages of a server on a shelf, and writes the
/// report to standard output.
#[derive(Parser)]
#[command(name = "seawall-copy-fetch")]
struct Args {
    /// The folder of the shelves, which must exist.
    #[arg(long, value_name = "FOLDER")]
    shelf: PathBuf,
    /// Stop unless /run is empty, as the unit makes it.
    #[arg(long)]
    service: bool,
}

/// The wait before the second try of a request.
const PAUSE: Duration = Duration::from_secs(2);
/// The most characters of an error.
const MAX_ERROR: usize = 300;

fn run(args: &Args) -> Result<Vec<u8>, String> {
    if args.service {
        sandbox::check(Path::new("/run"))?;
    }
    let request = request::read(io::stdin())
        .map_err(|error| format!("the request cannot be read: {error}"))?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok();
    let now = now.and_then(|now| Moment::from_unix(now.as_secs()));
    let now = now.ok_or("the clock is wrong")?;
    let keys = keys::built_in();
    answer(&args.shelf, &request, &keys, PAUSE, now, |release| {
        Ok(Box::new(Internet::new(host(release))?) as Box<dyn Web>)
    })
}

fn main() -> ExitCode {
    let result = run(&Args::parse());
    let answer = match &result {
        Ok(report) => report.clone(),
        Err(error) => {
            // An error can hold words of an archive.
            let printable = error.chars().filter(|c| matches!(c, ' '..='~'));
            let line: String = printable.take(MAX_ERROR).collect();
            let _ = writeln!(io::stderr(), "seawall-copy-fetch: {line}");
            format!("error {line}\n").into_bytes()
        }
    };
    let mut out = io::stdout();
    let written = out.write_all(&answer).and_then(|()| out.flush());
    if result.is_ok() && written.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
