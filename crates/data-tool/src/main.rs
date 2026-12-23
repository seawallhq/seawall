//! `seawall-data`: builds the data files of domain assessment. See crates/data-tool/README.md.

#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::SystemTime;

use clap::{Parser, Subcommand};
use data_tool::{Internet, Origin, Written, providers};
use protocol::plan_block::format_utc;

/// Builds the data files of domain assessment.
#[derive(Parser)]
#[command(name = "seawall-data")]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Downloads the published address ranges, root servers and registry tables, checks them and
    /// writes the provider list.
    Providers {
        /// Reads saved copies from this folder and uses no network.
        #[arg(long, value_name = "DIR")]
        offline: Option<PathBuf>,
        /// Writes to this folder, which holds cname-suffixes.txt, in place of
        /// checks-library/providers/ of the workspace.
        #[arg(long, value_name = "DIR")]
        out: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    let Command::Providers { offline, out } = Args::parse().command;
    let out = out.unwrap_or_else(|| {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../checks-library/providers")
    });
    match run(offline.as_deref(), &out) {
        Ok(written) => {
            // The list is written, so a closed stream is no failure.
            let _ = report(&written);
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("seawall-data: {why}");
            ExitCode::FAILURE
        }
    }
}

fn run(offline: Option<&Path>, out: &Path) -> Result<Written, String> {
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| "the clock is before 1970")?;
    let now = format_utc(now.as_secs()).map_err(|_| "the clock is wrong")?;
    let (today, _) = now.split_once('T').ok_or("the clock is wrong")?;
    match offline {
        Some(dir) => providers(&Origin::Copies(dir), out, today),
        None => {
            let internet = Internet::new()?;
            providers(&Origin::Online(&|url| internet.get(url)), out, today)
        }
    }
}

fn report(written: &Written) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "date {}", written.date)?;
    for (provider, ranges) in &written.providers {
        writeln!(stdout, "{provider} {ranges}")?;
    }
    Ok(())
}
