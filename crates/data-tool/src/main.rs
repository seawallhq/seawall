//! `seawall-data`: the maintainer tool of the data files of domain assessment. See
//! crates/data-tool/README.md.

#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::SystemTime;

use clap::{Parser, Subcommand};
use data_tool::{Internet, Origin, Written, nuclei_templates, providers};
use protocol::plan_block::format_utc;

/// Builds and checks the data files of domain assessment.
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
    /// Fills in and checks the SHA-256 of each template of the nuclei template set.
    NucleiTemplates {
        /// The folder of the unpacked templates release.
        #[arg(value_name = "RELEASE FOLDER")]
        release: PathBuf,
        /// The file of the set.
        #[arg(
            long,
            value_name = "FILE",
            default_value = "checks-library/nuclei/templates.toml"
        )]
        set: PathBuf,
    },
}

fn main() -> ExitCode {
    let done = match Args::parse().command {
        Command::Providers { offline, out } => write_providers(offline.as_deref(), out),
        Command::NucleiTemplates { release, set } => nuclei_templates(&release, &set),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("seawall-data: {why}");
            ExitCode::FAILURE
        }
    }
}

fn write_providers(offline: Option<&Path>, out: Option<PathBuf>) -> Result<(), String> {
    let out = out.unwrap_or_else(|| {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../checks-library/providers")
    });
    let written = run(offline, &out)?;
    // The list is written, so a closed stream is no failure.
    let _ = report(&written);
    Ok(())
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
