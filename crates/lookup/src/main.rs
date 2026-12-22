//! `seawall-lookupd`: the lookup service of Seawall. See crates/lookup/README.md.

#![forbid(unsafe_code)]

use std::error::Error;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use domain::data;
use domain::dns::ResolverConfig;
use domain::net::Policy;
use lookup::Service;

/// Asks the DNS servers of the internet for the gateway, over a Unix socket.
#[derive(Parser)]
#[command(name = "seawall-lookupd")]
struct Args {
    /// The Unix socket to listen on.
    #[arg(long, value_name = "PATH")]
    socket: PathBuf,
    /// Root hints in place of the built-in ones.
    #[cfg(feature = "test-ranges")]
    #[arg(long, value_name = "FILE")]
    root_hints: Option<PathBuf>,
}

impl Args {
    #[cfg(not(feature = "test-ranges"))]
    fn root_hints(&self) -> Result<Vec<data::RootHint>, Box<dyn Error>> {
        Ok(data::root_hints()?)
    }

    #[cfg(feature = "test-ranges")]
    fn root_hints(&self) -> Result<Vec<data::RootHint>, Box<dyn Error>> {
        let Some(path) = &self.root_hints else {
            return Ok(data::root_hints()?);
        };
        let named = |error: &dyn Error| format!("root hints {}: {error}", path.display());
        let text = std::fs::read_to_string(path).map_err(|error| named(&error))?;
        Ok(data::parse_root_hints(&text).map_err(|error| named(&error))?)
    }
}

fn run(args: &Args) -> Result<(), Box<dyn Error>> {
    let roots = args.root_hints()?.into_iter().map(|hint| hint.address);
    let service = Service::new(ResolverConfig::new(roots, Policy::standard()));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let listener = lookup::bind(&args.socket).await?;
        lookup::serve(listener, service).await;
        Ok(())
    })
}

fn main() -> ExitCode {
    match run(&Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("seawall-lookupd: {error}");
            ExitCode::FAILURE
        }
    }
}
