//! `seawall-lookupd`: the lookup service of Seawall. See crates/lookup/README.md.

#![forbid(unsafe_code)]

use std::error::Error;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use domain::data;
use domain::dns::ResolverConfig;
use domain::net::Policy;
use lookup::{Service, Sources, Urls};

/// Asks the DNS servers of the internet, the certificate log searches and the address registries for
/// the gateway, over a Unix socket.
#[derive(Parser)]
#[command(name = "seawall-lookupd")]
struct Args {
    /// The Unix socket to listen on.
    #[arg(long, value_name = "PATH")]
    socket: PathBuf,
    /// Search Cert Spotter for certificates too, after crt.sh. Its vendor describes the use without
    /// an account as "for personal or evaluation purposes".
    #[arg(long)]
    certspotter: bool,
    /// Root hints in place of the built-in ones.
    #[cfg(feature = "test-ranges")]
    #[arg(long, value_name = "FILE")]
    root_hints: Option<PathBuf>,
    /// The base address of a service in place of crt.sh.
    #[cfg(feature = "test-ranges")]
    #[arg(long, value_name = "URL")]
    ct_crtsh_url: Option<String>,
    /// The base address of a service in place of Cert Spotter.
    #[cfg(feature = "test-ranges")]
    #[arg(long, value_name = "URL", requires = "certspotter")]
    ct_certspotter_url: Option<String>,
    /// The base address of one RDAP service for every address, in place of the registries.
    #[cfg(feature = "test-ranges")]
    #[arg(long, value_name = "URL")]
    rdap_url: Option<String>,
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

    #[cfg(not(feature = "test-ranges"))]
    fn urls(&self) -> Urls {
        Urls::default()
    }

    #[cfg(feature = "test-ranges")]
    fn urls(&self) -> Urls {
        let public = Urls::default();
        Urls {
            crtsh: self.ct_crtsh_url.clone().unwrap_or(public.crtsh),
            certspotter: self
                .ct_certspotter_url
                .clone()
                .unwrap_or(public.certspotter),
            rdap: self.rdap_url.clone(),
        }
    }
}

fn run(args: &Args) -> Result<(), Box<dyn Error>> {
    let roots = args.root_hints()?.into_iter().map(|hint| hint.address);
    let mut service = Service::new(ResolverConfig::new(roots, Policy::standard()));
    if args.certspotter {
        service = service.with_certspotter();
    }
    match https::system_roots() {
        Ok(roots) => {
            let sources = Sources::new(&roots, Policy::standard(), args.urls())?;
            service = service.with_sources(sources);
        }
        // DNS and the proofs need no certificate.
        Err(error) => eprintln!(
            "seawall-lookupd: no certificate search and no address registry can be asked: {error}"
        ),
    }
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
