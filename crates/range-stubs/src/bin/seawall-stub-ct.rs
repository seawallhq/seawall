//! `seawall-stub-ct`: the stub of the certificate-transparency services and the address registries
//! of the domain range. See crates/range-stubs/README.md.

#![forbid(unsafe_code)]

use std::error::Error;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use range_stubs::{Fixtures, Kind, Stub, serve, tls_config};
use tokio::net::TcpListener;

/// Answers as crt.sh, Cert Spotter and an RDAP service do, over HTTPS, from saved answers.
#[derive(Parser)]
#[command(name = "seawall-stub-ct")]
struct Args {
    /// The folder with crtsh/<domain>.json, certspotter/<domain>.json and rdap/<name>.json.
    #[arg(long, value_name = "DIR")]
    fixtures: PathBuf,
    /// The certificate chain, a PEM file.
    #[arg(long, value_name = "FILE")]
    cert: PathBuf,
    /// The private key, a PEM file.
    #[arg(long, value_name = "FILE")]
    key: PathBuf,
    /// Where crt.sh listens.
    #[arg(long, value_name = "ADDRESS", default_value = "[::]:8441")]
    crtsh: SocketAddr,
    /// Where Cert Spotter listens.
    #[arg(long, value_name = "ADDRESS", default_value = "[::]:8442")]
    certspotter: SocketAddr,
    /// Where the RDAP service listens.
    #[arg(long, value_name = "ADDRESS", default_value = "[::]:8443")]
    rdap: SocketAddr,
    /// The folder with the switch files crtsh.mode, certspotter.mode and rdap.mode.
    #[arg(long, value_name = "DIR")]
    switches: Option<PathBuf>,
    /// A domain without a fixture that gets 10,000 made-up names, and one more from crt.sh.
    #[arg(long, value_name = "DOMAIN")]
    many: Option<String>,
}

fn run(args: &Args) -> Result<(), Box<dyn Error>> {
    let mut fixtures = Fixtures::load(&args.fixtures)?;
    if let Some(domain) = &args.many {
        fixtures.add_many(domain)?;
    }
    let mut stub = Stub::new(fixtures, tls_config(&args.cert, &args.key)?);
    if let Some(folder) = &args.switches {
        stub = stub.with_switches(folder.clone())?;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let bind = async |address: SocketAddr| {
            TcpListener::bind(address)
                .await
                .map_err(|error| format!("listening on {address}: {error}"))
        };
        let crtsh = bind(args.crtsh).await?;
        let certspotter = bind(args.certspotter).await?;
        let rdap = bind(args.rdap).await?;
        tokio::join!(
            serve(crtsh, Kind::Crtsh, stub.clone()),
            serve(certspotter, Kind::Certspotter, stub.clone()),
            serve(rdap, Kind::Rdap, stub),
        );
        Ok(())
    })
}

fn main() -> ExitCode {
    match run(&Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("seawall-stub-ct: {error}");
            ExitCode::FAILURE
        }
    }
}
