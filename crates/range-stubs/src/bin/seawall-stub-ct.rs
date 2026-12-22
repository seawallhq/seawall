//! `seawall-stub-ct`: the certificate-transparency stub of the domain range. See
//! crates/range-stubs/README.md.

#![forbid(unsafe_code)]

use std::error::Error;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use range_stubs::{Fixtures, Kind, Stub, serve, tls_config};
use tokio::net::TcpListener;

/// Answers as crt.sh and Cert Spotter do, over HTTPS, from saved answers.
#[derive(Parser)]
#[command(name = "seawall-stub-ct")]
struct Args {
    /// The folder with crtsh/<domain>.json and certspotter/<domain>.json.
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
}

fn run(args: &Args) -> Result<(), Box<dyn Error>> {
    let stub = Stub::new(
        Fixtures::load(&args.fixtures)?,
        tls_config(&args.cert, &args.key)?,
    );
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
        tokio::join!(
            serve(crtsh, Kind::Crtsh, stub.clone()),
            serve(certspotter, Kind::Certspotter, stub),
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
