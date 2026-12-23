//! `seawall-modeld`: the model service of Seawall. See crates/modeld/README.md.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use modeld::{LIMITS, Service};
use nix::unistd::User;

/// Passes the calls of the gateway to the model of the settings file.
#[derive(Parser)]
#[command(name = "seawall-modeld")]
struct Args {
    /// The Unix socket to listen on.
    #[arg(long, value_name = "PATH")]
    socket: PathBuf,
    /// The settings file. The service reads it at each request.
    #[arg(long, value_name = "FILE")]
    config: PathBuf,
    /// The only user that the service answers.
    #[arg(long, value_name = "NAME", default_value = "seawall-gw")]
    gateway_user: String,
}

fn run(args: Args) -> Result<(), String> {
    let name = &args.gateway_user;
    let user = User::from_name(name)
        .map_err(|error| format!("looking up the user {name}: {error}"))?
        .ok_or_else(|| format!("the user {name} does not exist"))?;
    let listener = modeld::bind(&args.socket)?;
    modeld::serve(
        &listener,
        &Service::new(args.config, user.uid.as_raw(), LIMITS),
    );
    Ok(())
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("seawall-modeld: {error}");
            ExitCode::FAILURE
        }
    }
}
