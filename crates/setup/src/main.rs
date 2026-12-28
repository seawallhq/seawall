//! `seawall-setup <name>.setup`: see the documentation of the library.

#![forbid(unsafe_code)]

use std::fs::OpenOptions;
use std::io::{BufReader, IsTerminal};
use std::path::Path;
use std::process::ExitCode;

use setup::Stop;
use setup::look::Sources;
use setup::system::Server;

const USAGE: &str = "usage: seawall-setup <name>.setup\n\
    Start it as root on the server, in the helper/ folder of the version.\n\
    \"seawall target setup <name>\" writes the file on the tool's machine.";

fn main() -> ExitCode {
    let words: Vec<_> = std::env::args_os().skip(1).collect();
    let file = match words.as_slice() {
        [word] if word == "--help" || word == "-h" => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        [file] if !file.to_string_lossy().starts_with('-') => Path::new(file),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(file) {
        Ok(()) => ExitCode::SUCCESS,
        Err(stop) => {
            eprintln!("seawall-setup: {stop}");
            ExitCode::FAILURE
        }
    }
}

/// Asks at the terminal of the person. No option and no pipe can answer, so a script does not install
/// something by accident.
fn run(file: &Path) -> Result<(), Stop> {
    let refused = |why: &str| {
        let text = format!("{why}. A person must answer the questions. Nothing was changed.");
        Stop::new("terminal_required", text)
    };
    if !std::io::stdin().is_terminal() {
        return Err(refused("the standard input is not a terminal"));
    }
    let open = |write: bool| {
        OpenOptions::new()
            .read(!write)
            .write(write)
            .open("/dev/tty")
            .map_err(|e| refused(&format!("/dev/tty does not open: {e}")))
    };
    let (input, mut output) = (open(false)?, open(true)?);
    let sources = Sources::read(file, Path::new("."), std::env::consts::ARCH)?;
    setup::screen::run(&Server, &sources, &mut BufReader::new(input), &mut output)
}
