//! `web`: serves the page to the person who started the command, until a signal ends it. The server,
//! its checks and the page are in `crates/web`. The design is docs/designs/seawall.md:
//! "11. `crates/web/`".
//!
//! It has no option: the address is always 127.0.0.1, the port is always random, and no program or
//! folder can be named. The record, the scope file and the socket are the ones of the installation.
//! It starts no browser, because the address would then stand in the list of the processes, which
//! every user can read.
//!
//! Exit codes: 1 when the page cannot start. A page that started runs until a signal.

use std::io::{self, ErrorKind, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use nix::unistd::Uid;
use serde_json::Value;
use web::{Page, PageServer, Paths, StartError};

use crate::output::Outcome;

/// Why there is no page, and how to get it.
const PAGE_MISSING: &str = "this program was built without the page. In the source of Seawall, run \
                            `cargo run --locked -p xtask -- web-build`, then build seawall again";

/// Serves the page. It returns only when the page cannot start.
pub(crate) fn web(paths: Paths, as_json: bool) -> Outcome {
    // A connection that its owner has closed looks like one of root, so root would let it in.
    if Uid::current().is_root() || Uid::effective().is_root() {
        let detail = "the page does not run as root. Start it as the user who opens it";
        return Outcome::failure("is_root", detail.into(), None);
    }
    let Some(page) = Page::built() else {
        return Outcome::failure("page_missing", PAGE_MISSING.into(), None);
    };
    let server = match PageServer::start(page, paths) {
        Ok(server) => Arc::new(server),
        Err(e) => {
            let error = match e {
                StartError::UserCheck(_) => "user_check_failed",
                StartError::Bind(_) => "bind_failed",
            };
            return Outcome::failure(error, e.to_string(), None);
        }
    };
    // Whether the program still reads Enter.
    let reads = Arc::new(AtomicBool::new(!as_json));
    if as_json {
        let address = Value::from(server.new_address());
        Outcome::success(vec![("address", address)], vec![], None).print(true);
    } else {
        print_address(&server);
        let (server, reads) = (Arc::clone(&server), Arc::clone(&reads));
        // Without this thread, only Enter does not work.
        let _ = thread::Builder::new().spawn(move || {
            each_enter(io::stdin().lock(), || print_address(&server));
            reads.store(false, Ordering::SeqCst);
            let text = "The input has ended, so Enter does nothing now. For a new address, start \
                        seawall web again.\n";
            let _ = io::stdout().lock().write_all(text.as_bytes());
        });
    }
    server.run(move || {
        let next = if reads.load(Ordering::SeqCst) {
            "Press Enter for a new address."
        } else {
            "Start seawall web again."
        };
        let text = format!(
            "This address was used twice. Somebody else may have been first. The session is ended. \
             {next}\n"
        );
        // A closed output leaves nobody to tell.
        let _ = if as_json {
            io::stderr().lock().write_all(text.as_bytes())
        } else {
            io::stdout().lock().write_all(text.as_bytes())
        };
    })
}

/// Makes a new address and prints it. The old one and its session end.
fn print_address(server: &PageServer) {
    let text = format!(
        "{}\n\
         Copy this address, do not click it. It works once, for 2 minutes.\n\
         Enter gives a new address and ends the session. Ctrl-C ends the page.\n",
        server.new_address()
    );
    let _ = io::stdout().lock().write_all(text.as_bytes());
}

/// Calls `enter` for each part of the input that has a line feed, until the input ends.
fn each_enter(mut input: impl Read, mut enter: impl FnMut()) {
    let mut part = [0; 1024];
    loop {
        match input.read(&mut part) {
            Ok(0) => return,
            Ok(read) if part[..read].contains(&b'\n') => enter(),
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}
