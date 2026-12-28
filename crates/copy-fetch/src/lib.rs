//! The package shelf: it finds the exact packages of a server in the dated archives of Debian and
//! Ubuntu, and puts them into a folder with the signed lists that name them.
//!
//! crates/copy-fetch/README.md gives the request, the answer and the rules.

#![forbid(unsafe_code)]

pub mod keys;
pub mod lists;
pub mod openpgp;
pub mod request;
pub mod sandbox;
pub mod search;
pub mod shelf;
pub mod web;

use std::path::Path;
use std::time::Duration;

use keys::Key;
use request::{Action, FIRST_LINE, Moment, Release, Request};
use search::Tools;
use shelf::{Begun, Shelves};
use web::Web;

/// Does what the request says in the folder of the shelves, and gives the answer. `now` is the time of
/// the clock. `connect` makes the way to the archives of a release. It is called only when the shelf
/// is not whole.
pub fn answer(
    root: &Path,
    request: &[u8],
    keys: &[Key],
    pause: Duration,
    now: Moment,
    connect: impl FnOnce(Release) -> Result<Box<dyn Web>, String>,
) -> Result<Vec<u8>, String> {
    let Request { copy, action } = Request::parse(request)?;
    let shelves = Shelves::open(root)?;
    let fetch = match action {
        Action::Remove => {
            shelves.remove(&copy)?;
            return Ok(format!("{FIRST_LINE}\ncopy {copy}\nremoved\nend\n").into_bytes());
        }
        Action::Fetch(fetch) => fetch,
    };
    let shelf = match shelves.begin(&copy, request)? {
        Begun::Whole(report) => return Ok(report),
        Begun::Open(shelf) => shelf,
    };
    let web = connect(fetch.release)?;
    let tools = Tools {
        web: &*web,
        keys,
        pause,
        now,
    };
    let lines = search::run(&tools, &shelf, &fetch)?;
    let report = format!("{FIRST_LINE}\ncopy {copy}\n{lines}end\n").into_bytes();
    shelf.finish(&report)?;
    Ok(report)
}
