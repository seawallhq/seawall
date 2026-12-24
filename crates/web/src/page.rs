//! The page: a fixed list of files in the program.

/// One file of a page.
#[derive(Clone, Copy, Debug)]
pub(crate) struct File {
    pub(crate) name: &'static str,
    pub(crate) content_type: &'static str,
    pub(crate) bytes: &'static [u8],
}

/// The files that the server gives to a browser. It knows only this list, so no path of a request
/// ever becomes the name of a file on the disk.
#[derive(Debug)]
pub struct Page {
    pub(crate) files: Vec<File>,
}

/// What the build script found in `web/dist/`.
const BUILT: Option<&[File]> = include!(concat!(env!("OUT_DIR"), "/page.rs"));

impl Page {
    /// The page that was built into this program, or `None` when `web/dist/` was missing then.
    pub fn built() -> Option<Page> {
        BUILT.map(|files| Page {
            files: files.to_vec(),
        })
    }

    /// A page of these files, for the tests.
    #[cfg(test)]
    pub(crate) fn new(files: Vec<File>) -> Page {
        Page { files }
    }
}
