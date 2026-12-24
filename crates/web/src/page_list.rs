//! The files of a built page, from the folder that `web-build` wrote and its list `SHA256SUMS`.
//!
//! The build script includes this file and takes the page into the program with it. The library has
//! it for its tests only: the program never reads a page from a folder.

use std::io::ErrorKind;
use std::path::Path;

use sha2::{Digest, Sha256};

/// The list of the files. Its last line has the name `SOURCES` and is no file.
pub const LIST: &str = "SHA256SUMS";
const SOURCES: &str = "sources";
/// The file that `GET /` gives.
const INDEX: &str = "index.html";

/// One file of the page, with the bytes that its line in the list promises.
#[derive(Debug)]
pub struct Listed {
    pub name: String,
    pub content_type: &'static str,
    pub bytes: Vec<u8>,
}

/// Reads the page in `folder`. Without a list, there is no page. A list or a file that does not fit
/// is an error with the reason.
pub fn read(folder: &Path) -> Result<Option<Vec<Listed>>, String> {
    let list = match std::fs::read_to_string(folder.join(LIST)) {
        Ok(list) => list,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{LIST}: {e}")),
    };
    let mut lines: Vec<(&str, &str)> = Vec::new();
    for line in list.lines() {
        let (sum, name) = line
            .split_once("  ")
            .filter(|(sum, _)| {
                sum.len() == 64 && sum.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
            .ok_or_else(|| format!("{LIST}: the line {line:?} is not <64 hex>  <name>"))?;
        if lines.iter().any(|(_, other)| *other == name) {
            return Err(format!("{LIST}: {name:?} is there twice"));
        }
        lines.push((sum, name));
    }
    if lines.pop().is_none_or(|(_, name)| name != SOURCES) {
        return Err(format!("{LIST}: the last line is not the one of {SOURCES}"));
    }
    if !lines.iter().any(|(_, name)| *name == INDEX) {
        return Err(format!("{LIST}: no line for {INDEX}"));
    }
    let mut files = Vec::new();
    for (sum, name) in lines {
        let content_type = content_type(name).ok_or_else(|| {
            format!("{LIST}: {name:?} is not the name of a file that a page can have")
        })?;
        let bytes = std::fs::read(folder.join(name)).map_err(|e| format!("{name}: {e}"))?;
        let found: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if found != sum {
            return Err(format!(
                "{name}: its SHA-256 is {found}, and {LIST} says {sum}"
            ));
        }
        files.push(Listed {
            name: name.to_string(),
            content_type,
            bytes,
        });
    }
    Ok(Some(files))
}

/// The content type of a file, by its extension. `None` for a name that is not a plain relative path
/// or has another extension.
fn content_type(name: &str) -> Option<&'static str> {
    let plain = |part: &str| {
        !part.is_empty()
            && !part.starts_with('.')
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    if !name.split('/').all(plain) {
        return None;
    }
    match name.rsplit_once('.')?.1 {
        "html" => Some("text/html; charset=utf-8"),
        "js" => Some("text/javascript; charset=utf-8"),
        "css" => Some("text/css; charset=utf-8"),
        "svg" => Some("image/svg+xml"),
        "woff2" => Some("font/woff2"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PAGE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/page");

    /// The page in the program is the page that was built, or the build ends with the reason.
    #[test]
    fn a_page_that_is_not_the_one_of_its_list_is_refused() {
        let files = read(Path::new(TEST_PAGE)).unwrap().unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["app.css", "app.js", "icon.svg", "index.html"]);

        let folder = std::env::temp_dir().join(format!("web-page-list-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(folder.join("fonts")).unwrap();
        assert!(read(&folder).unwrap().is_none(), "a folder without a list");
        for name in ["index.html", "a.txt", ".b.js", "fonts/c.woff2"] {
            std::fs::write(folder.join(name), "x").unwrap();
        }
        // The SHA-256 of the one letter x.
        let x = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881";
        let zero = "0".repeat(64);
        let end = format!("{zero}  sources\n");
        let index = format!("{x}  index.html\n");
        let result = |list: String| {
            std::fs::write(folder.join(LIST), list).unwrap();
            read(&folder).map(|files| files.unwrap().len())
        };
        assert_eq!(result(format!("{x}  fonts/c.woff2\n{index}{end}")), Ok(2));
        for (list, reason) in [
            (format!("{zero}  index.html\n{end}"), "its SHA-256 is"),
            (format!("{index}{x}  gone.js\n{end}"), "gone.js: "),
            (
                format!("{index}{x}  ../index.html\n{end}"),
                "is not the name",
            ),
            (format!("{index}{x}  /index.html\n{end}"), "is not the name"),
            (format!("{index}{x}  .b.js\n{end}"), "is not the name"),
            (format!("{index}{x}  a.txt\n{end}"), "is not the name"),
            (format!("{index}{index}{end}"), "twice"),
            (format!("{index}index.html\n{end}"), "is not <64 hex>"),
            (
                format!("{x}  fonts/c.woff2\n{end}"),
                "no line for index.html",
            ),
            (index.clone(), "the last line"),
            (String::new(), "the last line"),
        ] {
            let error = result(list.clone()).unwrap_err();
            assert!(error.contains(reason), "{list}: {error}");
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
