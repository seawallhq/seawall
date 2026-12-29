//! The paths of the rules, of the package lists and of the tree.

use std::fmt;
use std::path::Path;

/// The folders of the root that are links to a folder of the same name below `/usr`.
pub(crate) const MERGED: [&str; 6] = ["bin", "sbin", "lib", "lib32", "lib64", "libx32"];

/// An absolute path in UTF-8 with no `.`, no `..`, no empty part and no control character. A path
/// below a folder of [`MERGED`] is the same path below `/usr`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CleanPath(String);

impl CleanPath {
    /// The path of a text, or `None` when the text breaks a rule.
    pub fn parse(text: &str) -> Option<CleanPath> {
        let rest = text.strip_prefix('/')?;
        if rest.is_empty() {
            return Some(CleanPath("/".to_string()));
        }
        let clean =
            |part: &str| !matches!(part, "" | "." | "..") && !part.chars().any(char::is_control);
        if !rest.split('/').all(clean) {
            return None;
        }
        let first = rest.split('/').next().unwrap_or(rest);
        let merged = if MERGED.contains(&first) { "/usr" } else { "" };
        Some(CleanPath(format!("{merged}{text}")))
    }

    /// The path of a name in the tree.
    pub(crate) fn of(path: &Path) -> Option<CleanPath> {
        CleanPath::parse(path.to_str()?)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The last part, which is empty for `/`.
    pub(crate) fn name(&self) -> &str {
        self.0.rsplit('/').next().unwrap_or("")
    }

    pub(crate) fn parts(&self) -> impl Iterator<Item = &str> {
        self.0.split('/').filter(|part| !part.is_empty())
    }

    pub(crate) fn parent(&self) -> Option<CleanPath> {
        match self.0.rsplit_once('/')? {
            (_, "") => None,
            ("", _) => Some(CleanPath("/".to_string())),
            (parent, _) => Some(CleanPath(parent.to_string())),
        }
    }

    /// The path and every folder above it, from the path up to `/`.
    pub(crate) fn upwards(&self) -> impl Iterator<Item = CleanPath> {
        std::iter::successors(Some(self.clone()), CleanPath::parent)
    }

    /// What follows the folder: empty for the folder itself, `None` for a path outside it.
    fn after<'a>(&'a self, folder: &str) -> Option<&'a str> {
        let rest = self.0.strip_prefix(folder.trim_end_matches('/'))?;
        (rest.is_empty() || rest.starts_with('/')).then_some(rest)
    }

    /// Whether the path is the folder or lies below it.
    pub(crate) fn within(&self, folder: &str) -> bool {
        self.after(folder).is_some()
    }

    /// Whether the path lies below the folder.
    pub(crate) fn below(&self, folder: &str) -> bool {
        self.within(folder) && self.0 != folder
    }

    /// The path with `from` in place of `to` at its start, when it lies in `to`.
    pub(crate) fn moved(&self, to: &CleanPath, from: &CleanPath) -> Option<CleanPath> {
        let rest = self.after(&to.0)?;
        CleanPath::parse(&format!("{}{rest}", from.0.trim_end_matches('/')))
    }

    /// The path that the text of a link gives, when the link lies at this path. `..` takes a part
    /// away as text, and nothing is opened.
    pub(crate) fn target(&self, text: &str) -> Option<CleanPath> {
        let mut parts: Vec<&str> = Vec::new();
        if !text.starts_with('/') {
            parts.extend(self.parts());
            parts.pop();
        }
        for part in text.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                _ => parts.push(part),
            }
        }
        CleanPath::parse(&format!("/{}", parts.join("/")))
    }
}

impl AsRef<Path> for CleanPath {
    fn as_ref(&self) -> &Path {
        Path::new(&self.0)
    }
}

impl fmt::Display for CleanPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
