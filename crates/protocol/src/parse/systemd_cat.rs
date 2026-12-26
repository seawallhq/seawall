//! `mount_persisted`: the output of `systemctl cat --no-pager -- <mount unit>`.
//!
//! systemctl prints the unit file and then its drop-ins, in the order in which systemd reads them.
//! Before each file stands a line `# <path>`. A comment of a file can look like one, so a setting that
//! follows such a line with no section between them is refused.

use super::findmnt::print_options;
use super::{ParseError, lines};

const FORM: ParseError = ParseError("systemctl cat printed an unexpected form");
const RUNTIME_FILE: ParseError =
    ParseError("the mount unit has a unit file or drop-in below /run, which is gone after a boot");

/// The folders below `/run` that systemd fills again at each boot, such as from `/etc/fstab`.
const GENERATED: [&str; 3] = [
    "/run/systemd/generator/",
    "/run/systemd/generator.early/",
    "/run/systemd/generator.late/",
];

/// The options of the unit at the next boot, as [`print_options`] gives them: the last `Options=` of a
/// `[Mount]` section. An empty one takes the earlier ones away.
pub fn mount_options(systemctl_cat: &str) -> Result<String, ParseError> {
    let mut options = None;
    // The section of the line, or `None` before the first section of a file.
    let mut section: Option<&str> = None;
    let mut lines = lines(systemctl_cat);
    if lines.clone().next().and_then(header).is_none() {
        return Err(FORM);
    }
    while let Some(line) = lines.next() {
        if let Some(path) = header(line) {
            if path.starts_with("/run/") && !GENERATED.iter().any(|g| path.starts_with(g)) {
                return Err(RUNTIME_FILE);
            }
            section = None;
            continue;
        }
        let line = line.trim();
        if line.is_empty() || is_comment(line) {
            continue;
        }
        if let Some(name) = line.strip_prefix('[') {
            section = Some(name.strip_suffix(']').ok_or(FORM)?);
            if section == Some("Mount") {
                options.get_or_insert_default();
            }
            continue;
        }
        // A setting goes on in the next line after a backslash. A comment between the two is left out.
        let mut setting = line.to_string();
        while let Some(start) = setting.strip_suffix('\\') {
            let next = lines
                .by_ref()
                .find(|l| !is_comment(l.trim()) || header(l).is_some());
            if next.and_then(header).is_some() {
                return Err(FORM);
            }
            setting = format!("{start} {}", next.unwrap_or_default().trim());
        }
        let (name, value) = setting.split_once('=').ok_or(FORM)?;
        if section.ok_or(FORM)? == "Mount" && name.trim() == "Options" {
            options = Some(value.trim().to_string());
        }
    }
    Ok(print_options(&options.ok_or(FORM)?))
}

/// Whether the line, with no blank before it, is a comment.
fn is_comment(line: &str) -> bool {
    line.starts_with(['#', ';'])
}

/// The path of a line `# <path>` before a unit file or a drop-in.
fn header(line: &str) -> Option<&str> {
    let path = line.strip_prefix("# ")?;
    let is_path = path.starts_with('/')
        && !path.contains([' ', '\t'])
        && (path.ends_with(".mount") || path.ends_with(".conf"));
    is_path.then_some(path)
}
