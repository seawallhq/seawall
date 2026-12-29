//! `scan`: the mounts of `/proc/<pid>/mountinfo`, in the order of the file.

use super::{ParseError, id};

const FORM: ParseError = ParseError("the list of the mounts has an unexpected form");

/// One mount. A name in it is bytes, because a folder can have any name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    /// The id of the mount.
    pub id: u32,
    /// The id of the mount that this one is mounted on.
    pub parent: u32,
    /// The major and the minor device number.
    pub device: (u32, u32),
    /// The folder of the file system that this mount shows.
    pub root: Vec<u8>,
    /// The mount point.
    pub folder: Vec<u8>,
    /// The type of the file system.
    pub kind: Vec<u8>,
    /// Whether the mount shows other owners than the file system has. The kernel writes the option
    /// `idmapped` for it.
    pub idmapped: bool,
}

/// The mounts of the file. A line of another form is an error: a mount that nobody saw could hide a
/// folder.
pub fn mounts(text: &[u8]) -> Result<Vec<Mount>, ParseError> {
    let text = text.strip_suffix(b"\n").unwrap_or(text);
    text.split(|&c| c == b'\n').map(mount).collect()
}

/// `<id> <parent> <major>:<minor> <root> <mount point> <options> [<optional field>...] - <type> ...`.
/// The source after the type can be empty, so nothing after the type is read.
fn mount(line: &[u8]) -> Result<Mount, ParseError> {
    let mut fields = line.split(|&c| c == b' ');
    let mut next = || fields.next().filter(|f| !f.is_empty()).ok_or(FORM);
    let own = number(next()?)?;
    let parent = number(next()?)?;
    let device = next()?;
    let colon = device.iter().position(|&c| c == b':').ok_or(FORM)?;
    let device = (number(&device[..colon])?, number(&device[colon + 1..])?);
    let (root, folder) = (unescaped(next()?)?, unescaped(next()?)?);
    let idmapped = next()?.split(|&c| c == b',').any(|o| o == b"idmapped");
    while next()? != b"-" {}
    let kind = unescaped(next()?)?;
    if !folder.starts_with(b"/") {
        return Err(FORM);
    }
    Ok(Mount {
        id: own,
        parent,
        device,
        root,
        folder,
        kind,
        idmapped,
    })
}

fn number(field: &[u8]) -> Result<u32, ParseError> {
    std::str::from_utf8(field).ok().and_then(id).ok_or(FORM)
}

/// The bytes of a name. The kernel writes a blank, a tab, a line feed, a backslash and a `#` as a
/// backslash and three octal digits.
fn unescaped(field: &[u8]) -> Result<Vec<u8>, ParseError> {
    let mut bytes = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((&first, tail)) = rest.split_first() {
        rest = match (first, tail) {
            (
                b'\\',
                [
                    a @ b'0'..=b'3',
                    b @ b'0'..=b'7',
                    c @ b'0'..=b'7',
                    after @ ..,
                ],
            ) => {
                bytes.push((a - b'0') * 64 + (b - b'0') * 8 + (c - b'0'));
                after
            }
            (b'\\', _) => return Err(FORM),
            _ => {
                bytes.push(first);
                tail
            }
        };
    }
    Ok(bytes)
}
