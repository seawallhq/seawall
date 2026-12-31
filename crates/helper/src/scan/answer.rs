//! The lines of a scan, with a limit for each class and for the groups of lines within a class.
//!
//! A user can make many files. So each class has room of its own, and within `setuid` and `home_file` the
//! lines that a user can add have only a part of it.

use protocol::facts::{
    HOME_KINDS, LEFT_OUT, MAX_CLASS_LINES, MAX_LEFT_OUT, MAX_LEFT_OUT_BYTES, SCAN_CLASSES, escape,
};
use sha2::{Digest, Sha256};

/// A part of the lines of a class: at most the room of the class divided by the number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Part {
    /// Which part of the class it is. A line can be in more than one.
    pub(super) id: &'static str,
    /// The room of the class goes into this many pieces, and the part has one.
    pub(super) share: usize,
}

/// The setuid files with no package.
pub(super) const NO_PACKAGE_FILES: Part = Part {
    id: "none",
    share: 2,
};
/// Those of them that root does not own.
pub(super) const USER_FILES: Part = Part {
    id: "user",
    share: 4,
};

/// The part of a kind of `home_file`.
pub(super) fn of_kind(kind: &'static str) -> Part {
    Part {
        id: kind,
        share: HOME_KINDS.len(),
    }
}

/// Lines and their bytes, line feeds included.
#[derive(Debug, Clone, Copy, Default)]
struct Size {
    lines: usize,
    bytes: usize,
}

struct Class {
    name: &'static str,
    text: String,
    printed: Size,
    parts: Vec<(&'static str, Size)>,
    count: u32,
    sum: Sha256,
}

/// The answer of a scan while the walk goes on.
pub(super) struct Answer {
    classes: Vec<Class>,
    /// The section with the mounts that the walk leaves out.
    left_out: String,
    /// The most lines and bytes of a class.
    room: Size,
    /// A line did not print because of its bytes.
    cut: bool,
}

impl Answer {
    /// An answer of at most `bytes` bytes, with its last line feed. `left_out` has the mounts that the walk
    /// leaves out.
    pub(super) fn new(bytes: usize, left_out: &[Vec<u8>]) -> Self {
        let left_out = section(left_out);
        let fixed: usize = SCAN_CLASSES
            .map(|class| end_of(class, u32::MAX, "").len() + 64)
            .iter()
            .sum();
        let left = bytes.saturating_sub(fixed + left_out.len() + "incomplete output_limit\n".len());
        let room = Size {
            lines: MAX_CLASS_LINES,
            bytes: left / SCAN_CLASSES.len(),
        };
        let class = |name| Class {
            name,
            text: String::new(),
            printed: Size::default(),
            parts: Vec::new(),
            count: 0,
            sum: Sha256::new(),
        };
        Self {
            classes: SCAN_CLASSES.map(class).into(),
            left_out,
            room,
            cut: false,
        }
    }

    /// Adds a line with these fields to the class. A line that finds no room in the class or in one of its
    /// parts does not print, and it counts.
    pub(super) fn add(&mut self, class: &str, parts: &[Part], fields: &str) {
        let Some(class) = self.classes.iter_mut().find(|c| c.name == class) else {
            return;
        };
        let line = format!("{} {fields}\n", class.name);
        class.count = class.count.saturating_add(1);
        class.sum.update(&line);
        for part in parts {
            if !class.parts.iter().any(|(id, _)| *id == part.id) {
                class.parts.push((part.id, Size::default()));
            }
        }
        let share = |id: &str| {
            parts
                .iter()
                .find(|part| part.id == id)
                .map(|part| part.share)
        };
        let used = class
            .parts
            .iter()
            .filter_map(|(id, size)| Some((share(id)?, *size)));
        let used: Vec<(usize, Size)> = used.chain([(1, class.printed)]).collect();
        if used
            .iter()
            .any(|(share, size)| size.lines >= self.room.lines / share)
        {
            return;
        }
        let over =
            |(share, size): &(usize, Size)| size.bytes + line.len() > self.room.bytes / share;
        if used.iter().any(over) {
            self.cut = true;
            return;
        }
        let parts = class.parts.iter_mut().filter(|(id, _)| share(id).is_some());
        for size in parts.map(|(_, size)| size).chain([&mut class.printed]) {
            size.lines += 1;
            size.bytes += line.len();
        }
        class.text.push_str(&line);
    }

    /// Whether the class has a line, printed or not.
    pub(super) fn has(&self, class: &str) -> bool {
        self.classes.iter().any(|c| c.name == class && c.count > 0)
    }

    /// The whole answer without its last line feed.
    pub(super) fn text(self, late: bool) -> String {
        let last = if late {
            "incomplete deadline"
        } else if self.has("unread") {
            "incomplete unreadable"
        } else if self.cut {
            "incomplete output_limit"
        } else {
            "complete"
        };
        let mut text = String::new();
        for class in self.classes {
            text += &class.text;
            text += &end_of(class.name, class.count, &hex(&class.sum.finalize()));
        }
        text + &self.left_out + last
    }
}

/// The lines of the left-out mounts, and the line that counts them all. A path that finds no room does not
/// print, and it counts.
fn section(paths: &[Vec<u8>]) -> String {
    let (mut text, mut printed) = (String::new(), 0);
    for path in paths {
        let line = format!("{LEFT_OUT} {}\n", escape(path));
        if printed < MAX_LEFT_OUT && text.len() + line.len() <= MAX_LEFT_OUT_BYTES {
            text += &line;
            printed += 1;
        }
    }
    text + &format!("count {LEFT_OUT} {}\n", paths.len())
}

/// The two lines after the lines of a class.
fn end_of(class: &str, count: u32, sum: &str) -> String {
    format!("count {class} {count}\nsha256 {class} {sum}\n")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
