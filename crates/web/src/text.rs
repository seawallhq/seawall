//! Text that came from a server, made safe to show.
//!
//! The page puts such a text into a text node, so it can never become markup. This function does the
//! rest: signs that nobody can see are written out, and no text is long enough to fill the page.

/// The most characters of a text that the page gets, without the note about the cut.
const MOST: usize = 200;
/// The most lines of one value.
const MOST_LINES: usize = 40;
/// The most characters of all lines of one value.
const MOST_VALUE: usize = 2_000;

/// The text with each control character and each character that turns the direction or shows nothing
/// written as `‹U+202E›`. A longer text than [`MOST`] is cut and says so.
pub(crate) fn safe(text: &str) -> String {
    let (shown, whole) = safe_to(text, MOST);
    if whole { shown } else { shown + " (cut)" }
}

/// The lines of a value, each one safe to show, and whether they are the whole value. It gives at
/// most [`MOST_LINES`] lines with [`MOST_VALUE`] characters together.
pub(crate) fn lines(value: &str) -> (Vec<String>, bool) {
    let mut left = MOST_VALUE;
    let mut out = Vec::new();
    // A line end at the end of the value begins no line.
    let mut rest = value.strip_suffix('\n').unwrap_or(value).split('\n');
    for line in rest.by_ref().take(MOST_LINES) {
        let (shown, whole) = safe_to(line, left);
        left -= shown.chars().count();
        out.push(shown);
        if !whole {
            return (out, false);
        }
    }
    (out, rest.next().is_none())
}

/// The text with its hidden characters written out, up to `most` characters, and whether that is the
/// whole text.
fn safe_to(text: &str, most: usize) -> (String, bool) {
    let mut out = String::new();
    let mut length = 0;
    for c in text.chars() {
        let (shown, wide) = if hides(c) {
            let shown = format!("‹U+{:04X}›", u32::from(c));
            let wide = shown.chars().count();
            (shown, wide)
        } else {
            (c.to_string(), 1)
        };
        if length + wide > most {
            return (out, false);
        }
        length += wide;
        out.push_str(&shown);
    }
    (out, true)
}

/// Whether a person cannot see the character, or it changes how the text around it looks.
fn hides(c: char) -> bool {
    c.is_control()
        || matches!(
            u32::from(c),
            0x00AD
                | 0x034F
                | 0x061C
                | 0x115F..=0x1160
                | 0x17B4..=0x17B5
                | 0x180B..=0x180F
                | 0x200B..=0x200F
                | 0x2028..=0x202E
                | 0x2060..=0x206F
                | 0x3164
                | 0xFE00..=0xFE0F
                | 0xFEFF
                | 0xFFA0
                | 0xFFF0..=0xFFFB
                | 0xE0000..=0xE0FFF
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sign that nobody sees changes what a person reads, or one long text hides all others.
    #[test]
    fn a_text_shows_what_it_holds() {
        for (text, wanted) in [
            ("/etc/shadow", "/etc/shadow"),
            ("Zoë 日本 <b>&amp;", "Zoë 日本 <b>&amp;"),
            (
                "backup\u{202E}hs.lru\u{202C}",
                "backup‹U+202E›hs.lru‹U+202C›",
            ),
            ("\u{2066}a\u{200F}\u{061C}", "‹U+2066›a‹U+200F›‹U+061C›"),
            (
                "a\nb\t\0\u{1b}[2J\u{85}",
                "a‹U+000A›b‹U+0009›‹U+0000›‹U+001B›[2J‹U+0085›",
            ),
            (
                "ad\u{200B}min\u{FEFF}\u{E0041}",
                "ad‹U+200B›min‹U+FEFF›‹U+E0041›",
            ),
        ] {
            assert_eq!(safe(text), wanted);
        }
        let whole = "é".repeat(MOST);
        assert_eq!(safe(&whole), whole);
        assert_eq!(safe(&"é".repeat(1024 * 1024)), whole + " (cut)");
        // A sign that is written out counts with its whole length, and is never cut in two.
        assert_eq!(
            safe(&"\u{202E}".repeat(1000)),
            "‹U+202E›".repeat(MOST / 8) + " (cut)"
        );
    }

    /// A long value fills the page, or a line end is shown as a number.
    #[test]
    fn a_value_is_shown_as_lines() {
        let of = |value: &str| {
            let (lines, whole) = lines(value);
            (lines.join("|"), whole)
        };
        for (value, wanted, whole) in [
            ("", "", true),
            ("no", "no", true),
            ("a\n\n  b\u{202E}\n", "a||  b‹U+202E›", true),
            (&"x\n".repeat(40), &["x"; 40].join("|"), true),
            (&"x\n".repeat(41), &["x"; 40].join("|"), false),
            (&"é".repeat(2_001), &"é".repeat(2_000), false),
        ] {
            assert_eq!(of(value), (wanted.to_string(), whole));
        }
        let (lines, whole) = lines(&("y".repeat(1_500) + "\n").repeat(3));
        let long: Vec<usize> = lines.iter().map(String::len).collect();
        assert_eq!((long, whole), (vec![1_500, 500], false));
    }
}
