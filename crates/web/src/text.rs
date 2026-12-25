//! Text that came from a server, made safe to show.
//!
//! The page puts such a text into a text node, so it can never become markup. This function does the
//! rest: signs that nobody can see are written out, and no text is long enough to fill the page.

/// The most characters of a text that the page gets, without the note about the cut.
const MOST: usize = 200;

/// The text with each control character and each character that turns the direction or shows nothing
/// written as `‹U+202E›`. A longer text than [`MOST`] is cut and says so.
pub(crate) fn safe(text: &str) -> String {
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
        if length + wide > MOST {
            return out + " (cut)";
        }
        length += wide;
        out.push_str(&shown);
    }
    out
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
}
