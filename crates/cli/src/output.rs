//! The output of a command: `Outcome`, its text lines or its one `--json` line, and the
//! fingerprint line at the end.

use std::io::{self, Write};

use serde_json::{Map, Value};

/// The result of a command, before it is printed.
#[derive(Debug)]
pub(crate) struct Outcome {
    /// The JSON object without `fingerprint`. It always has `ok`.
    pub(crate) json: Map<String, Value>,
    /// The text lines for standard output, before the fingerprint line.
    pub(crate) lines: Vec<String>,
    /// The text for standard error, printed as `seawall: <text>`.
    pub(crate) error_text: Option<String>,
    /// The latest fingerprint, when the command learnt it.
    pub(crate) fingerprint: Option<String>,
    /// The exit code.
    pub(crate) code: u8,
}

/// Prints one line on standard output while a command still runs. As at the end of a command, a
/// closed standard output is no error.
pub(crate) fn print_line(text: &str) {
    let _ = writeln!(io::stdout().lock(), "{text}");
}

/// The JSON text with each character outside printable ASCII as `\uXXXX`. Such a character stands
/// only inside a string, so the value stays the same.
pub(crate) fn ascii(json: &str) -> String {
    let mut text = String::with_capacity(json.len());
    for c in json.chars() {
        if (' '..='~').contains(&c) {
            text.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                text.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    text
}

impl Outcome {
    pub(crate) fn success(
        fields: Vec<(&str, Value)>,
        lines: Vec<String>,
        fingerprint: Option<String>,
    ) -> Self {
        let mut json = Map::new();
        json.insert("ok".into(), Value::Bool(true));
        for (key, value) in fields {
            json.insert(key.into(), value);
        }
        Outcome {
            json,
            lines,
            error_text: None,
            fingerprint,
            code: 0,
        }
    }

    pub(crate) fn failure(error: &str, detail: String, fingerprint: Option<String>) -> Self {
        let mut json = Map::new();
        json.insert("ok".into(), Value::Bool(false));
        json.insert("error".into(), Value::from(error));
        json.insert("detail".into(), Value::from(detail.as_str()));
        Outcome {
            json,
            lines: Vec::new(),
            error_text: Some(format!("{error}: {detail}")),
            fingerprint,
            code: 1,
        }
    }

    /// The JSON line: the object with any missing `error` and `detail` set to null, and
    /// `fingerprint` the fingerprint or null. The line is printable ASCII, so no text in it can
    /// change what a terminal shows.
    pub(crate) fn json_line(&self) -> String {
        let mut json = self.json.clone();
        for key in ["error", "detail"] {
            json.entry(key).or_insert(Value::Null);
        }
        json.insert(
            "fingerprint".into(),
            self.fingerprint.as_deref().map_or(Value::Null, Value::from),
        );
        ascii(&Value::Object(json).to_string())
    }

    pub(crate) fn print(&self, as_json: bool) {
        let mut out = io::stdout().lock();
        // A closed standard output leaves nothing to report the error to.
        if as_json {
            let _ = writeln!(out, "{}", self.json_line());
            return;
        }
        if let Some(text) = &self.error_text {
            eprintln!("seawall: {text}");
        }
        for line in &self.lines {
            let _ = writeln!(out, "{line}");
        }
        let _ = writeln!(
            out,
            "fingerprint: {}",
            self.fingerprint.as_deref().unwrap_or("unknown")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_json_line_is_printable_ascii_with_the_same_value() {
        let detail = "a\n\u{1b}[2K\u{7f}\u{9b}\u{202e}é😀";
        let line = Outcome::failure("bad_response", detail.into(), None).json_line();
        assert!(line.chars().all(|c| (' '..='~').contains(&c)), "{line:?}");
        let json: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(json["detail"], detail);
    }
}
