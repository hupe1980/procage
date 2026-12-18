//! Output: escaping for the terminal, JSON helpers, and errors.

use std::io::{self, Write};

use serde_json::{Value, json};

/// `text` with every control character escaped (`\xNN`; C1 controls as
/// `\u{NN}`), so text a caged command chose cannot move the cursor, erase
/// a line or end one.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c if (0x80..0xa0).contains(&(c as u32)) => {
                out.push_str(&format!("\\u{{{:02x}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// A path as the policy format writes it: a string when the bytes are
/// UTF-8, otherwise an array of byte values.
pub fn path_json(bytes: &[u8]) -> Value {
    match std::str::from_utf8(bytes) {
        Ok(text) => json!(text),
        Err(_) => json!(bytes),
    }
}

/// A path for a human, escaped (invalid UTF-8 as replacement characters).
pub fn path_text(bytes: &[u8]) -> String {
    escape(&String::from_utf8_lossy(bytes))
}

/// Writes `text` to standard output. A reader that went away (`| head`)
/// ends the output quietly: the standard library ignores `SIGPIPE`.
pub fn print(text: &str) {
    let mut out = io::stdout().lock();
    let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
}

/// Writes one JSON document (pretty) and a newline to standard output.
pub fn print_json(value: &Value) {
    let mut text = serde_json::to_string_pretty(value).unwrap_or_default();
    text.push('\n');
    print(&text);
}

/// Writes `text` to standard error.
pub fn eprint(text: &str) {
    let mut err = io::stderr().lock();
    let _ = err.write_all(text.as_bytes()).and_then(|()| err.flush());
}

/// A failure the command reports: the message (one or more lines) and the
/// library's hint, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub message: String,
    pub hint: Option<String>,
}

impl Failure {
    pub fn new(message: impl Into<String>) -> Failure {
        Failure {
            message: message.into(),
            hint: None,
        }
    }

    pub fn hint(mut self, hint: Option<String>) -> Failure {
        self.hint = hint;
        self
    }

    /// The failure of a library error: `{:#}` (one item per line) and its
    /// hint, without repeating the hint the alternate form already ends
    /// with.
    pub fn of_error(error: &dyn std::fmt::Display, hint: Option<String>) -> Failure {
        let mut message = format!("{error:#}");
        if let Some(hint) = &hint {
            let line = format!("hint: {hint}");
            if let Some(stripped) = message.strip_suffix(&line) {
                message = stripped.trim_end().to_string();
            }
        }
        Failure { message, hint }
    }

    /// As text for standard error: `procage[ COMMAND]: message`, then
    /// `hint: …`.
    pub fn render(&self, command: &str) -> String {
        let prefix = if command.is_empty() {
            "procage".to_string()
        } else {
            format!("procage {command}")
        };
        let mut out = format!("{prefix}: {}\n", self.message);
        if let Some(hint) = &self.hint {
            out.push_str(&format!("hint: {hint}\n"));
        }
        out
    }

    pub fn json(&self) -> Value {
        json!({"message": self.message, "hint": self.hint})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_characters_are_escaped() {
        assert_eq!(escape("a\x1b[2K\rb\n"), "a\\x1b[2K\\x0db\\x0a");
        assert_eq!(escape("\u{9b}x\u{7f}"), "\\u{9b}x\\x7f");
        assert_eq!(escape("é/ok"), "é/ok");
        assert_eq!(escape("a\\x1b"), "a\\\\x1b");
    }

    #[test]
    fn paths_follow_the_policy_format() {
        assert_eq!(path_json(b"/w"), json!("/w"));
        assert_eq!(path_json(b"/\xff"), json!([47, 255]));
    }

    #[test]
    fn a_hint_is_not_printed_twice() {
        struct E;
        impl std::fmt::Display for E {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("it failed\nhint: do this")
            }
        }
        let f = Failure::of_error(&E, Some("do this".into()));
        assert_eq!(f.render("run"), "procage run: it failed\nhint: do this\n");
    }
}
