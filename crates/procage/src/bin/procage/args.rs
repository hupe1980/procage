//! The argument parser: operating-system strings in, typed values out.
//!
//! Arguments are never converted to UTF-8 as a whole, so a path that is not
//! valid UTF-8 reaches the policy byte-exact. Only flag names, and values
//! that are names (targets, relaxations, constructs, hosts), must be UTF-8.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};

/// A usage error: what is wrong, said about one subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Usage {
    /// The subcommand (`""` for the top level).
    pub command: &'static str,
    /// What is wrong.
    pub message: String,
}

impl Usage {
    pub fn new(command: &'static str, message: impl Into<String>) -> Usage {
        Usage {
            command,
            message: message.into(),
        }
    }
}

/// One argument as the parser sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arg {
    /// `--name`, `--name=value` or `-x`: the name with its dashes, and the
    /// value written after `=`.
    Flag(String, Option<OsString>),
    /// An operand.
    Value(OsString),
    /// `--`: the end of the flags.
    End,
}

/// The arguments left to read.
#[derive(Debug, Clone)]
pub struct Args {
    rest: VecDeque<OsString>,
    command: &'static str,
}

impl Args {
    pub fn new(args: impl IntoIterator<Item = OsString>) -> Args {
        Args {
            rest: args.into_iter().collect(),
            command: "",
        }
    }

    /// The subcommand usage errors are reported for.
    pub fn set_command(&mut self, command: &'static str) {
        self.command = command;
    }

    pub fn usage(&self, message: impl Into<String>) -> Usage {
        Usage::new(self.command, message)
    }

    /// The next argument, or `None` at the end.
    pub fn next_arg(&mut self) -> Result<Option<Arg>, Usage> {
        let Some(arg) = self.rest.pop_front() else {
            return Ok(None);
        };
        let bytes = arg.as_bytes();
        if bytes == b"--" {
            return Ok(Some(Arg::End));
        }
        if bytes.len() > 2 && bytes.starts_with(b"--") {
            let (name, value) = match bytes.iter().position(|&b| b == b'=') {
                Some(i) => (
                    &bytes[..i],
                    Some(OsString::from_vec(bytes[i + 1..].to_vec())),
                ),
                None => (bytes, None),
            };
            let name = std::str::from_utf8(name)
                .map_err(|_| self.usage(format!("unknown flag {}", lossy(&arg))))?;
            return Ok(Some(Arg::Flag(name.to_string(), value)));
        }
        if bytes.len() == 2 && bytes[0] == b'-' && bytes[1] != b'-' {
            return Ok(Some(Arg::Flag(
                String::from_utf8_lossy(bytes).into_owned(),
                None,
            )));
        }
        if bytes.len() > 2 && bytes[0] == b'-' && bytes[1] != b'-' {
            return Err(self.usage(format!(
                "unknown flag {} (flags are not combined; write each on its own)",
                lossy(&arg)
            )));
        }
        Ok(Some(Arg::Value(arg)))
    }

    /// The value of `flag`: written after `=`, or the next argument. A next
    /// argument that is itself a flag is not taken (write `--flag=-x` for a
    /// value that starts with a dash).
    pub fn value(&mut self, flag: &str, inline: Option<OsString>) -> Result<OsString, Usage> {
        if let Some(value) = inline {
            return Ok(value);
        }
        match self.rest.front() {
            Some(next) if next.as_bytes() == b"-" || !next.as_bytes().starts_with(b"-") => {
                Ok(self.rest.pop_front().unwrap_or_default())
            }
            _ => Err(self.usage(format!("{flag} needs a value"))),
        }
    }

    /// The value of `flag` as text.
    pub fn text(&mut self, flag: &str, inline: Option<OsString>) -> Result<String, Usage> {
        let value = self.value(flag, inline)?;
        value
            .into_string()
            .map_err(|v| self.usage(format!("{flag}: {} is not UTF-8 text", lossy(&v))))
    }

    /// That `flag` takes no value.
    pub fn no_value(&self, flag: &str, inline: Option<OsString>) -> Result<(), Usage> {
        match inline {
            None => Ok(()),
            Some(_) => Err(self.usage(format!("{flag} takes no value"))),
        }
    }

    /// Everything after `--`, untouched.
    pub fn take_rest(&mut self) -> Vec<OsString> {
        self.rest.drain(..).collect()
    }

    /// An unknown flag.
    pub fn unknown(&self, flag: &str) -> Usage {
        self.usage(format!("unknown flag {flag}"))
    }
}

/// An argument for a message.
pub fn lossy(arg: &OsStr) -> String {
    crate::out::escape(&arg.to_string_lossy())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&[u8]]) -> Args {
        Args::new(list.iter().map(|a| OsString::from_vec(a.to_vec())))
    }

    #[test]
    fn flags_values_and_the_end() {
        let mut a = args(&[
            b"--read",
            b"/x",
            b"--write=/y",
            b"-p",
            b"-",
            b"--",
            b"--read",
        ]);
        assert_eq!(
            a.next_arg().unwrap(),
            Some(Arg::Flag("--read".into(), None))
        );
        assert_eq!(a.value("--read", None).unwrap(), "/x");
        let Some(Arg::Flag(name, inline)) = a.next_arg().unwrap() else {
            panic!()
        };
        assert_eq!(
            (name.as_str(), a.value("--write", inline).unwrap()),
            ("--write", "/y".into())
        );
        assert_eq!(a.next_arg().unwrap(), Some(Arg::Flag("-p".into(), None)));
        assert_eq!(a.value("-p", None).unwrap(), "-");
        assert_eq!(a.next_arg().unwrap(), Some(Arg::End));
        assert_eq!(a.take_rest(), vec![OsString::from("--read")]);
    }

    #[test]
    fn a_path_that_is_not_utf8_stays_byte_exact() {
        let mut a = args(&[b"--write", b"/tmp/\xff\xfe"]);
        a.next_arg().unwrap();
        let v = a.value("--write", None).unwrap();
        assert_eq!(v.as_bytes(), b"/tmp/\xff\xfe");
    }

    #[test]
    fn a_missing_value_is_named() {
        let mut a = args(&[b"--read", b"--write", b"/x"]);
        a.set_command("run");
        a.next_arg().unwrap();
        let err = a.value("--read", None).unwrap_err();
        assert_eq!(err, Usage::new("run", "--read needs a value"));
        let mut a = args(&[b"-pC"]);
        assert!(a.next_arg().is_err());
    }
}
