//! A configured key or password that reads like a string but never prints.

use std::fmt;
use std::ops::Deref;

use serde::Deserialize;

/// A key or password from the configuration. It derefs to `str`, so code that
/// needs it says so (`.as_deref()`, `&*secret`), but `Debug` prints
/// `"<redacted>"`: a configuration section logged or rendered with `{:?}` never
/// shows it. Code that must tell two keys apart (a reload signature) compares
/// the secrets themselves, not their `Debug` output.
#[derive(Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    /// The secret itself.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Deref for Secret {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl From<String> for Secret {
    fn from(s: String) -> Self {
        Secret(s)
    }
}

impl From<&str> for Secret {
    fn from(s: &str) -> Self {
        Secret(s.to_string())
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"<redacted>\"")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Deserialize)]
    struct Section {
        key: Option<Secret>,
    }

    #[test]
    fn a_secret_reads_as_a_string_and_never_prints() {
        let s: Section = toml::from_str("key = \"hunter2\"").unwrap();
        assert_eq!(s.key.as_deref(), Some("hunter2"));
        let shown = format!("{s:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("<redacted>"));
    }
}
