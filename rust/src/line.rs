//! The one line that a program needs: where idp is, how to recognise it, and,
//! if wanted, a pairing key that works once
//! (`specs/012-pairing/contracts/http.md` in `jean/idp`).

use std::fmt::Write;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use url::{Host, Url, form_urlencoded};

use crate::web::{clean, safe};
use crate::{Secret, Wrong};

/// Bytes of a pairing key.
const KEY: std::ops::RangeInclusive<usize> = 20..=200;

/// Printing it shows no key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Line {
    /// As it stands in all tokens.
    pub issuer: String,
    /// Where programs ask.
    pub at: String,
    /// SHA-256 of the certificates of idp's own CA: one, and the next while it
    /// is changed. None on this machine.
    pub ca: Vec<[u8; 32]>,
    pub key: Option<Secret>,
}

const WRONG: &str = "the line: ";

fn wrong<T>(why: &str) -> Result<T, Wrong> {
    Err(Wrong(format!("{WRONG}{why}")))
}

impl Wrong {
    /// If it is a line that cannot be read, and no other trouble with it: which
    /// part is wrong, without its content.
    #[must_use]
    pub fn line(&self) -> Option<&str> {
        self.0.strip_prefix(WRONG)
    }
}

fn once<T>(field: &mut Option<T>, name: &str, value: T) -> Result<(), Wrong> {
    match field.replace(value) {
        None => Ok(()),
        Some(_) => wrong(&format!("{name} stands there twice")),
    }
}

/// A name with or without a port, and nothing else.
fn place(value: &str) -> Option<String> {
    let url = Url::parse(&format!("https://{value}")).ok()?;
    let mut again = match url.host()? {
        Host::Ipv6(ip) => format!("[{ip}]"),
        other => other.to_string(),
    };
    if let Some(port) = url.port() {
        let _ = write!(again, ":{port}");
    }
    value
        .trim_end_matches(":443")
        .eq_ignore_ascii_case(&again)
        .then(|| format!("https://{again}"))
}

fn fingerprint(value: &str) -> Option<[u8; 32]> {
    URL_SAFE_NO_PAD.decode(value).ok()?.try_into().ok()
}

fn is_key(value: &str) -> bool {
    let letter = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    value.starts_with("idpp_") && KEY.contains(&value.len()) && value.bytes().all(letter)
}

impl Line {
    /// The mistake names the part and never its content.
    pub fn read(text: &str) -> Result<Line, Wrong> {
        let text = text.trim();
        if text.is_empty() {
            return wrong("it is empty");
        }
        let Some(url) = Url::parse(text).ok().filter(Url::has_host) else {
            return wrong("it does not begin with an address");
        };
        if !safe(&url) {
            return wrong("it needs https (http only on this machine)");
        }
        let login = !url.username().is_empty() || url.password().is_some();
        if url.path() != "/" || url.query().is_some() || login {
            return wrong("only the address of idp stands before #");
        }
        let here = url.scheme() == "http";
        let parts = url.fragment().unwrap_or_default();
        if parts.is_empty() && !here {
            return wrong(
                "nothing stands behind #; copy it whole, and in a shell put it in quotes",
            );
        }
        let (mut at, mut ca, mut key) = (None, vec![], None);
        for (name, value) in form_urlencoded::parse(parts.as_bytes()) {
            match &*name {
                "at" => match place(&value) {
                    Some(place) => once(&mut at, "at", place)?,
                    None => return wrong("at is no name with a port"),
                },
                "ca" => match fingerprint(&value) {
                    Some(_) if ca.len() == 2 => return wrong("ca stands there more than twice"),
                    Some(print) => ca.push(print),
                    None => return wrong("ca is no fingerprint"),
                },
                "key" if is_key(&value) => once(&mut key, "key", Secret::from(value))?,
                "key" => return wrong("key is no pairing key"),
                other => return wrong(&format!("this kit does not know {:?}", clean(other))),
            }
        }
        let issuer = url.origin().ascii_serialization();
        if here {
            if at.is_some() || !ca.is_empty() {
                return wrong("with http there is only key behind #");
            }
            at = Some(issuer.clone());
        } else if at.is_some() && ca.is_empty() {
            return wrong("ca is missing; without it nobody knows whether it is idp that answers");
        }
        match at {
            None => wrong("at is missing"),
            Some(at) => Ok(Line {
                issuer,
                at,
                ca,
                key,
            }),
        }
    }

    /// One that the kit wrote itself: if it is wrong, the store is.
    pub fn kept(text: &str) -> Result<Line, Wrong> {
        Line::read(text).map_err(|e| Wrong(format!("the store: {e}")))
    }

    /// The line again, with the pairing key only if it is still needed.
    pub fn write(&self, with_key: bool) -> String {
        let mut parts = vec![];
        if !self.ca.is_empty() {
            parts.push(format!("at={}", self.at.trim_start_matches("https://")));
        }
        let prints = self.ca.iter();
        parts.extend(prints.map(|print| format!("ca={}", URL_SAFE_NO_PAD.encode(print))));
        if let Some(key) = self.key.as_ref().filter(|_| with_key) {
            parts.push(format!("key={}", key.0));
        }
        format!("{}/#{}", self.issuer, parts.join("&"))
    }

    /// Which pairing key it was, without being one.
    pub fn mark(&self) -> Option<String> {
        let key = self.key.as_ref()?;
        Some(URL_SAFE_NO_PAD.encode(Sha256::digest(&key.0)))
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Case {
        name: String,
        line: String,
        #[serde(default)]
        issuer: String,
        #[serde(default)]
        at: String,
        #[serde(default)]
        key: bool,
        #[serde(default)]
        wrong: String,
    }

    #[test]
    fn cases() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../cases/line.json");
        let all = std::fs::read_to_string(path).unwrap();
        for case in serde_json::from_str::<Vec<Case>>(&all).unwrap() {
            let read = match Line::read(&case.line) {
                Ok(line) => line,
                Err(e) => {
                    assert_eq!(e.to_string(), case.wrong, "{}", case.name);
                    assert!(e.line().is_some_and(|says| case.wrong.ends_with(says)));
                    continue;
                }
            };
            assert_eq!(case.wrong, "", "{}", case.name);
            let told = (&read.issuer, &read.at, read.key.is_some());
            assert_eq!(told, (&case.issuer, &case.at, case.key), "{}", case.name);
            assert_eq!(
                Line::read(&read.write(true)).unwrap(),
                read,
                "{}",
                case.name
            );
            assert!(!read.write(false).contains("idpp_"));
            assert!(!format!("{read:?} {read:#?}").contains("idpp_"));
        }
    }
}
