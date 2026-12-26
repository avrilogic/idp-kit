//! Signs people in, and up, with an OpenID Connect provider: authorization code
//! flow with PKCE, state and nonce.
//!
//! The kit says who came back and decides nothing else. Accounts, sessions,
//! cookies, pages and the database are the service's.
//!
//! ```no_run
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use idp_kit::{Provider, Settings, Wish};
//!
//! let provider = Provider::new(Settings {
//!     issuer: "https://id.example".into(),
//!     client_id: "my-service".into(),
//!     client_secret: "from a file".into(),
//!     redirect: "https://my-service.example/auth/idp/callback".into(),
//! })?;
//!
//! let (address, trip) = provider.begin(Wish::SignIn).await?;
//! // Keep `trip` on this side, under a random cookie of this browser, for a
//! // quarter of an hour, and send the browser to `address`.
//!
//! // Later, in the callback: take the trip that belongs to the cookie, once.
//! let person = provider.finish(&trip, "code=…&state=…&iss=…").await?;
//! // `person.issuer` and `person.subject` together are the person. The address
//! // is not: it can be given to somebody else.
//! # Ok(())
//! # }
//! ```
//!
//! With [idp](https://code.jeanavril.com/jean/idp) a program can connect itself,
//! by one line instead of all these settings: [`Idp`].

pub mod guard;
mod idp;
mod key;
mod line;
mod provider;
pub mod rights;
#[cfg(feature = "testing")]
pub mod testing;
mod token;
mod web;

use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

pub use idp::{About, Accounts, Idp, KeyStore, State, Trouble, Why};
pub use provider::Provider;

/// Where the provider is and who the service is there.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The provider's address as it names itself.
    pub issuer: String,
    /// The service's name at the provider.
    pub client_id: String,
    /// The service's password at the provider.
    pub client_secret: Secret,
    /// The service's own address for the way back, as registered there.
    pub redirect: String,
}

/// A text that cannot be printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl<T: Into<String>> From<T> for Secret {
    fn from(s: T) -> Self {
        Secret(s.into())
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

/// What the person wants to do at the provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wish {
    /// Sign in; whoever is signed in there comes straight back.
    SignIn,
    /// Open an account there, if there is none yet.
    SignUp,
    /// Sign in there again, though they may be signed in: before linking.
    Again,
}

/// What the service keeps between sending the browser away and its coming back.
/// Never in the browser.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trip {
    /// Returns with the answer.
    pub state: String,
    /// Returns inside the ID token.
    pub nonce: String,
    /// Proves that whoever redeems the code also began.
    pub verifier: String,
}

impl fmt::Debug for Trip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Trip(***)")
    }
}

/// Who came back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    /// The provider; together with `subject` the only thing to know a person by.
    pub issuer: String,
    /// The person there. Never changes, never given to anybody else.
    pub subject: String,
    /// Only if the provider says that it is confirmed.
    pub email: Option<String>,
    /// For showing.
    pub name: Option<String>,
}

/// Nobody is signed in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// What to tell the person.
    pub kind: Kind,
    /// For the log only: parts of it come from outside.
    pub reason: String,
}

/// What a page can say about a [`Refusal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The person turned back at the provider.
    Cancelled,
    /// The provider cannot be used at the moment.
    Unavailable,
    /// The answer does not hold; begin anew.
    Invalid,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for Refusal {}

/// One line for the program's log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// Somebody should look at it.
    pub trouble: bool,
    /// Without a line break. Parts of it may come from outside.
    pub text: String,
}

/// Where the lines go.
pub type Log = Arc<dyn Fn(Line) + Send + Sync>;

/// A setting that cannot work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wrong(String);

impl fmt::Display for Wrong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Wrong {}

/// `next` if it is a path of this site, else "/": anything else would send
/// people from the sign-in to somebody's page.
pub fn own_path(next: &str) -> &str {
    // Browsers drop tabs and line breaks and read \ as /, so "/<tab>/other.site"
    // would leave this site too.
    let strange = next.contains(|c: char| c.is_control() || c == '\\');
    if strange || !next.starts_with('/') || next.starts_with("//") || next.len() > 2000 {
        return "/";
    }
    next
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Servers run on several threads; that this compiles is the test.
    #[test]
    fn works_on_several_threads() {
        fn send<T: Send>(_: T) {}
        let provider = Provider::new(Settings {
            issuer: "https://id.example".into(),
            client_id: "service".into(),
            client_secret: "geheim".into(),
            redirect: "https://service.example/back".into(),
        })
        .unwrap();
        let trip = Trip {
            state: String::new(),
            nonce: String::new(),
            verifier: String::new(),
        };
        send(provider.begin(Wish::SignIn));
        send(provider.finish(&trip, ""));
    }

    #[test]
    fn secrets_are_not_printed() {
        let settings = Settings {
            issuer: "https://id.example".into(),
            client_id: "service".into(),
            client_secret: "geheim".into(),
            redirect: "https://service.example/back".into(),
        };
        let trip = Trip {
            state: "geheim".into(),
            nonce: "geheim".into(),
            verifier: "geheim".into(),
        };
        let provider = Provider::new(settings.clone()).unwrap();
        for text in [
            format!("{settings:?} {settings:#?}"),
            format!("{trip:?} {trip:#?}"),
            format!("{provider:?}"),
        ] {
            assert!(!text.contains("geheim"), "{text}");
        }
    }
}
