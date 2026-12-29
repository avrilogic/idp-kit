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

#[cfg(feature = "channel")]
pub mod channel;
pub mod guard;
mod idp;
mod key;
mod line;
mod provider;
mod public;
pub mod rights;
#[cfg(feature = "testing")]
pub mod testing;
mod token;
mod typed;
pub mod watch;
mod web;

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

pub use idp::{About, Accounts, Connection, Idp, KeyStore, State, Trouble, Why, usable};
pub use provider::Provider;
pub use typed::{Change, Changed, Password, Typed, Typing};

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

impl Secret {
    /// The text itself, for whoever has to send or keep it.
    #[must_use]
    pub fn reveal(&self) -> &str {
        &self.0
    }
}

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Wish {
    /// Sign in; whoever is signed in there comes straight back.
    SignIn,
    /// Open an account there, if there is none yet.
    SignUp,
    /// Sign in there again, though they may be signed in: before linking.
    Again,
    /// Hand an account that the program keeps itself over to idp, if the person
    /// says yes to it there. They come back with [`Purpose::Move`], and only
    /// then it is so.
    Move(Moving),
    /// Take it back: the program keeps the account itself again.
    Separate {
        /// The [`Person::subject`] of the account. Only they can come back from
        /// this trip, with [`Purpose::Separate`], having signed in there anew.
        subject: String,
    },
}

impl Wish {
    /// The wish with an address that the sign-in page fills in. It proves
    /// nothing: somebody else may come back.
    #[must_use]
    pub fn hint(self, address: impl Into<String>) -> Hinted {
        Hinted {
            wish: self,
            hint: address.into(),
        }
    }
}

/// A [`Wish`], maybe with an address to fill in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hinted {
    wish: Wish,
    hint: String,
}

impl From<Wish> for Hinted {
    fn from(wish: Wish) -> Hinted {
        wish.hint("")
    }
}

/// What the program says about an account that moves. What it leaves out, the
/// person fills in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Moving {
    /// The address that the account has here. It is needed only if the person
    /// has no account at idp yet.
    pub email: Option<String>,
    /// What it is called here.
    pub name: Option<String>,
    /// The hash of its password, argon2id or scrypt in the usual text form,
    /// `$argon2id$v=19$m=…`. It counts at idp only after the person has typed
    /// the password there.
    pub hash: Option<Secret>,
    /// The account administers something in the program.
    pub administrative: bool,
}

/// What somebody said yes to at idp, beyond signing in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Purpose {
    /// idp keeps the account that they have here from now on.
    Move,
    /// idp keeps it no more.
    Separate,
}

impl Purpose {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Purpose::Move => "move",
            Purpose::Separate => "separate",
        }
    }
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
    /// Who has to come back, and how: of [`Provider::prove`]. None: whoever
    /// does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proves: Option<Proves>,
    /// What it is for, if not for signing in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<Purpose>,
    /// Who has to come back from [`Wish::Separate`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
}

/// Who has to come back from a [`Trip`], and what they have to show there.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proves {
    /// The person at the provider.
    pub subject: String,
    /// `again`, `second_factor` or `passkey`.
    pub needed: String,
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
    /// What they sign in with there, if the provider says it. It can change
    /// hands.
    pub username: Option<String>,
    /// What they read, such as `de` or `pt-BR`, if they told the provider.
    pub language: Option<String>,
    /// Keep it with the session: the guard asks for it.
    pub signed_in: SignedIn,
    /// The name (`sid`) of the session at the provider that this sign-in belongs
    /// to: keep it with the session, the watch asks for it. Empty: the provider
    /// does not say.
    pub session: String,
    /// How they signed in there (`amr`), such as `pwd` and `otp`. Empty: the
    /// provider does not say.
    pub with: Vec<String>,
    /// What they said yes to there. None: they signed in, and nothing about an
    /// account changes.
    pub purpose: Option<Purpose>,
}

/// When and with what somebody signed in at the provider.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedIn {
    /// In seconds since 1970. None: the provider does not say.
    pub at: Option<i64>,
    /// The `acr` of the token: at idp `1`, `2` or `phr`. Empty: the provider
    /// does not say.
    pub strength: String,
}

impl SignedIn {
    /// For [`Guard::check`](guard::Guard::check), with the address of whoever
    /// asks. None: it is not known for sure.
    #[must_use]
    pub fn now(&self, from: Option<IpAddr>) -> guard::Now {
        guard::Now {
            from,
            signed_in: self.at.map(|at| web::clock().saturating_sub(at)),
            with: match self.strength.as_str() {
                "1" => Some(rights::Factor::Password),
                "2" => Some(rights::Factor::SecondFactor),
                "phr" => Some(rights::Factor::Passkey),
                _ => None,
            },
            ..guard::Now::default()
        }
    }
}

/// Nobody is signed in, and nothing is changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// What to tell the person.
    pub kind: Kind,
    /// For the log only: parts of it come from outside.
    pub reason: String,
    /// A sentence of idp for the person: what is wrong with the new password.
    /// Only with [`Kind::Weak`], and maybe not even then. Show it as text.
    pub tell: Option<String>,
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
    /// Not who had to come back. Nothing changes for the session.
    SomebodyElse,
    /// They are who they had to be, but did not sign in as was asked for: they
    /// may have to add a passkey or an app there first.
    NotEnough,
    /// The provider has not confirmed this sign-in; try again. Only
    /// [`Watch::confirm`](watch::Watch::confirm) says it.
    Unconfirmed,
    /// The address or the password is wrong. Nobody can tell which.
    Wrong,
    /// Too many wrong ones, or too many people at once. Later again, or on idp's
    /// own page.
    SlowDown,
    /// The provider does not offer this, or not to this program. It goes on its
    /// own page only.
    NotAllowed,
    /// The new password is not good enough. [`Refusal::tell`] says why.
    Weak,
    /// The provider does not know the session any more. They sign in again.
    NoSession,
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
            proves: None,
            purpose: None,
            subject: None,
        };
        send(provider.begin(Wish::SignIn));
        send(provider.begin(Wish::Move(Moving::default()).hint("ada")));
        let from = IpAddr::from([192, 0, 2, 7]);
        send(provider.sign_in_here(Typing {
            address: "ada".into(),
            password: "geheim".into(),
            from,
            user_agent: None,
        }));
        send(provider.change_password(Change {
            session: "s".into(),
            current: "geheim".into(),
            new: "geheimer".into(),
            from,
        }));
        send(provider.prove(guard::Needed::Again, "1"));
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
            proves: Some(Proves {
                subject: "geheim".into(),
                needed: "geheim".into(),
            }),
            purpose: None,
            subject: Some("geheim".into()),
        };
        let wish = Wish::Move(Moving {
            hash: Some("geheim".into()),
            ..Moving::default()
        });
        let provider = Provider::new(settings.clone()).unwrap();
        for text in [
            format!("{settings:?} {settings:#?}"),
            format!("{trip:?} {trip:#?}"),
            format!("{provider:?} {wish:?} {:?}", wish.clone().hint("ada")),
        ] {
            assert!(!text.contains("geheim"), "{text}");
        }
    }
}
