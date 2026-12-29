//! Address and password typed in the program's own page, for accounts that idp
//! keeps. The contract is specs/003-accounts-from-services/contracts/http.md in
//! jean/idp.

use std::fmt;
use std::hint::black_box;
use std::net::IpAddr;

use reqwest::StatusCode;
use serde_json::Value;

use crate::provider::{new_trip, proof, refuse};
use crate::web::{self, clean, line};
use crate::{Kind, Person, Provider, Refusal, Trip};

/// What somebody has typed. It cannot be printed or serialized, and not copied
/// either: a call takes it, and then nothing is left of it in here. What the
/// HTTP client copied to send it is out of reach.
pub struct Password(String);

/// A `String` is wiped where it is; a `&str` is copied, let go of it soon.
impl<T: Into<String>> From<T> for Password {
    fn from(typed: T) -> Self {
        Password(typed.into())
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

impl Drop for Password {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        bytes.fill(0);
        // Nobody reads them any more, and the compiler must not know it.
        black_box(&bytes);
    }
}

/// What somebody typed on the program's own page to sign in.
#[derive(Debug)]
pub struct Typing {
    /// Their address.
    pub address: String,
    /// Their password at idp.
    pub password: Password,
    /// The address of their browser: idp counts wrong passwords by it. Behind a
    /// proxy it is the one that the proxy says.
    pub from: IpAddr,
    /// What the browser calls itself, for their list of sign-ins.
    pub user_agent: Option<String>,
}

/// What came of it.
#[derive(Debug, Clone, PartialEq, Eq)]
// One at a time, and a box would change what programs match on.
#[allow(clippy::large_enum_variant)]
pub enum Typed {
    /// They are here.
    Person {
        /// For [`Watch::confirm`](crate::watch::Watch::confirm).
        trip: Trip,
        /// Who.
        person: Person,
    },
    /// They have not signed in yet: their browser has to go on, as after
    /// [`Provider::begin`].
    Browser {
        /// Where to send it. The page there knows the address that they typed.
        address: String,
        /// To keep until it is back, for [`Provider::finish`].
        trip: Trip,
    },
}

/// What somebody typed to change the password of their account at idp.
#[derive(Debug)]
pub struct Change {
    /// The [`Person::session`] of the session in which they do it. It is the
    /// only one that goes on after that.
    pub session: String,
    /// The password that they have.
    pub current: Password,
    /// The one that they want.
    pub new: Password,
    /// The address of their browser, as in [`Typing`].
    pub from: IpAddr,
}

/// What came of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Changed {
    /// It is changed, and every other session of the account ends, everywhere.
    Done,
    /// Nothing is: this account does it at idp, at this address. Lead them
    /// there.
    There(String),
}

impl Provider {
    /// Signs somebody in who typed address and password in the program, if idp
    /// keeps the account. Like every sign-in it counts only after
    /// [`Watch::confirm`](crate::watch::Watch::confirm).
    ///
    /// Many have to go to idp's own page all the same: whoever has a passkey or
    /// an app, or administers something anywhere.
    ///
    /// The password goes to idp once, and never again by itself.
    ///
    /// # Errors
    ///
    /// Of its own: [`Kind::Wrong`], [`Kind::SlowDown`], and
    /// [`Kind::NotAllowed`] if passwords cannot be typed here at all.
    pub async fn sign_in_here(&self, typing: Typing) -> Result<Typed, Refusal> {
        if typing.address.is_empty() || typing.password.0.is_empty() {
            return refuse(Kind::Wrong, "there is no address or no password");
        }
        let about = self.about().await?;
        let address = about.authorization_challenge_endpoint.as_deref();
        let address = self.offers(address, "does not take passwords from programs")?;
        let trip = new_trip();
        let (proof, from) = (proof(&trip), browser(typing.from));
        let agent = line(typing.user_agent.as_deref().unwrap_or_default(), 500);
        let mut asked = self.asks(&trip, &proof);
        asked.extend([
            ("username", typing.address.as_str()),
            ("password", &typing.password.0),
            ("client_ip", &from),
        ]);
        if !agent.is_empty() {
            asked.push(("user_agent", &agent));
        }
        let said = Words::read(self.post(address, &asked, about.basic()).await?);
        let (code, reference) = (said.text("authorization_code"), said.text("request_uri"));
        if said.answer.status == StatusCode::OK && !code.is_empty() {
            let person = self.arrive(&about, &trip, code).await?;
            return Ok(Typed::Person { trip, person });
        }
        if said.elsewhere() && !reference.is_empty() {
            let address = self.page(&about, &[("request_uri", reference)])?;
            return Ok(Typed::Browser { address, trip });
        }
        Err(said.refusal(&[("access_denied", Kind::Wrong)]))
    }

    /// Changes the password at idp.
    ///
    /// # Errors
    ///
    /// Of its own: [`Kind::Wrong`] if the current one is, [`Kind::Weak`] if the
    /// new one is not good enough, [`Kind::NoSession`], [`Kind::SlowDown`] and
    /// [`Kind::NotAllowed`]. After [`Kind::Unavailable`] nobody knows whether it
    /// is changed.
    pub async fn change_password(&self, change: Change) -> Result<Changed, Refusal> {
        if change.session.is_empty() {
            return refuse(Kind::NoSession, "there is no session at the provider");
        }
        if change.current.0.is_empty() {
            return refuse(Kind::Wrong, "there is no current password");
        }
        if change.new.0.is_empty() {
            return refuse(Kind::Weak, "there is no new password");
        }
        let about = self.about().await?;
        let address = about.idp_password_endpoint.as_deref();
        let address = self.offers(address, "does not let programs change passwords")?;
        let asked = [
            ("sid", change.session.as_str()),
            ("current_password", &change.current.0),
            ("new_password", &change.new.0),
            ("client_ip", &browser(change.from)),
        ];
        let said = Words::read(self.post(address, &asked, about.basic()).await?);
        if said.answer.status == StatusCode::OK {
            return Ok(Changed::Done);
        }
        if said.elsewhere() {
            let there = said.text("location");
            let rest = there.strip_prefix(self.issuer());
            if rest.is_some_and(|rest| rest.starts_with('/')) {
                return Ok(Changed::There(there.to_owned()));
            }
            let why = format!("idp sends people to {:?}", clean(there));
            return refuse(Kind::Unavailable, why);
        }
        Err(said.refusal(&[
            ("access_denied", Kind::Wrong),
            ("weak_password", Kind::Weak),
            ("invalid_grant", Kind::NoSession),
        ]))
    }
}

/// An IPv4 address is one, also if the socket speaks IPv6.
fn browser(from: IpAddr) -> String {
    from.to_canonical().to_string()
}

/// What idp answers a program that asks for somebody.
pub(crate) struct Words {
    pub answer: web::Answer,
    said: Value,
}

impl Words {
    pub fn read(answer: web::Answer) -> Words {
        // What cannot be read is empty.
        let said = serde_json::from_slice(&answer.body).unwrap_or_default();
        Words { answer, said }
    }

    pub fn text(&self, name: &str) -> &str {
        self.said[name].as_str().unwrap_or_default()
    }

    /// They have to do it on idp's own page.
    fn elsewhere(&self) -> bool {
        self.answer.status == StatusCode::BAD_REQUEST && self.text("error") == "redirect_to_web"
    }

    /// What a no means. Some words mean something at one endpoint only.
    pub fn refusal(&self, here: &[(&str, Kind)]) -> Refusal {
        let error = self.text("error");
        let own = here.iter().find(|(word, _)| *word == error);
        let kind = match (self.answer.status, own) {
            (StatusCode::TOO_MANY_REQUESTS, _) => Kind::SlowDown,
            (StatusCode::BAD_REQUEST, Some((_, kind))) => *kind,
            (StatusCode::BAD_REQUEST, None) if error == "unauthorized_client" => Kind::NotAllowed,
            _ => Kind::Unavailable,
        };
        let tell = line(self.text("error_description"), 300);
        Refusal {
            kind,
            reason: web::refused(&self.answer),
            tell: Some(tell).filter(|tell| kind == Kind::Weak && !tell.is_empty()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether a type can be shown, copied or written somewhere: then the name
    /// `only` has two meanings, and this does not compile.
    macro_rules! cannot {
        ($type:ty: $($what:path),+) => { $({
            trait Only<A> { fn only() {} }
            impl<T: ?Sized> Only<()> for T {}
            struct Can;
            impl<T: ?Sized + $what> Only<Can> for T {}
            let _ = <$type as Only<_>>::only;
        })+ };
    }

    #[test]
    fn passwords_are_not_printed() {
        cannot!(Password: fmt::Display, Clone, serde::Serialize, fmt::LowerHex, AsRef<str>);
        cannot!(Password: AsRef<[u8]>, std::ops::Deref, Into<String>, ToString);
        cannot!(Typing: fmt::Display, Clone, serde::Serialize);
        cannot!(Change: fmt::Display, Clone, serde::Serialize);
        let from = IpAddr::from([192, 0, 2, 7]);
        let typing = Typing {
            address: "ada".into(),
            password: "geheim".into(),
            from,
            user_agent: None,
        };
        let change = Change {
            session: "s".into(),
            current: "geheim".into(),
            new: "geheim".into(),
            from,
        };
        let one = Password::from("geheim");
        let error: Result<(), Password> = Err("geheim".into());
        let text = format!("{one:?} {one:#?} {typing:?} {typing:#?} {change:?} {change:#?}");
        let text = format!("{text} {error:?} {:x?} {:?}", one, Some([&one]));
        assert!(!text.contains("geheim") && !text.contains("67"), "{text}");
        assert_eq!(text.matches("***").count(), 11, "{text}");
    }
}
