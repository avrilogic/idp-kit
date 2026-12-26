//! What an event is worth (RFC 8417, and the contract).

use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{DecodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::Claims;
use super::rule::{Event, Type};
use crate::token::ALGORITHMS;
use crate::web::clean;

const TYPES: &str = "https://schemas.openid.net/secevent/";

fn known(address: &str) -> Type {
    match address.strip_prefix(TYPES).unwrap_or_default() {
        "caep/event-type/session-established" => Type::SessionEstablished,
        "caep/event-type/session-revoked" => Type::SessionRevoked,
        "caep/event-type/token-claims-change" => Type::TokenClaimsChange,
        "risc/event-type/account-disabled" => Type::AccountDisabled,
        "risc/event-type/account-enabled" => Type::AccountEnabled,
        "risc/event-type/account-purged" => Type::AccountPurged,
        _ => Type::Other,
    }
}

/// Why an event cannot be read, as idp wants to hear it (RFC 8935, 2.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct Unread {
    pub err: &'static str,
    pub description: &'static str,
}

/// Why there is no event: it cannot be read, or the keys cannot be had at the
/// moment, which says nothing about it.
pub(super) enum No {
    Unread(Unread),
    Keys(String),
}

fn refuse<T>(err: &'static str, description: &'static str) -> Result<T, No> {
    Err(No::Unread(Unread { err, description }))
}

fn invalid<T>(why: &'static str) -> Result<T, No> {
    refuse("invalid_request", why)
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Name {
    format: String,
    iss: String,
    sub: String,
    id: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Subject {
    #[serde(flatten)]
    itself: Name,
    user: Option<Name>,
    session: Option<Name>,
}

#[derive(Deserialize)]
struct Content {
    iss: Option<String>,
    #[serde(default)]
    aud: Value,
    jti: Option<String>,
    idp_number: Option<i64>,
    txn: Option<String>,
    sub_id: Option<Subject>,
    events: Option<Map<String, Value>>,
}

#[derive(Default, Deserialize)]
struct Detail {
    acr: Option<String>,
    claims: Option<Claims>,
}

/// Checks what idp sent under this name.
pub(super) async fn read(
    raw: &str,
    id: &str,
    issuer: &str,
    program: &str,
    keys: impl AsyncFnOnce(&Header) -> Result<Vec<Jwk>, String>,
) -> Result<Event, No> {
    let header = match jsonwebtoken::decode_header(raw) {
        Ok(header) if ALGORITHMS.contains(&header.alg) => header,
        _ => return invalid("it is no signed token"),
    };
    // Whoever signs both may use one key for both.
    if header.typ.as_deref() != Some("secevent+jwt") {
        return invalid("it does not say that it is an event");
    }
    let keys = keys(&header).await.map_err(No::Keys)?;
    let mut rules = Validation::new(header.alg);
    rules.required_spec_claims.clear();
    // An event does not expire, and the rest is looked at below.
    (rules.validate_exp, rules.validate_aud) = (false, false);
    let mut content = None;
    for key in &keys {
        let Ok(key) = DecodingKey::from_jwk(key) else {
            continue;
        };
        match jsonwebtoken::decode::<Value>(raw, &key, &rules) {
            Ok(token) => {
                content = Some(token.claims);
                break;
            }
            Err(e) if matches!(e.kind(), ErrorKind::Json(_)) => {
                return invalid("something in it is of another kind");
            }
            Err(_) => {}
        }
    }
    let Some(content) = content else {
        return refuse("invalid_key", "signed with none of idp's keys for events");
    };
    let Ok(c) = serde_json::from_value::<Content>(content) else {
        return invalid("something in it is of another kind");
    };
    let for_us = match &c.aud {
        Value::Array(all) => all.iter().any(|one| one == program),
        one => one == program,
    };
    if c.iss.as_deref() != Some(issuer) {
        return refuse("invalid_issuer", "made by somebody else");
    }
    if !for_us {
        return refuse("invalid_audience", "made for another program");
    }
    if c.jti.as_deref() != Some(id) {
        return invalid("it has another name inside");
    }
    let number = c.idp_number.unwrap_or_default();
    if number < 1 {
        return invalid("it has no number");
    }
    let mut events = c.events.unwrap_or_default().into_iter();
    let (Some((address, detail)), None) = (events.next(), events.next()) else {
        return invalid("it does not tell of one thing");
    };
    let mut event = Event {
        id: id.to_owned(),
        number,
        typ: known(&address),
        sid: String::new(),
        sub: String::new(),
        txn: c.txn.unwrap_or_default(),
        acr: String::new(),
        claims: None,
    };
    if event.typ == Type::Other {
        return Ok(event);
    }
    let subject = c.sub_id.unwrap_or_default();
    let who = match subject.itself.format.as_str() {
        "complex" => subject.user.unwrap_or_default(),
        _ => subject.itself,
    };
    if who.format != "iss_sub" || who.iss != issuer || who.sub.is_empty() {
        return invalid("it does not say of whom");
    }
    event.sub = who.sub;
    if let Type::SessionEstablished | Type::SessionRevoked = event.typ {
        let session = subject.session.unwrap_or_default();
        if session.format != "opaque" || session.id.is_empty() {
            return invalid("it does not say of which session");
        }
        event.sid = session.id;
    }
    let detail = serde_json::from_value::<Option<Detail>>(detail);
    let detail = detail.map(Option::unwrap_or_default);
    match detail {
        Ok(detail) if event.typ != Type::TokenClaimsChange || detail.claims.is_some() => {
            event.acr = clean(&detail.acr.unwrap_or_default());
            event.claims = detail.claims.map(Claims::clean);
            Ok(event)
        }
        _ => invalid("something in it is of another kind"),
    }
}
