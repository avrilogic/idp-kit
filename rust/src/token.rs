//! What an ID token is worth (OpenID Connect Core 1.0, 3.1.3.7).

use std::time::Duration;

use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Header, Validation};
use serde::Deserialize;
use serde_json::{Map, Value};
use tokio::sync::Mutex;
use tokio::time::Instant;

use crate::provider::refuse;
use crate::web::clean;
use crate::{Kind, Person, Purpose, Refusal, SignedIn, Trip};

/// Clocks differ.
const LEEWAY_SECONDS: u64 = 60;
/// How long addresses and keys of a provider are kept.
pub(crate) const KEPT: Duration = Duration::from_secs(60 * 60);
/// A key we do not know fetches the keys anew, but not more often than this.
const KEYS_APART: Duration = Duration::from_secs(30);

/// No HMAC: such a token would be checked with our own secret, so it proves
/// nothing about who made it.
pub(crate) const ALGORITHMS: [Algorithm; 9] = [
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
];

fn invalid<T>(why: impl std::fmt::Display) -> Result<T, Refusal> {
    refuse(Kind::Invalid, format!("the ID token: {why}"))
}

pub(crate) fn header(raw: &str) -> Result<Header, Refusal> {
    match jsonwebtoken::decode_header(raw) {
        Ok(h) if ALGORITHMS.contains(&h.alg) => Ok(h),
        Ok(h) => invalid(format!("{:?} is not accepted", h.alg)),
        Err(e) => invalid(e),
    }
}

/// As a provider publishes them.
#[derive(Deserialize)]
pub(crate) struct KeySet {
    keys: Vec<Value>,
}

/// The keys that a provider has published, kept for a while.
#[derive(Default)]
pub(crate) struct Keys(Mutex<(Option<Instant>, Vec<Jwk>)>);

impl Keys {
    /// Those that may have signed something with this header. `fetch` gets the
    /// list from the provider.
    pub async fn fitting<E, F: Future<Output = Result<KeySet, E>>>(
        &self,
        header: &Header,
        fetch: impl FnOnce() -> F,
    ) -> Result<Vec<Jwk>, E> {
        let mut kept = self.0.lock().await;
        let (at, list) = &mut *kept;
        let fit = fitting(list, header);
        // An old list may hold a key that the provider has withdrawn.
        let enough = if fit.is_empty() { KEYS_APART } else { KEPT };
        if at.is_some_and(|at| at.elapsed() < enough) {
            return Ok(fit);
        }
        let keys = fetch().await?.keys.into_iter();
        // One that this library cannot read is skipped: there may be others.
        *list = keys
            .filter_map(|k| serde_json::from_value(k).ok())
            .collect();
        *at = Some(Instant::now());
        Ok(fitting(list, header))
    }
}

/// The keys that may have signed a token with this header.
fn fitting(keys: &[Jwk], header: &Header) -> Vec<Jwk> {
    let alg = serde_json::to_value(header.alg).ok();
    let fits = |k: &&Jwk| {
        !matches!(k.common.public_key_use, Some(PublicKeyUse::Encryption))
            && !matches!(k.algorithm, AlgorithmParameters::OctetKey(_))
            && (header.kid.is_none() || k.common.key_id == header.kid)
            && k.common
                .key_algorithm
                .is_none_or(|a| serde_json::to_value(a).ok() == alg)
    };
    keys.iter().filter(fits).cloned().collect()
}

/// How the issuer may be spelled in its tokens: Google leaves out the scheme in
/// some, and says so.
fn spellings(issuer: &str) -> Vec<&str> {
    match issuer {
        "https://accounts.google.com" => vec![issuer, "accounts.google.com"],
        _ => vec![issuer],
    }
}

/// The person a token names, if it is valid.
pub(crate) fn read(
    raw: &str,
    header: &Header,
    keys: &[Jwk],
    issuer: &str,
    client_id: &str,
    trip: &Trip,
) -> Result<Person, Refusal> {
    // Whoever signs both may use one key for both.
    let typ = header.typ.as_deref().unwrap_or_default();
    if typ.to_ascii_lowercase().ends_with("secevent+jwt") {
        return invalid("it tells of an event, and signs nobody in");
    }
    let mut rules = Validation::new(header.alg);
    rules.set_issuer(&spellings(issuer));
    rules.set_audience(&[client_id]);
    rules.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    rules.leeway = LEEWAY_SECONDS;
    rules.validate_nbf = true;

    let mut claims: Option<Map<String, Value>> = None;
    for key in keys {
        let Ok(key) = DecodingKey::from_jwk(key) else {
            continue;
        };
        match jsonwebtoken::decode(raw, &key, &rules) {
            Ok(token) => {
                claims = Some(token.claims);
                break;
            }
            Err(e) if matches!(e.kind(), ErrorKind::InvalidSignature) => {}
            Err(e) => return invalid(e),
        }
    }
    let Some(claims) = claims else {
        return invalid("signed with none of the provider's keys");
    };
    let text = |name: &str| claims.get(name).and_then(Value::as_str).unwrap_or_default();

    if trip.nonce.is_empty() || text("nonce") != trip.nonce {
        return invalid("made for another sign-in");
    }
    let several = claims
        .get("aud")
        .and_then(Value::as_array)
        .is_some_and(|a| a.len() > 1);
    if (several || claims.contains_key("azp")) && text("azp") != client_id {
        return invalid(format!("made for {:?}", clean(text("azp"))));
    }
    if text("sub").is_empty() {
        return invalid("it names nobody");
    }
    // Whoever said yes to something has not just signed in, and the other way
    // round.
    let purpose = match claims.get("idp_purpose") {
        None | Some(Value::Null) => "",
        Some(Value::String(purpose)) => purpose,
        Some(_) => return invalid("its purpose is no text"),
    };
    let wanted = trip.purpose.map(Purpose::word).unwrap_or_default();
    if purpose != wanted {
        let purpose = clean(purpose);
        return invalid(format!(
            "its purpose is {purpose:?}, and should be {wanted:?}"
        ));
    }
    let confirmed = claims.get("email_verified") == Some(&Value::Bool(true));
    let some = |s: String| Some(s).filter(|s| !s.is_empty());
    let username = some(clean(text("preferred_username")));
    let with = claims.get("amr").and_then(Value::as_array);
    let with = with.map(Vec::as_slice).unwrap_or_default().iter();
    Ok(Person {
        issuer: issuer.to_owned(),
        subject: text("sub").to_owned(),
        email: some(text("email").to_owned()).filter(|_| confirmed),
        name: some(clean(text("name"))).or_else(|| username.clone()),
        username,
        language: some(clean(text("locale"))),
        session: text("sid").to_owned(),
        with: with.filter_map(|s| s.as_str().map(clean)).collect(),
        signed_in: SignedIn {
            at: claims.get("auth_time").and_then(Value::as_i64),
            strength: clean(text("acr")),
        },
        purpose: trip.purpose,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_google_may_leave_out_the_scheme() {
        assert_eq!(spellings("https://accounts.google.com").len(), 2);
        assert_eq!(spellings("https://id.example"), ["https://id.example"]);
    }
}
