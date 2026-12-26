//! What an ID token is worth (OpenID Connect Core 1.0, 3.1.3.7).

use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Header, Validation};
use serde_json::{Map, Value};

use crate::provider::refuse;
use crate::web::clean;
use crate::{Kind, Person, Refusal, SignedIn};

/// Clocks differ.
const LEEWAY_SECONDS: u64 = 60;

/// No HMAC: such a token would be checked with our own secret, so it proves
/// nothing about who made it.
const ALGORITHMS: [Algorithm; 9] = [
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

/// The keys that may have signed a token with this header.
pub(crate) fn fitting(keys: &[Jwk], header: &Header) -> Vec<Jwk> {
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
    nonce: &str,
) -> Result<Person, Refusal> {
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

    if nonce.is_empty() || text("nonce") != nonce {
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
    let confirmed = claims.get("email_verified") == Some(&Value::Bool(true));
    let some = |s: String| Some(s).filter(|s| !s.is_empty());
    Ok(Person {
        issuer: issuer.to_owned(),
        subject: text("sub").to_owned(),
        email: some(text("email").to_owned()).filter(|_| confirmed),
        name: some(clean(text("name"))).or_else(|| some(clean(text("preferred_username")))),
        signed_in: SignedIn {
            at: claims.get("auth_time").and_then(Value::as_i64),
            strength: clean(text("acr")),
        },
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
