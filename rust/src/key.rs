//! The program's own key. It makes it itself, and nobody else ever sees it.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rand::RngExt;
use serde_json::{Value, json};

use crate::web::clock;
use crate::{Secret, Wrong};

/// So long idp may take to read what is signed, in seconds. Clocks differ, too.
const LENGTH: u64 = 120;

/// What a program signs for another one says that it is this, so that nobody
/// takes it for what it signs for idp, or the other way round.
pub(crate) const FOR_PROGRAMS: &str = "idp-program+jwt";
/// So long it is good, in seconds.
pub(crate) const FOR_PROGRAMS_LENGTH: i64 = 60;

pub(crate) fn random() -> String {
    URL_SAFE_NO_PAD.encode(rand::rng().random::<[u8; 32]>())
}

fn now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |d| d.as_secs())
}

pub(crate) struct OwnKey {
    /// PKCS #8, in base64.
    text: Secret,
    key: EncodingKey,
    public: Jwk,
}

impl fmt::Debug for OwnKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OwnKey(***)")
    }
}

impl OwnKey {
    pub fn new() -> Result<OwnKey, Wrong> {
        let made = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING);
        let made = made.and_then(|pair| pair.to_pkcs8v1());
        let made = made.map_err(|_| Wrong("a key cannot be made here".into()))?;
        OwnKey::read(&URL_SAFE_NO_PAD.encode(made.as_ref()))
    }

    pub fn read(text: &str) -> Result<OwnKey, Wrong> {
        let wrong = || Wrong("the program's own key cannot be read".into());
        let der = URL_SAFE_NO_PAD.decode(text).map_err(|_| wrong())?;
        let key = EncodingKey::from_ec_der(&der);
        let mut public = Jwk::from_encoding_key(&key, Algorithm::ES256).map_err(|_| wrong())?;
        // Nothing but the key itself: idp knows a program by it.
        public.common = Default::default();
        Ok(OwnKey {
            text: text.into(),
            key,
            public,
        })
    }

    /// For the program's store, and for nothing else.
    pub fn text(&self) -> &str {
        &self.text.0
    }

    pub fn public(&self) -> Value {
        serde_json::to_value(&self.public).unwrap_or_default()
    }

    fn sign(&self, header: &Header, claims: &Value) -> Result<String, String> {
        let signed = jsonwebtoken::encode(header, claims, &self.key);
        signed.map_err(|e| format!("the program's own key does not sign: {e}"))
    }

    /// Says who calls (RFC 7523). It is good for one call.
    pub fn assertion(&self, id: &str, issuer: &str) -> Result<String, String> {
        let claims = json!({
            "iss": id,
            "sub": id,
            "aud": issuer,
            "iat": now(),
            "exp": now() + LENGTH,
            "jti": random(),
        });
        self.sign(&Header::new(Algorithm::ES256), &claims)
    }

    /// Says to another program who calls. It is good for one call.
    pub fn for_program(&self, id: &str, audience: &str) -> Result<String, String> {
        let mut header = Header::new(Algorithm::ES256);
        header.typ = Some(FOR_PROGRAMS.into());
        let made = clock();
        let claims = json!({
            "iss": id,
            "sub": id,
            "aud": audience,
            "iat": made,
            "exp": made + FOR_PROGRAMS_LENGTH,
            "jti": random(),
        });
        self.sign(&header, &claims)
    }

    /// Says that whoever sends this request holds the key (RFC 9449, 4.2).
    pub fn proof(&self, address: &str) -> Result<String, String> {
        let mut header = Header::new(Algorithm::ES256);
        header.typ = Some("dpop+jwt".into());
        header.jwk = Some(self.public.clone());
        let claims = json!({
            "htm": "POST",
            "htu": address,
            "iat": now(),
            "jti": random(),
        });
        self.sign(&header, &claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_comes_back_and_shows_only_its_public_half() {
        let key = OwnKey::new().unwrap();
        let again = OwnKey::read(key.text()).unwrap();
        assert_eq!(key.public(), again.public());
        assert_ne!(key.public(), OwnKey::new().unwrap().public());
        let public = key.public();
        let mut names: Vec<&String> = public.as_object().unwrap().keys().collect();
        names.sort();
        assert_eq!(names, ["crv", "kty", "x", "y"]);
        assert!(!format!("{key:?}").contains(key.text()));
        assert!(OwnKey::read("geheim").is_err());
        assert!(OwnKey::read("").is_err());
    }
}
