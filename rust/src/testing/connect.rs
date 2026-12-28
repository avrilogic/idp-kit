//! How a program connects itself with the provider for tests.

use std::collections::{HashMap, HashSet};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{Value, json};

use super::{CLIENT_ID, CLIENT_SECRET, Common, Shared, TestProvider, basic, now, say};
use crate::key::random;

pub(super) const REGISTER: &str = "/oauth/register";
pub(super) const PUSH: &str = "/par";
pub(super) const CA: &str = "/ca";

/// The program as it registered itself.
#[derive(Clone)]
struct Registered {
    key: Value,
    redirects: Vec<String>,
}

#[derive(Default)]
pub(super) struct Connected {
    /// Pairing keys that are open.
    open: HashSet<String>,
    program: Option<Registered>,
    /// What was signed for one call.
    seen: HashSet<String>,
    said: Option<Value>,
    ca: String,
    /// The key of a program that asks.
    asks: Option<Value>,
    declined: bool,
}

/// The code of a program that asks to be connected.
pub const CODE: &str = "WDJB-MJHT";

impl TestProvider {
    /// A line with a new pairing key, for [`Idp::connect`](crate::Idp::connect).
    pub fn line(&self) -> String {
        let key = format!("idpp_{}", random());
        let mut shared = self.shared();
        shared.connected.open.insert(key.clone());
        format!("{}/#key={key}", shared.issuer)
    }

    /// What it shows as the certificate of its CA, if something that ends TLS
    /// stands in front of it.
    pub fn set_ca(&self, pem: &str) {
        self.shared().connected.ca = pem.to_owned();
    }

    /// Connects the program that asks, as an administrator with the code does.
    pub fn approve(&self) {
        let mut shared = self.shared();
        let key = shared.connected.asks.take().expect("a program that asks");
        let redirects = addresses(shared.connected.said.as_ref());
        shared.connected.program = Some(Registered { key, redirects });
    }

    /// Says no to the program that asks.
    pub fn decline(&self) {
        self.shared().connected.declined = true;
    }

    /// Does not know the program any more that connected itself.
    pub fn forget(&self) {
        self.shared().connected.program = None;
    }

    /// The program that connected itself lives at these addresses now.
    pub fn move_program(&self, redirects: &[&str]) {
        let redirects = redirects.iter().map(|r| (*r).to_owned()).collect();
        let mut shared = self.shared();
        let program = shared.connected.program.as_mut();
        program.expect("a program that is connected").redirects = redirects;
    }

    /// What a program said last about itself.
    pub fn registration(&self) -> Option<Value> {
        self.shared().connected.said.clone()
    }
}

fn addresses(said: Option<&Value>) -> Vec<String> {
    let all = said.and_then(|said| said["redirect_uris"].as_array());
    let all = all.map(Vec::as_slice).unwrap_or_default().iter();
    all.filter_map(|r| r.as_str().map(str::to_owned)).collect()
}

/// Reads what the holder of this key signed for one call.
fn signed(shared: &mut Shared, token: &str, key: &Value) -> Option<Value> {
    let key: Jwk = serde_json::from_value(key.clone()).ok()?;
    let mut rules = Validation::new(Algorithm::ES256);
    rules.required_spec_claims.clear();
    (rules.validate_exp, rules.validate_aud) = (false, false);
    let key = DecodingKey::from_jwk(&key).ok()?;
    let claims = jsonwebtoken::decode::<Value>(token, &key, &rules).ok()?;
    let claims = claims.claims;
    let id = claims["jti"].as_str()?.to_owned();
    shared.connected.seen.insert(id).then_some(claims)
}

impl Shared {
    /// Whether this is the service that the provider knows, by its password or
    /// by its own key.
    pub(super) fn knows(&mut self, headers: &HeaderMap, form: &HashMap<String, String>) -> bool {
        let text = |name: &str| form.get(name).cloned().unwrap_or_default();
        if form.contains_key("client_assertion") {
            let Some(program) = self.connected.program.clone() else {
                return false;
            };
            let assertion = text("client_assertion");
            // What it signs for other programs says so, and is none for idp.
            let header = jsonwebtoken::decode_header(&assertion);
            if header.is_ok_and(|header| header.typ.is_some_and(|typ| typ != "JWT")) {
                return false;
            }
            let Some(claims) = signed(self, &assertion, &program.key) else {
                return false;
            };
            let bearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
            return text("client_assertion_type") == bearer
                && text("client_id") == CLIENT_ID
                && claims["iss"] == CLIENT_ID
                && claims["sub"] == CLIENT_ID
                && claims["aud"] == json!(self.issuer)
                && claims["exp"].as_i64().is_some_and(|exp| exp > now());
        }
        let posted = (text("client_id"), text("client_secret"));
        basic(headers).unwrap_or(posted) == (CLIENT_ID.into(), CLIENT_SECRET.into())
    }

    fn proven(&mut self, headers: &HeaderMap) -> Option<Value> {
        let proof = headers.get("dpop")?.to_str().ok()?;
        let header = jsonwebtoken::decode_header(proof).ok()?;
        let key = serde_json::to_value(header.jwk?).ok()?;
        let claims = signed(self, proof, &key)?;
        let good = header.typ.as_deref() == Some("dpop+jwt")
            && claims["htm"] == "POST"
            && claims["htu"] == json!(format!("{}{REGISTER}", self.at))
            && claims["iat"].as_i64()?.abs_diff(now()) < 60;
        good.then_some(key)
    }

    fn register(&mut self, headers: &HeaderMap, body: &str) -> Response {
        let refuse = |status, error: &str| say(status, &json!({ "error": error }));
        let Some(key) = self.proven(headers) else {
            return refuse(StatusCode::BAD_REQUEST, "invalid_dpop_proof");
        };
        let said: Value = serde_json::from_str(body).unwrap_or_default();
        if said["jwks"] != json!({ "keys": [key] })
            || said["token_endpoint_auth_method"] != "private_key_jwt"
        {
            return refuse(StatusCode::BAD_REQUEST, "invalid_client_metadata");
        }
        let known = self.connected.program.as_ref();
        if known.is_none_or(|program| program.key != key) {
            let pairing = headers.get(header::AUTHORIZATION);
            let pairing = pairing.and_then(|v| v.to_str().ok()?.strip_prefix("Bearer "));
            if pairing.is_none() && self.switches.may_ask && said.get("client_id").is_none() {
                return self.waits(said, key);
            }
            let open = pairing.is_some_and(|key| self.connected.open.remove(key));
            if !open || said.get("client_id").is_some() {
                return refuse(StatusCode::UNAUTHORIZED, "invalid_token");
            }
            let redirects = addresses(Some(&said));
            self.connected.program = Some(Registered { key, redirects });
        }
        self.connected.said = Some(said);
        let program = self.connected.program.as_ref();
        let redirects = program.map(|p| p.redirects.clone()).unwrap_or_default();
        let body = json!({ "client_id": CLIENT_ID, "redirect_uris": redirects });
        say(StatusCode::CREATED, &body)
    }

    fn waits(&mut self, said: Value, key: Value) -> Response {
        self.connected.said = Some(said);
        if self.connected.asks.as_ref() != Some(&key) {
            (self.connected.asks, self.connected.declined) = (Some(key), false);
        }
        if self.connected.declined {
            return say(StatusCode::FORBIDDEN, &json!({ "error": "access_denied" }));
        }
        let link = format!("{}/admin/connect?code={CODE}", self.issuer);
        let body = json!({ "code": CODE, "link": link, "interval": 1 });
        say(StatusCode::ACCEPTED, &body)
    }
}

pub(super) async fn ca(State(shared): State<Common>) -> String {
    let shared = shared.lock().expect("nobody panics here");
    shared.connected.ca.clone()
}

pub(super) async fn register(
    State(shared): State<Common>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let mut shared = shared.lock().expect("nobody panics here");
    shared.count(REGISTER);
    if let Some(says) = shared.switches.register_says.clone() {
        let status = StatusCode::from_u16(says.status).expect("a status");
        return say(status, &says.body);
    }
    let answer = shared.register(&headers, &body);
    if shared.switches.answer_lost {
        return say(StatusCode::BAD_GATEWAY, &Value::Null);
    }
    answer
}

pub(super) async fn push(
    State(shared): State<Common>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let mut shared = shared.lock().expect("nobody panics here");
    let form = shared.hears(PUSH, &body);
    let says = shared.switches.push_says.clone();
    if let Some(Some(wrong)) = shared.wrong(&headers, &form, says.as_ref()) {
        return wrong;
    }
    let body = json!({ "request_uri": shared.keep(form), "expires_in": 60 });
    say(StatusCode::CREATED, &body)
}

impl Shared {
    /// Puts a request down for the browser.
    pub(super) fn keep(&mut self, mut asked: HashMap<String, String>) -> String {
        let reference = format!("urn:ietf:params:oauth:request_uri:{}", random());
        asked.insert("client_id".into(), CLIENT_ID.into());
        self.pushed.insert(reference.clone(), asked);
        reference
    }
}
