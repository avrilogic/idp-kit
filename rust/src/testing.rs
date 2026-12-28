//! A provider for tests: a real server on this machine. Whoever comes to its
//! page is signed in at once, and every part of what it says can be spoiled.
//!
//! ```no_run
//! # async fn example() {
//! use idp_kit::testing::TestProvider;
//! use idp_kit::{Provider, Wish};
//!
//! let there = TestProvider::start().await;
//! let provider = Provider::new(there.settings("http://localhost/back")).unwrap();
//! let (address, trip) = provider.begin(Wish::SignIn).await.unwrap();
//! let query = there.visit(&address).await;
//! assert_eq!(provider.finish(&trip, &query).await.unwrap().subject, "sub-1");
//! # }
//! ```
//!
//! It gives rights as well: [`TestProvider::guard`], [`TestProvider::give`]. A
//! program can connect itself with it: [`TestProvider::line`]. It tells of
//! sessions and accounts: [`TestProvider::watch`], [`TestProvider::end_session`],
//! [`TestProvider::close_account`]. And it takes a [`PASSWORD`] that was typed in
//! the program, and says yes to every move. It makes keys for agents and scripts:
//! [`TestProvider::make_key`], [`TestProvider::connect`]. Other programs come for
//! themselves: [`TestProvider::give_program`], [`TestProvider::proof`]. And it lets
//! hours pass: [`TestProvider::later`].

mod connect;
mod events;
mod machines;
mod programs;
mod rights;
mod typed;

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use axum::Router;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use url::form_urlencoded;

use crate::Settings;
use crate::public::HERE;
use crate::web::LATER;
pub use connect::CODE;
pub use events::{Compared, Events};
pub use machines::MachineKey;
pub use rights::Says;
pub use typed::PASSWORD;

/// The service as the test provider knows it.
pub const CLIENT_ID: &str = "service";
/// Its password there.
pub const CLIENT_SECRET: &str = "a secret: with + and % in it";

/// What goes wrong. Everything can also be read from JSON, as in `cases/`.
///
/// The maps change what is said: `null` leaves a value out, `{"in": -300}` is
/// the time five minutes ago, `{issuer}` and `{client}` are filled in.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Switches {
    /// Changes the ID token: who comes, and lies about them.
    pub claims: Map<String, Value>,
    /// Changes what the browser is sent back with.
    pub answer: Map<String, Value>,
    /// Changes the description of the provider.
    pub discovery: Map<String, Value>,
    /// Who signs the ID token.
    pub sign: Sign,
    /// What the ID token says that it is. Empty: it does not.
    pub typ: String,
    /// Makes the description longer by so many bytes.
    pub padding: usize,
    /// Answers nothing but errors.
    pub down: bool,
    /// What the token endpoint says instead of a token.
    pub token_status: Option<u16>,
    /// Changes the rights: `{"version": 1}` are old ones, `{"news": 1}` come
    /// from a newer idp, `{"program": "other"}` are another program's.
    pub rights: Map<String, Value>,
    /// What is said instead of the rights.
    pub rights_says: Option<Says>,
    /// Gives them as an idp does that knows no keys yet.
    pub format_1: bool,
    /// What is said about the manifest, instead of taking it.
    pub manifest_says: Option<Says>,
    /// What goes wrong with sessions and accounts.
    pub events: Events,
    /// Says everything about manifest, rights, sessions and accounts so many
    /// milliseconds late.
    pub slow: u64,
    /// Never says anything about them.
    pub silent: bool,
    /// What is said to a program that registers itself, instead of doing it.
    pub register_says: Option<Says>,
    /// Registers it, and the answer gets lost.
    pub answer_lost: bool,
    /// Lets a program without a pairing key wait for
    /// [`approve`](TestProvider::approve).
    pub may_ask: bool,
    /// Sends people to its own page after the right password, and to change it.
    pub redirect_to_web: bool,
    /// Answers the right password with the code of somebody else.
    pub code_for_another: bool,
    /// What is said to a program that pushes a request, instead of taking it.
    pub push_says: Option<Says>,
    /// What is said to one that brings a password, instead of looking at it.
    pub challenge_says: Option<Says>,
    /// What is said to one that changes one, instead of doing it.
    pub password_says: Option<Says>,
}

/// Who signs an ID token or an event.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Sign {
    /// The provider, with its key for that.
    #[default]
    Right,
    /// Nobody: `alg` is `none`.
    None,
    /// Whoever knows the service's own secret.
    Secret,
    /// The provider, with its key for the other of the two.
    Other,
    /// A key that is not published.
    Unpublished,
    /// A stranger, under the name of the published key.
    Stranger,
    /// There is no ID token.
    Missing,
}

struct Key {
    name: String,
    private: EncodingKey,
}

impl Key {
    fn new(name: String) -> Key {
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).expect("a key");
        let pair = pair.to_pkcs8v1().expect("a key");
        Key {
            name,
            private: EncodingKey::from_ec_der(pair.as_ref()),
        }
    }

    fn sign(&self, typ: Option<String>, claims: &Value) -> String {
        let mut header = Header::new(Algorithm::ES256);
        (header.kid, header.typ) = (Some(self.name.clone()), typ);
        jsonwebtoken::encode(&header, claims, &self.private).expect("a token")
    }

    fn public(&self) -> Value {
        let mut jwk = Jwk::from_encoding_key(&self.private, Algorithm::ES256).expect("a key");
        jwk.common.key_id = Some(self.name.clone());
        serde_json::to_value(jwk).expect("a key")
    }
}

struct Shared {
    issuer: String,
    /// Where programs ask.
    at: String,
    switches: Switches,
    key: Key,
    codes: HashMap<String, HashMap<String, String>>,
    pushed: HashMap<String, HashMap<String, String>>,
    password: String,
    connected: connect::Connected,
    asked: HashMap<&'static str, usize>,
    counter: usize,
    given: rights::Given,
    watched: events::Watched,
    machines: machines::Machines,
    programs: programs::Programs,
    /// Rings when something is different.
    bell: watch::Sender<u64>,
}

type Common = Arc<Mutex<Shared>>;

/// The provider; it stops when this is dropped.
pub struct TestProvider {
    /// Its real address.
    base: String,
    shared: Common,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for TestProvider {
    fn drop(&mut self) {
        self.server.abort();
        if let Ok(mut here) = HERE.lock() {
            here.remove(&self.base);
        }
    }
}

impl TestProvider {
    /// Starts it on a free port.
    pub async fn start() -> TestProvider {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await;
        let listener = listener.expect("a free port");
        let port = listener.local_addr().expect("an address").port();
        let base = format!("http://127.0.0.1:{port}");
        // Another one had this port before.
        (LATER.lock().expect("nobody panics here")).remove(&base);
        (HERE.lock().expect("nobody panics here")).insert(base.clone());
        let shared = Arc::new(Mutex::new(Shared {
            issuer: base.clone(),
            at: base.clone(),
            switches: Switches::default(),
            key: Key::new("k1".into()),
            codes: HashMap::new(),
            pushed: HashMap::new(),
            password: PASSWORD.into(),
            connected: connect::Connected::default(),
            asked: HashMap::new(),
            counter: 1,
            given: rights::Given::default(),
            watched: events::Watched::new(),
            machines: machines::Machines::default(),
            programs: programs::Programs::default(),
            bell: watch::Sender::new(0),
        }));
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(describe))
            .route("/keys", get(keys))
            .route("/authorize", get(authorize))
            .route(machines::AGENTS, get(machines::about))
            .route("/token", post(token))
            .route(connect::CA, get(connect::ca))
            .route(connect::PUSH, post(connect::push))
            .route(connect::REGISTER, post(connect::register))
            .route(typed::CHALLENGE, post(typed::challenge))
            .route(typed::CHANGE, post(typed::change))
            .route(rights::MANIFEST, post(rights::manifest))
            .route(rights::BUNDLE, post(rights::bundle))
            .route(events::ABOUT, get(events::about))
            .route(events::KEYS, get(events::keys))
            .route(events::GRANT, post(events::grant))
            .route(events::POLL, post(events::poll))
            .route(events::COMPARE, post(events::compare))
            .with_state(shared.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("a server");
        });
        TestProvider {
            base,
            shared,
            server,
        }
    }

    /// Its real address, for something that stands in front of it.
    pub fn address(&self) -> &str {
        &self.base
    }

    /// Something stands in front of it: from now on it calls itself by these
    /// names, one for people, one for programs.
    pub fn behind(&self, issuer: &str, at: &str) {
        let mut shared = self.shared();
        (shared.issuer, shared.at) = (issuer.to_owned(), at.to_owned());
    }

    /// So much more time has passed for the guard and the watch of every program
    /// that asks it. With `silent` before, idp was not heard for so long.
    pub fn later(&self, time: Duration) {
        let addresses = BTreeSet::from([self.base.clone(), self.shared().at.clone()]);
        let mut later = LATER.lock().expect("nobody panics here");
        for at in addresses {
            *later.entry(at).or_default() += time.as_secs() as i64;
        }
    }

    fn shared(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock().expect("nobody panics here")
    }

    /// Settings of a service that uses it.
    pub fn settings(&self, redirect: &str) -> Settings {
        Settings {
            issuer: self.shared().issuer.clone(),
            client_id: CLIENT_ID.into(),
            client_secret: CLIENT_SECRET.into(),
            redirect: redirect.into(),
        }
    }

    /// What goes wrong from now on, instead of what did before.
    pub fn set(&self, switches: Switches) {
        let mut shared = self.shared();
        shared.switches = switches;
        shared.bell.send_modify(|n| *n += 1);
    }

    /// Signs with a new key from now on and publishes that one alone.
    pub fn change_key(&self) {
        let mut shared = self.shared();
        shared.counter += 1;
        shared.key = Key::new(format!("k{}", shared.counter));
    }

    /// How often a path was asked for: `/token`, `/keys`, `/par`, the
    /// description, `/permissions/manifest`, `/permissions/bundle`,
    /// `/oauth/register`, `/oauth/token`, `/events/poll`, `/events/compare`,
    /// `/oauth/challenge`, `/oauth/password`.
    pub fn asked(&self, path: &str) -> usize {
        self.shared().asked.get(path).copied().unwrap_or_default()
    }

    /// Does what a browser does at `address`, and returns the query it comes
    /// back to the service with.
    pub async fn visit(&self, address: &str) -> String {
        let browser = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build();
        let address = address.replacen(&self.shared().issuer, &self.base, 1);
        let answer = browser.expect("a browser").get(address).send().await;
        let answer = answer.expect("the provider's page");
        let back = answer.headers()[header::LOCATION].to_str().expect("a text");
        back.split_once('?').expect("a query").1.to_owned()
    }
}

fn now() -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.expect("a clock").as_secs() as i64
}

impl Shared {
    fn count(&mut self, path: &'static str) {
        *self.asked.entry(path).or_default() += 1;
    }

    fn change(&self, said: &mut Map<String, Value>, changes: &Map<String, Value>) {
        for (name, change) in changes {
            match change {
                Value::Null => said.remove(name),
                Value::Object(o) if o.contains_key("in") => {
                    let seconds = o["in"].as_i64().expect("seconds");
                    said.insert(name.clone(), json!(now() + seconds))
                }
                other => said.insert(name.clone(), self.fill(other)),
            };
        }
    }

    fn fill(&self, value: &Value) -> Value {
        match value {
            Value::String(s) => json!(
                s.replace("{issuer}", &self.issuer)
                    .replace("{client}", CLIENT_ID)
            ),
            Value::Array(list) => list.iter().map(|v| self.fill(v)).collect(),
            Value::Object(all) => {
                let all = all.iter().map(|(name, v)| (name.clone(), self.fill(v)));
                Value::Object(all.collect())
            }
            other => other.clone(),
        }
    }

    /// What the ID token says of whoever comes for this sign-in.
    fn claims(&self, began: &HashMap<String, String>) -> Value {
        let mut claims = json!({
            "iss": self.issuer,
            "sub": "sub-1",
            "aud": CLIENT_ID,
            "nonce": began.get("nonce"),
            "iat": now(),
            "exp": now() + 120,
            "auth_time": now(),
            // They sign in as strongly as is asked for.
            "acr": began.get("acr_values").map_or("1", String::as_str),
            "amr": ["pwd"],
            "email": "ada@example.org",
            "email_verified": true,
            "name": "Ada",
        });
        let said = claims.as_object_mut().expect("an object");
        if let Some(sid) = began.get("sid") {
            said.insert("sid".into(), json!(sid));
        }
        if let Some(purpose) = began.get("idp_purpose") {
            said.insert("idp_purpose".into(), json!(purpose));
        }
        self.change(said, &self.switches.claims);
        claims
    }

    fn sign(&self, sign: Sign, typ: &str, claims: &Value, right: &Key, other: &Key) -> String {
        let typ = Some(typ.to_owned()).filter(|typ| !typ.is_empty());
        match sign {
            Sign::Right => right.sign(typ, claims),
            Sign::Other => other.sign(typ, claims),
            Sign::Unpublished => Key::new("k0".into()).sign(typ, claims),
            Sign::Stranger => Key::new(right.name.clone()).sign(typ, claims),
            Sign::Secret => {
                let key = EncodingKey::from_secret(CLIENT_SECRET.as_bytes()).expect("a key");
                let mut header = Header::new(Algorithm::HS256);
                header.typ = typ;
                jsonwebtoken::encode(&header, claims, &key).expect("a token")
            }
            Sign::None => {
                let part = |v: &Value| URL_SAFE_NO_PAD.encode(v.to_string());
                let mut header = json!({ "alg": "none" });
                if let Some(typ) = typ {
                    header["typ"] = json!(typ);
                }
                format!("{}.{}.", part(&header), part(claims))
            }
            Sign::Missing => String::new(),
        }
    }
}

fn say(status: StatusCode, body: &Value) -> Response {
    let json = [(header::CONTENT_TYPE, "application/json")];
    (status, json, body.to_string()).into_response()
}

fn pairs(text: &str) -> HashMap<String, String> {
    form_urlencoded::parse(text.as_bytes())
        .into_owned()
        .collect()
}

async fn describe(State(shared): State<Common>) -> Response {
    let mut shared = shared.lock().expect("nobody panics here");
    shared.count("/.well-known/openid-configuration");
    if shared.switches.down {
        return StatusCode::BAD_GATEWAY.into_response();
    }
    let (i, at) = (&shared.issuer, &shared.at);
    let mut about = json!({
        "issuer": i,
        "authorization_endpoint": format!("{i}/authorize"),
        "pushed_authorization_request_endpoint": format!("{at}/par"),
        "token_endpoint": format!("{at}/token"),
        "jwks_uri": format!("{at}/keys"),
        "response_types_supported": ["code"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "authorization_challenge_endpoint": format!("{at}{}", typed::CHALLENGE),
        "idp_password_endpoint": format!("{at}{}", typed::CHANGE),
        "authorization_response_iss_parameter_supported": true,
        "prompt_values_supported": ["none", "login", "select_account", "create"],
    });
    let said = about.as_object_mut().expect("an object");
    shared.change(said, &shared.switches.discovery);
    if shared.switches.padding > 0 {
        said.insert("padding".into(), json!("x".repeat(shared.switches.padding)));
    }
    say(StatusCode::OK, &about)
}

async fn keys(State(shared): State<Common>) -> Response {
    let mut shared = shared.lock().expect("nobody panics here");
    shared.count("/keys");
    if shared.switches.down {
        return StatusCode::BAD_GATEWAY.into_response();
    }
    // One that nobody can read must not disturb the other.
    let strange = json!({ "kty": "new", "kid": "strange" });
    say(
        StatusCode::OK,
        &json!({ "keys": [strange, shared.key.public()] }),
    )
}

async fn authorize(State(common): State<Common>, RawQuery(query): RawQuery) -> Response {
    let mut shared = common.lock().expect("nobody panics here");
    shared.count("/authorize");
    let mut asked = pairs(&query.unwrap_or_default());
    asked.remove("sid");
    // What concerns an account only the program itself may say.
    let mut allowed = !asked.contains_key("idp_purpose");
    // A reference works once, and nothing beside it counts.
    if let Some(reference) = asked.get("request_uri") {
        let pushed = shared.pushed.remove(reference);
        (asked, allowed) = (pushed.unwrap_or_default(), true);
    }
    shared.given.said.insert("/authorize", asked.clone());
    let text = |name: &str| asked.get(name).cloned().unwrap_or_default();
    let mut back = Map::new();
    back.insert("state".into(), json!(text("state")));
    back.insert("iss".into(), json!(shared.issuer));
    let fine = allowed
        && text("client_id") == CLIENT_ID
        && text("response_type") == "code"
        && text("scope").split(' ').any(|s| s == "openid")
        && text("code_challenge_method") == "S256"
        && !text("code_challenge").is_empty()
        && !text("nonce").is_empty();
    if fine {
        back.insert("code".into(), json!(code(&common, &mut shared, &asked)));
    } else {
        back.insert("error".into(), json!("invalid_request"));
    }
    shared.change(&mut back, &shared.switches.answer);
    let mut query = form_urlencoded::Serializer::new(String::new());
    for (name, value) in &back {
        query.append_pair(name, value.as_str().unwrap_or_default());
    }
    let to = format!("{}?{}", text("redirect_uri"), query.finish());
    (StatusCode::SEE_OTHER, [(header::LOCATION, to)]).into_response()
}

/// Signs somebody in for this request, and gives a code for it.
fn code(common: &Common, shared: &mut Shared, asked: &HashMap<String, String>) -> String {
    shared.counter += 1;
    let code = format!("code-{}", shared.counter);
    let mut began = asked.clone();
    if let Some(sid) = events::signs_in(common, shared, &began) {
        began.insert("sid".into(), sid);
    }
    shared.codes.insert(code.clone(), began);
    code
}

async fn token(State(shared): State<Common>, headers: HeaderMap, body: String) -> Response {
    let mut shared = shared.lock().expect("nobody panics here");
    shared.count("/token");
    if let Some(status) = shared.switches.token_status {
        let status = StatusCode::from_u16(status).expect("a status");
        let elsewhere = [(header::LOCATION, format!("{}/token", shared.issuer))];
        return (status, elsewhere).into_response();
    }
    let form = pairs(&body);
    let text = |name: &str| form.get(name).cloned().unwrap_or_default();
    let methods = shared
        .switches
        .discovery
        .get("token_endpoint_auth_methods_supported");
    let post_only = methods == Some(&json!(["client_secret_post"]));
    if (post_only && basic(&headers).is_some()) || !shared.knows(&headers, &form) {
        return say(
            StatusCode::UNAUTHORIZED,
            &json!({ "error": "invalid_client" }),
        );
    }
    // A code works once.
    let began = shared.codes.remove(&text("code")).unwrap_or_default();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(text("code_verifier")));
    if began.get("code_challenge") != Some(&challenge)
        || began.get("redirect_uri") != Some(&text("redirect_uri"))
        || text("grant_type") != "authorization_code"
    {
        return say(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "invalid_grant" }),
        );
    }
    if let Some(sid) = began.get("sid") {
        shared.redeemed(sid);
    }
    let claims = shared.claims(&began);
    let (sign, typ) = (shared.switches.sign, shared.switches.typ.clone());
    let token = shared.sign(sign, &typ, &claims, &shared.key, &shared.watched.key);
    let mut tokens = json!({ "access_token": "at", "token_type": "Bearer", "expires_in": 120 });
    if !token.is_empty() {
        tokens["id_token"] = json!(token);
    }
    say(StatusCode::OK, &tokens)
}

/// Name and password of the header, each encoded like a form (RFC 6749, 2.3.1).
fn basic(headers: &HeaderMap) -> Option<(String, String)> {
    let sent = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let sent = STANDARD.decode(sent.strip_prefix("Basic ")?).ok()?;
    let sent = String::from_utf8(sent).ok()?;
    let (id, secret) = sent.split_once(':')?;
    let plain = |s: &str| pairs(&format!("x={s}")).remove("x");
    Some((plain(id)?, plain(secret)?))
}
