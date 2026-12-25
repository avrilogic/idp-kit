//! The way there and back.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::Jwk;
use rand::RngExt;
use reqwest::{RequestBuilder, StatusCode, header};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use tokio::time::Instant;
use url::{Url, form_urlencoded};

use crate::{Kind, Person, Refusal, Settings, Trip, Wish, Wrong, token};

/// For one answer.
const PATIENCE: Duration = Duration::from_secs(10);
/// Bytes of one answer.
const MAX_ANSWER: usize = 1 << 20;
/// How long addresses and keys are kept.
const KEPT: Duration = Duration::from_secs(60 * 60);
/// A provider that did not answer is not asked again before: else everybody who
/// tries waits out the time behind the one before.
const FAILED: Duration = Duration::from_secs(10);
/// A key we do not know fetches the keys anew, but not more often than this.
const KEYS_APART: Duration = Duration::from_secs(30);

pub(crate) fn refuse<T>(kind: Kind, reason: impl Into<String>) -> Result<T, Refusal> {
    let reason = reason.into();
    Err(Refusal { kind, reason })
}

/// A foreign text as one short line.
pub(crate) fn clean(s: &str) -> String {
    let line: String = s.chars().filter(|c| !c.is_control()).collect();
    line.trim().chars().take(100).collect()
}

/// https, or http on this machine: a code and the secret travel over it.
fn safe(url: &Url) -> bool {
    let here = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    url.scheme() == "https" || (url.scheme() == "http" && here)
}

/// What the provider says about itself (OpenID Connect Discovery 1.0).
#[derive(Deserialize)]
struct About {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
    prompt_values_supported: Option<Vec<String>>,
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
}

impl About {
    /// The page to open for a wish. A provider that does not say what it
    /// understands gets what every one does: Google says nothing.
    fn prompt(&self, wish: Wish) -> Option<&'static str> {
        let announced = self.prompt_values_supported.as_deref().unwrap_or_default();
        let has = |value: &str| announced.iter().any(|a| a == value);
        match wish {
            Wish::SignUp if has("create") => Some("create"),
            Wish::Again if has("login") => Some("login"),
            Wish::SignIn | Wish::SignUp if has("login") || has("create") => None,
            _ => Some("select_account"),
        }
    }

    /// Whether the secret goes into the header. Said outright: trying both ways
    /// would show the code twice, and it works once.
    fn basic(&self) -> bool {
        let methods = self.token_endpoint_auth_methods_supported.as_deref();
        methods.is_none_or(|m| {
            m.iter().any(|m| m == "client_secret_basic")
                || !m.iter().any(|m| m == "client_secret_post")
        })
    }
}

#[derive(Default)]
struct Known {
    about: Option<(Instant, Arc<About>)>,
    failed: Option<(Instant, Refusal)>,
}

#[derive(Default)]
struct Keys {
    at: Option<Instant>,
    list: Vec<Jwk>,
}

/// One provider, for as long as the service runs. It remembers where things are
/// there, and no person.
pub struct Provider {
    settings: Settings,
    http: reqwest::Client,
    known: Mutex<Known>,
    keys: Mutex<Keys>,
}

impl fmt::Debug for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Provider({})", self.settings.issuer)
    }
}

impl Provider {
    /// Checks the settings. Opens no connection.
    pub fn new(mut settings: Settings) -> Result<Provider, Wrong> {
        for (name, address) in [
            ("issuer", &settings.issuer),
            ("redirect", &settings.redirect),
        ] {
            let wrong = |why: &str| Err(Wrong(format!("{name} {address:?}: {why}")));
            match Url::parse(address) {
                Err(e) => return wrong(&e.to_string()),
                Ok(u) if !safe(&u) => {
                    return wrong("needs https (http only on this machine)");
                }
                Ok(u)
                    if u.query().is_some()
                        || u.fragment().is_some()
                        || !u.username().is_empty()
                        || u.password().is_some() =>
                {
                    return wrong("without a query, a fragment or a login");
                }
                Ok(_) => {}
            }
        }
        if settings.client_id.is_empty() {
            return Err(Wrong("client id: missing".into()));
        }
        if settings.client_secret.0.is_empty() {
            return Err(Wrong("client secret: missing".into()));
        }
        settings.issuer = settings.issuer.trim_end_matches('/').to_owned();
        let http = reqwest::Client::builder()
            .user_agent(concat!("idp-kit/", env!("CARGO_PKG_VERSION")))
            .timeout(PATIENCE)
            // One would carry the secret somewhere else.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| Wrong(format!("no HTTP client: {e}")))?;
        Ok(Provider {
            settings,
            http,
            known: Mutex::default(),
            keys: Mutex::default(),
        })
    }

    /// Where to send the browser, and what to keep until it is back.
    pub async fn begin(&self, wish: Wish) -> Result<(String, Trip), Refusal> {
        let about = self.about().await?;
        let random = || URL_SAFE_NO_PAD.encode(rand::rng().random::<[u8; 32]>());
        let trip = Trip {
            state: random(),
            nonce: random(),
            verifier: random(),
        };
        let mut page = Url::parse(&about.authorization_endpoint).or_else(|e| {
            refuse(
                Kind::Unavailable,
                format!("{}: {e}", about.authorization_endpoint),
            )
        })?;
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(&trip.verifier));
        page.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.settings.client_id)
            .append_pair("redirect_uri", &self.settings.redirect)
            .append_pair("scope", "openid email profile")
            .append_pair("state", &trip.state)
            .append_pair("nonce", &trip.nonce)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        if let Some(prompt) = about.prompt(wish) {
            page.query_pairs_mut().append_pair("prompt", prompt);
        }
        Ok((page.into(), trip))
    }

    /// Who came back. `query` is the callback's, as it arrived. A trip is good
    /// for one call: take it out of the store before.
    pub async fn finish(&self, trip: &Trip, query: &str) -> Result<Person, Refusal> {
        let answer = Answer::read(query)?;
        let about = self.about().await?;
        // RFC 9207: whose answer it is, before anything in it is believed.
        match &answer.iss {
            Some(iss) if *iss != about.issuer => {
                return refuse(
                    Kind::Invalid,
                    format!("the answer comes from {:?}", clean(iss)),
                );
            }
            None if about.authorization_response_iss_parameter_supported => {
                return refuse(Kind::Invalid, "the answer does not say whose it is");
            }
            _ => {}
        }
        if trip.state.is_empty() || answer.state.as_ref() != Some(&trip.state) {
            return refuse(Kind::Invalid, "the answer belongs to another sign-in");
        }
        if let Some(error) = &answer.error {
            let kind = match error.as_str() {
                "server_error" | "temporarily_unavailable" => Kind::Unavailable,
                "access_denied"
                | "login_required"
                | "interaction_required"
                | "consent_required"
                | "account_selection_required" => Kind::Cancelled,
                _ => Kind::Invalid,
            };
            return refuse(kind, format!("the provider says {:?}", clean(error)));
        }
        let Some(code) = answer.code.filter(|c| !c.is_empty()) else {
            return refuse(Kind::Invalid, "the answer has no code");
        };
        let raw = self.redeem(&about, &code, trip).await?;
        let header = token::header(&raw)?;
        let keys = self.keys(&about, &header).await?;
        token::read(
            &raw,
            &header,
            &keys,
            &about.issuer,
            &self.settings.client_id,
            &trip.nonce,
        )
    }

    /// The request that turns the code into an ID token. Not async: the
    /// serializer is not Send, and across an await it would keep every server on
    /// several threads from using this.
    fn redemption(&self, about: &About, code: &str, trip: &Trip) -> RequestBuilder {
        let (id, secret) = (&self.settings.client_id, &self.settings.client_secret.0);
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair("grant_type", "authorization_code")
            .append_pair("code", code)
            .append_pair("redirect_uri", &self.settings.redirect)
            .append_pair("code_verifier", &trip.verifier);
        let mut request = self.http.post(&about.token_endpoint);
        if about.basic() {
            // RFC 6749, 2.3.1: both parts are encoded like a form first.
            let part = |s: &str| form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
            request = request.basic_auth(part(id), Some(part(secret)));
        } else {
            form.append_pair("client_id", id)
                .append_pair("client_secret", secret);
        }
        request
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form.finish())
    }

    /// The code for an ID token.
    async fn redeem(&self, about: &About, code: &str, trip: &Trip) -> Result<String, Refusal> {
        let request = self.redemption(about, code, trip);
        let (status, body) = self.call(request).await?;
        let body: Value = serde_json::from_slice(&body).unwrap_or_default();
        if !status.is_success() {
            let kind = if status.is_client_error() {
                Kind::Invalid
            } else {
                Kind::Unavailable
            };
            let error = clean(body["error"].as_str().unwrap_or_default());
            return refuse(kind, format!("the token endpoint says {status} {error:?}"));
        }
        match body["id_token"].as_str() {
            Some(raw) => Ok(raw.to_owned()),
            None => refuse(Kind::Invalid, "the token endpoint sent no ID token"),
        }
    }

    /// The provider's own description, kept for a while. One request at a time
    /// asks for it: anybody may begin a sign-in.
    async fn about(&self) -> Result<Arc<About>, Refusal> {
        let mut known = self.known.lock().await;
        if let Some((_, about)) = known.about.as_ref().filter(|(at, _)| at.elapsed() < KEPT) {
            return Ok(about.clone());
        }
        if let Some((_, why)) = known
            .failed
            .as_ref()
            .filter(|(at, _)| at.elapsed() < FAILED)
        {
            return Err(why.clone());
        }
        match self.discover().await {
            Ok(about) => {
                let about = Arc::new(about);
                *known = Known {
                    about: Some((Instant::now(), about.clone())),
                    failed: None,
                };
                Ok(about)
            }
            Err(why) => {
                known.failed = Some((Instant::now(), why.clone()));
                Err(why)
            }
        }
    }

    async fn discover(&self) -> Result<About, Refusal> {
        let issuer = &self.settings.issuer;
        let at = format!("{issuer}/.well-known/openid-configuration");
        let about: About = self.get(&at).await?;
        if about.issuer.trim_end_matches('/') != issuer {
            let other = clean(&about.issuer);
            return refuse(
                Kind::Unavailable,
                format!("{at} names the issuer {other:?}"),
            );
        }
        for address in [
            &about.authorization_endpoint,
            &about.token_endpoint,
            &about.jwks_uri,
        ] {
            if !Url::parse(address).is_ok_and(|u| safe(&u)) {
                let address = clean(address);
                return refuse(
                    Kind::Unavailable,
                    format!("{at} names {address:?}, which is not https"),
                );
            }
        }
        Ok(about)
    }

    /// The keys that may have signed a token with this header.
    async fn keys(
        &self,
        about: &About,
        header: &jsonwebtoken::Header,
    ) -> Result<Vec<Jwk>, Refusal> {
        #[derive(Deserialize)]
        struct Set {
            keys: Vec<Value>,
        }
        let mut kept = self.keys.lock().await;
        let fit = token::fitting(&kept.list, header);
        // An old list may hold a key that the provider has withdrawn.
        let enough = if fit.is_empty() { KEYS_APART } else { KEPT };
        if kept.at.is_some_and(|at| at.elapsed() < enough) {
            return Ok(fit);
        }
        let set: Set = self.get(&about.jwks_uri).await?;
        // One that this library cannot read is skipped: there may be others.
        let keys = set.keys.into_iter();
        kept.list = keys
            .filter_map(|k| serde_json::from_value(k).ok())
            .collect();
        kept.at = Some(Instant::now());
        Ok(token::fitting(&kept.list, header))
    }

    async fn get<T: DeserializeOwned>(&self, address: &str) -> Result<T, Refusal> {
        let (status, body) = self.call(self.http.get(address)).await?;
        if status != StatusCode::OK {
            return refuse(Kind::Unavailable, format!("{address} says {status}"));
        }
        serde_json::from_slice(&body)
            .or_else(|e| refuse(Kind::Unavailable, format!("{address}: {e}")))
    }

    async fn call(&self, request: RequestBuilder) -> Result<(StatusCode, Vec<u8>), Refusal> {
        let away = |e: reqwest::Error| Refusal {
            kind: Kind::Unavailable,
            reason: chain(&e),
        };
        let request = request.header(header::ACCEPT, "application/json");
        let mut answer = request.send().await.map_err(away)?;
        let mut body = vec![];
        while let Some(part) = answer.chunk().await.map_err(away)? {
            body.extend_from_slice(&part);
            if body.len() > MAX_ANSWER {
                return refuse(
                    Kind::Unavailable,
                    format!("{}: the answer is too long", answer.url()),
                );
            }
        }
        Ok((answer.status(), body))
    }
}

/// An error with what caused it: reqwest alone says "error sending request".
fn chain(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut next = e.source();
    while let Some(e) = next {
        text = format!("{text}: {e}");
        next = e.source();
    }
    text
}

/// What the browser came back with.
#[derive(Default)]
struct Answer {
    code: Option<String>,
    state: Option<String>,
    iss: Option<String>,
    error: Option<String>,
}

impl Answer {
    fn read(query: &str) -> Result<Answer, Refusal> {
        let mut answer = Answer::default();
        for (name, value) in form_urlencoded::parse(query.trim_start_matches('?').as_bytes()) {
            let field = match &*name {
                "code" => &mut answer.code,
                "state" => &mut answer.state,
                "iss" => &mut answer.iss,
                "error" => &mut answer.error,
                _ => continue,
            };
            // RFC 6749, 3.1: none more than once.
            if field.replace(value.into_owned()).is_some() {
                return refuse(Kind::Invalid, format!("the answer names {name} twice"));
            }
        }
        Ok(answer)
    }
}
