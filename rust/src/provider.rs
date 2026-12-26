//! The way there and back.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::Jwk;
use reqwest::{RequestBuilder, StatusCode};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use tokio::time::Instant;
use url::{Url, form_urlencoded};

use crate::key::random;
use crate::rights::Needed;
use crate::web::{self, Login, Way, clean, safe};
use crate::{Kind, Person, Proves, Refusal, Settings, Trip, Wish, Wrong, token};

/// Bytes of one answer.
const MAX_ANSWER: usize = 1 << 20;
/// How long addresses and keys are kept.
const KEPT: Duration = Duration::from_secs(60 * 60);
/// A provider that did not answer is not asked again before: else everybody who
/// tries waits out the time behind the one before.
const FAILED: Duration = Duration::from_secs(10);
/// Whoever signed in there within so many seconds has done it again already.
/// Less than what the guard calls lately: there has to be time left to do what
/// it was for.
const ANEW: &str = "300";
/// A key we do not know fetches the keys anew, but not more often than this.
const KEYS_APART: Duration = Duration::from_secs(30);

pub(crate) fn refuse<T>(kind: Kind, reason: impl Into<String>) -> Result<T, Refusal> {
    let reason = reason.into();
    Err(Refusal { kind, reason })
}

/// What the provider says about itself (OpenID Connect Discovery 1.0).
#[derive(Deserialize)]
struct About {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    pushed_authorization_request_endpoint: Option<String>,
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
    issuer: String,
    redirect: String,
    way: Arc<Way>,
    known: Mutex<Known>,
    keys: Mutex<Keys>,
}

impl fmt::Debug for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Provider({})", self.issuer)
    }
}

impl Provider {
    /// The provider's own name for itself, an address. What an account is linked
    /// with belongs to it.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
}

impl Provider {
    /// Checks the settings. Opens no connection.
    pub fn new(settings: Settings) -> Result<Provider, Wrong> {
        web::fits("issuer", &settings.issuer)?;
        web::fits("redirect", &settings.redirect)?;
        web::named(&settings.client_id, &settings.client_secret)?;
        let issuer = settings.issuer.trim_end_matches('/').to_owned();
        let way = Way {
            http: web::client(|c| c)?,
            at: issuer.clone(),
            id: settings.client_id,
            login: Login::Secret(settings.client_secret),
            lost: None,
        };
        Ok(Provider::over(Arc::new(way), issuer, settings.redirect))
    }

    /// The provider at the end of a way. Only the browser goes to its public
    /// address, if the way leads elsewhere.
    pub(crate) fn over(way: Arc<Way>, issuer: String, redirect: String) -> Provider {
        Provider {
            issuer,
            redirect,
            way,
            known: Mutex::default(),
            keys: Mutex::default(),
        }
    }

    /// Where to send the browser, and what to keep until it is back.
    pub async fn begin(&self, wish: Wish) -> Result<(String, Trip), Refusal> {
        let about = self.about().await?;
        let more = about.prompt(wish).map(|prompt| ("prompt", prompt));
        self.go(&about, more.as_slice(), None).await
    }

    /// The same for somebody who is signed in here and has to show once more
    /// that it is them: what [`Answer::Needs`](crate::guard::Answer) says. Only
    /// `subject` can come back from this trip, and only having signed in there
    /// like this. Then put [`Person::signed_in`] into the session **that began
    /// it**; nothing else about the session changes.
    pub async fn prove(&self, needed: Needed, subject: &str) -> Result<(String, Trip), Refusal> {
        let about = self.about().await?;
        let mut more = vec![("max_age", ANEW)];
        match needed {
            Needed::Again => {}
            Needed::SecondFactor => more.push(("acr_values", "2")),
            Needed::Passkey => more.push(("acr_values", "phr")),
        }
        let proves = Proves {
            subject: subject.to_owned(),
            needed: needed.word().to_owned(),
        };
        self.go(&about, &more, Some(proves)).await
    }

    async fn go(
        &self,
        about: &About,
        more: &[(&'static str, &str)],
        proves: Option<Proves>,
    ) -> Result<(String, Trip), Refusal> {
        let trip = Trip {
            state: random(),
            nonce: random(),
            verifier: random(),
            proves,
        };
        let mut page = Url::parse(&about.authorization_endpoint).or_else(|e| {
            refuse(
                Kind::Unavailable,
                format!("{}: {e}", about.authorization_endpoint),
            )
        })?;
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(&trip.verifier));
        let mut asked = vec![
            ("response_type", "code"),
            ("redirect_uri", &self.redirect),
            ("scope", "openid email profile"),
            ("state", &trip.state),
            ("nonce", &trip.nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ];
        asked.extend(more);
        let pushed = match &about.pushed_authorization_request_endpoint {
            Some(address) if self.way.signs() => Some(self.push(address, &asked).await?),
            _ => None,
        };
        let id = ("client_id", self.way.id.as_str());
        match &pushed {
            // The browser carries the reference and nothing else.
            Some(reference) => page
                .query_pairs_mut()
                .extend_pairs([id, ("request_uri", reference.as_str())]),
            None => page
                .query_pairs_mut()
                .extend_pairs(&asked)
                .extend_pairs([id]),
        };
        Ok((page.into(), trip))
    }

    /// Puts the request down at the provider (RFC 9126).
    async fn push(&self, address: &str, asked: &[(&str, &str)]) -> Result<String, Refusal> {
        let (status, body) = self.post(address, asked, true).await?;
        let body: Value = serde_json::from_slice(&body).unwrap_or_default();
        match body["request_uri"].as_str() {
            Some(reference) if status.is_success() => Ok(reference.to_owned()),
            _ => {
                let error = clean(body["error"].as_str().unwrap_or_default());
                refuse(
                    Kind::Unavailable,
                    format!("the provider does not take the request: {status} {error:?}"),
                )
            }
        }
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
        let person = token::read(
            &raw,
            &header,
            &keys,
            &about.issuer,
            &self.way.id,
            &trip.nonce,
        )?;
        if let Some(proves) = &trip.proves {
            proves.hold(&person)?;
        }
        Ok(person)
    }

    /// The code for an ID token.
    async fn redeem(&self, about: &About, code: &str, trip: &Trip) -> Result<String, Refusal> {
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &self.redirect),
            ("code_verifier", &trip.verifier),
        ];
        let (status, body) = self
            .post(&about.token_endpoint, &form, about.basic())
            .await?;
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
        let issuer = &self.issuer;
        let at = format!("{}/.well-known/openid-configuration", self.way.at);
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
        // What this program asks for itself stays on the way that it trusts.
        let pushed = about.pushed_authorization_request_endpoint.as_ref();
        let own = [Some(&about.token_endpoint), Some(&about.jwks_uri), pushed];
        let here = |a: &String| {
            a.strip_prefix(&self.way.at)
                .is_some_and(|rest| rest.starts_with('/'))
        };
        if self.way.signs() && !own.iter().all(|a| a.is_some_and(here)) {
            return refuse(
                Kind::Unavailable,
                format!("{at} does not name its own addresses for programs"),
            );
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
        let (status, body) = self.call(self.way.http.get(address)).await?;
        if status != StatusCode::OK {
            return refuse(Kind::Unavailable, format!("{address} says {status}"));
        }
        serde_json::from_slice(&body)
            .or_else(|e| refuse(Kind::Unavailable, format!("{address}: {e}")))
    }

    async fn call(&self, request: RequestBuilder) -> Result<(StatusCode, Vec<u8>), Refusal> {
        match self.way.call(request, MAX_ANSWER).await {
            Ok(answer) => Ok((answer.status, answer.body)),
            Err(e) => refuse(Kind::Unavailable, e),
        }
    }

    async fn post(
        &self,
        address: &str,
        form: &[(&str, &str)],
        basic: bool,
    ) -> Result<(StatusCode, Vec<u8>), Refusal> {
        match self.way.post(address, form, basic) {
            Ok(request) => self.call(request).await,
            Err(e) => refuse(Kind::Unavailable, e),
        }
    }
}

impl Proves {
    /// The provider may not have done what it was asked for.
    fn hold(&self, person: &Person) -> Result<(), Refusal> {
        if self.subject.is_empty() || person.subject != self.subject {
            return refuse(Kind::SomebodyElse, "somebody else came back");
        }
        let needed = self.needed.parse::<Needed>();
        let needed = needed.or_else(|e| refuse(Kind::Invalid, format!("the trip: {e}")))?;
        let now = person.signed_in.now(None);
        if needed.is_met(&now) {
            return Ok(());
        }
        let ago = now.signed_in.map(|s| format!("{s} s ago"));
        let ago = ago.as_deref().unwrap_or("not said when");
        let (needed, strength) = (needed.word(), &person.signed_in.strength);
        refuse(
            Kind::NotEnough,
            format!("asked for {needed}; signed in {ago}, with {strength:?}"),
        )
    }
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
