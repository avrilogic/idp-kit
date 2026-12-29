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
use crate::public::{INSIDE, Names, open};
use crate::rights::Needed;
use crate::token::{KEPT, KeySet, Keys};
use crate::typed::Words;
use crate::web::{self, Login, Way, clean};
use crate::{Hinted, Kind, Person, Proves, Purpose, Refusal, Settings, Trip, Wish, Wrong, token};

/// Bytes of one answer.
const MAX_ANSWER: usize = 1 << 20;
/// A provider that did not answer is not asked again before: else everybody who
/// tries waits out the time behind the one before.
const FAILED: Duration = Duration::from_secs(10);
/// Whoever signed in there within so many seconds has done it again already.
/// Less than what the guard calls lately: there has to be time left to do what
/// it was for.
const ANEW: &str = "300";

pub(crate) fn refuse<T>(kind: Kind, reason: impl Into<String>) -> Result<T, Refusal> {
    let reason = reason.into();
    let tell = None;
    Err(Refusal { kind, reason, tell })
}

/// What the provider says about itself (OpenID Connect Discovery 1.0).
#[derive(Deserialize)]
pub(crate) struct About {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    pushed_authorization_request_endpoint: Option<String>,
    pub authorization_challenge_endpoint: Option<String>,
    pub idp_password_endpoint: Option<String>,
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
    prompt_values_supported: Option<Vec<String>>,
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
}

impl About {
    /// The page to open for a wish. A provider that does not say what it
    /// understands gets what every one does: Google says nothing.
    fn prompt(&self, wish: &Wish) -> Option<&'static str> {
        let announced = self.prompt_values_supported.as_deref().unwrap_or_default();
        let has = |value: &str| announced.iter().any(|a| a == value);
        match wish {
            Wish::SignUp if has("create") => Some("create"),
            Wish::Again if has("login") => Some("login"),
            Wish::Again => Some("select_account"),
            _ if has("login") || has("create") => None,
            _ => Some("select_account"),
        }
    }

    /// Whether the secret goes into the header. Said outright: trying both ways
    /// would show the code twice, and it works once.
    pub fn basic(&self) -> bool {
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

/// One provider, for as long as the service runs. It remembers where things are
/// there, and no person.
pub struct Provider {
    issuer: String,
    redirect: String,
    way: Arc<Way>,
    known: Mutex<Known>,
    keys: Keys,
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

    /// The part of it that people know: "Sign in with id.example.org". With its
    /// port, if it has one of its own.
    #[must_use]
    pub fn host(&self) -> String {
        let origin = crate::idp::host(&self.issuer);
        let name = origin.split_once("://").map(|(_, name)| name.to_owned());
        name.unwrap_or(origin)
    }
}

impl Provider {
    /// Checks the settings. Opens no connection.
    pub fn new(settings: Settings) -> Result<Provider, Wrong> {
        Provider::made(settings, false)
    }

    /// The same for a provider that somebody has named whom the service does not
    /// trust with its own network: the administrator of one of many customers.
    ///
    /// The service goes to public addresses only, for the description and for
    /// everything that it names, and looks at the address that it connects to,
    /// not at one from before. So no name can lead it to a private network, to
    /// this machine or to the data service of a cloud. The issuer needs `https`
    /// and a name; a proxy from the environment is not used. What is refused is
    /// [`Kind::Unavailable`], with the reason for the log.
    ///
    /// The feature `testing` lets through every
    /// [`TestProvider`](crate::testing::TestProvider) that runs in this program,
    /// and nothing else.
    pub fn public(settings: Settings) -> Result<Provider, Wrong> {
        Provider::made(settings, true)
    }

    fn made(settings: Settings, public: bool) -> Result<Provider, Wrong> {
        web::fits("issuer", &settings.issuer)?;
        if public && !Url::parse(&settings.issuer).is_ok_and(|u| open(&u)) {
            let issuer = &settings.issuer;
            let why = "needs https and a name, as strangers can reach it";
            return Err(Wrong(format!("issuer {issuer:?}: {why}")));
        }
        web::fits("redirect", &settings.redirect)?;
        web::named(&settings.client_id, &settings.client_secret)?;
        let issuer = settings.issuer.trim_end_matches('/').to_owned();
        let way = Way {
            http: web::client(|c| match public {
                true => c.no_proxy().dns_resolver(Names),
                false => c,
            })?,
            public,
            at: issuer.clone(),
            id: settings.client_id,
            login: Login::Secret(settings.client_secret),
            issuer: issuer.clone(),
            lost: None,
            ca: None,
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
            keys: Keys::default(),
        }
    }

    /// Where to send the browser, and what to keep until it is back. `wish` is a
    /// [`Wish`], or one with [`Wish::hint`].
    ///
    /// # Errors
    ///
    /// [`Kind::Unavailable`], and [`Kind::NotAllowed`] if the provider does not
    /// let this program move or separate accounts.
    pub async fn begin(&self, wish: impl Into<Hinted>) -> Result<(String, Trip), Refusal> {
        let Hinted { wish, hint } = wish.into();
        let about = self.about().await?;
        let mut more = vec![
            ("prompt", about.prompt(&wish).unwrap_or_default()),
            ("login_hint", &hint),
        ];
        let mut trip = new_trip();
        match &wish {
            Wish::SignIn | Wish::SignUp | Wish::Again => {}
            Wish::Move(account) => {
                trip.purpose = Some(Purpose::Move);
                let hash = account.hash.as_ref().map(|hash| hash.0.as_str());
                more.extend([
                    ("move_email", account.email.as_deref().unwrap_or_default()),
                    ("move_name", account.name.as_deref().unwrap_or_default()),
                    ("move_hash", hash.unwrap_or_default()),
                ]);
                if account.administrative {
                    more.push(("move_administrative", "true"));
                }
            }
            Wish::Separate { subject } => {
                trip.purpose = Some(Purpose::Separate);
                trip.subject = Some(subject.clone());
            }
        }
        if let Some(purpose) = trip.purpose {
            more.push(("idp_purpose", purpose.word()));
        }
        more.retain(|(_, value)| !value.is_empty());
        self.go(&about, &more, trip).await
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
        let mut trip = new_trip();
        trip.proves = Some(Proves {
            subject: subject.to_owned(),
            needed: needed.word().to_owned(),
        });
        self.go(&about, &more, trip).await
    }

    /// What to ask for on a trip.
    pub(crate) fn asks<'a>(&'a self, trip: &'a Trip, proof: &'a str) -> Vec<(&'a str, &'a str)> {
        vec![
            ("redirect_uri", &self.redirect),
            ("scope", "openid email profile"),
            ("state", &trip.state),
            ("nonce", &trip.nonce),
            ("code_challenge", proof),
            ("code_challenge_method", "S256"),
        ]
    }

    async fn go(
        &self,
        about: &About,
        more: &[(&str, &str)],
        trip: Trip,
    ) -> Result<(String, Trip), Refusal> {
        let proof = proof(&trip);
        let mut asked = self.asks(&trip, &proof);
        asked.push(("response_type", "code"));
        asked.extend(more);
        let push = about.pushed_authorization_request_endpoint.as_deref();
        // What a program says about an account is nothing for the browser, and
        // idp believes it only from the program itself.
        let address = if trip.purpose.is_some() || (self.way.signs() && push.is_some()) {
            let reference = self.push(push, &asked).await?;
            // The browser carries the reference and nothing else.
            self.page(about, &[("request_uri", &reference)])?
        } else {
            self.page(about, &asked)?
        };
        Ok((address, trip))
    }

    /// Where the browser goes with this.
    pub(crate) fn page(&self, about: &About, carries: &[(&str, &str)]) -> Result<String, Refusal> {
        let address = &about.authorization_endpoint;
        let page = Url::parse(address);
        let mut page = page.or_else(|e| refuse(Kind::Unavailable, format!("{address}: {e}")))?;
        page.query_pairs_mut()
            .append_pair("client_id", &self.way.id)
            .extend_pairs(carries);
        Ok(page.into())
    }

    /// Puts the request down at the provider (RFC 9126).
    async fn push(&self, address: Option<&str>, asked: &[(&str, &str)]) -> Result<String, Refusal> {
        let address = self.offers(address, "does not take requests from programs")?;
        let said = Words::read(self.post(address, asked, true).await?);
        match said.text("request_uri") {
            reference if said.answer.status.is_success() && !reference.is_empty() => {
                Ok(reference.to_owned())
            }
            _ => Err(said.refusal(&[])),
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
        self.arrive(&about, trip, &code).await
    }

    /// Makes a person out of a code.
    pub(crate) async fn arrive(
        &self,
        about: &About,
        trip: &Trip,
        code: &str,
    ) -> Result<Person, Refusal> {
        let raw = self.redeem(about, code, trip).await?;
        let header = token::header(&raw)?;
        let keys = self.keys(about, &header).await?;
        let person = token::read(&raw, &header, &keys, &about.issuer, &self.way.id, trip)?;
        if trip.purpose == Some(Purpose::Separate) {
            let subject = trip.subject.as_deref().unwrap_or_default();
            back(&person, subject)?;
        }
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
        let answer = self.post(&about.token_endpoint, &form, about.basic());
        let answer = answer.await?;
        let status = answer.status;
        let body: Value = serde_json::from_slice(&answer.body).unwrap_or_default();
        if !status.is_success() {
            let kind = if status.is_client_error() {
                Kind::Invalid
            } else {
                Kind::Unavailable
            };
            let error = clean(body["error"].as_str().unwrap_or_default());
            let status = status.as_u16();
            return refuse(kind, format!("the token endpoint says {status} {error:?}"));
        }
        match body["id_token"].as_str() {
            Some(raw) => Ok(raw.to_owned()),
            None => refuse(Kind::Invalid, "the token endpoint sent no ID token"),
        }
    }

    /// The provider's own description, kept for a while. One request at a time
    /// asks for it: anybody may begin a sign-in.
    pub(crate) async fn about(&self) -> Result<Arc<About>, Refusal> {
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
            if !self.way.fits(address) {
                let address = clean(address);
                let not = if self.way.public { INSIDE } else { "not https" };
                return refuse(
                    Kind::Unavailable,
                    format!("{at} names {address:?}, which is {not}"),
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
        let fetch = || self.get::<KeySet>(&about.jwks_uri);
        self.keys.fitting(header, fetch).await
    }

    async fn get<T: DeserializeOwned>(&self, address: &str) -> Result<T, Refusal> {
        let answer = self.call(self.way.http.get(address)).await?;
        if answer.status != StatusCode::OK {
            let status = answer.status.as_u16();
            return refuse(Kind::Unavailable, format!("{address} says {status}"));
        }
        serde_json::from_slice(&answer.body)
            .or_else(|e| refuse(Kind::Unavailable, format!("{address}: {e}")))
    }

    async fn call(&self, request: RequestBuilder) -> Result<web::Answer, Refusal> {
        let answer = self.way.call(request, MAX_ANSWER).await;
        answer.or_else(|e| refuse(Kind::Unavailable, e))
    }

    pub(crate) async fn post(
        &self,
        address: &str,
        form: &[(&str, &str)],
        basic: bool,
    ) -> Result<web::Answer, Refusal> {
        match self.way.post(address, form, basic) {
            Ok(request) => self.call(request).await,
            Err(e) => refuse(Kind::Unavailable, e),
        }
    }

    /// The address that the provider named for programs, if one can ask there.
    pub(crate) fn offers<'a>(
        &self,
        address: Option<&'a str>,
        not: &str,
    ) -> Result<&'a str, Refusal> {
        match address.filter(|address| !address.is_empty()) {
            None => refuse(Kind::NotAllowed, format!("the provider {not}")),
            Some(address) if self.way.own(address) => Ok(address),
            Some(address) => {
                let address = clean(address);
                let not = if self.way.public {
                    INSIDE
                } else {
                    "not for programs"
                };
                let why = format!("the provider names {address:?}, which is {not}");
                refuse(Kind::Unavailable, why)
            }
        }
    }
}

pub(crate) fn new_trip() -> Trip {
    Trip {
        state: random(),
        nonce: random(),
        verifier: random(),
        proves: None,
        purpose: None,
        subject: None,
    }
}

/// What the browser may see of the verifier (RFC 7636).
pub(crate) fn proof(trip: &Trip) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(&trip.verifier))
}

fn back(person: &Person, subject: &str) -> Result<(), Refusal> {
    if subject.is_empty() || person.subject != subject {
        return refuse(Kind::SomebodyElse, "somebody else came back");
    }
    Ok(())
}

impl Proves {
    /// The provider may not have done what it was asked for.
    fn hold(&self, person: &Person) -> Result<(), Refusal> {
        back(person, &self.subject)?;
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
