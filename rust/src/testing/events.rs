//! What the provider for tests tells a program about sessions and accounts.
//! Whoever signs in has a session, and it lasts until the test ends it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use super::rights::{Says, late};
use super::{CLIENT_ID, CLIENT_SECRET, Common, Key, Shared, Sign, TestProvider, now, pairs, say};
use crate::Log;
use crate::key::random;
use crate::watch::{Claims, Settings};

pub(super) const ABOUT: &str = "/.well-known/ssf-configuration";
pub(super) const KEYS: &str = "/events/keys";
pub(super) const GRANT: &str = "/oauth/token";
pub(super) const POLL: &str = "/events/poll";
pub(super) const COMPARE: &str = "/events/compare";
const TYPES: &str = "https://schemas.openid.net/secevent/";
const SCOPE: &str = "ssf.read ssf.manage";

/// What goes wrong with sessions and accounts.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Events {
    /// Announces a sign-in so many milliseconds late.
    pub late: u64,
    /// Never announces it.
    pub missing: bool,
    /// Changes what is announced: `sid`, `sub`, `acr` or `txn`.
    pub announce: BTreeMap<String, String>,
    /// Ends the session `before` it is announced, or `after` that; both before
    /// anybody comes back.
    pub revoked: String,
    /// Who signs events.
    pub sign: Sign,
    /// What they say that they are, instead of `secevent+jwt`.
    pub typ: Option<String>,
    /// Changes what stands in them.
    pub claims: Map<String, Value>,
    /// Somebody else takes away what happens from now on.
    pub stolen: bool,
    /// Changes the description of the events.
    pub about: Map<String, Value>,
    /// What is said instead of it.
    pub about_says: Option<Says>,
    /// What is said to a program that asks or compares.
    pub says: Option<Says>,
}

/// What a program says when it compares.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Compared {
    /// The sessions that it holds.
    pub sessions: Vec<String>,
    /// The accounts that it knows.
    pub accounts: Vec<String>,
    /// There are no others.
    #[serde(default)]
    pub all_accounts: bool,
    /// Those that administer something there. None: it does not say.
    pub administrators: Option<Vec<String>>,
    /// How many accounts it keeps itself. None: it does not say.
    pub kept_here: Option<u64>,
}

struct Session {
    sub: String,
    acr: String,
    txn: String,
    redeemed: bool,
    began: Instant,
    /// The program is not told.
    hidden: bool,
    number: usize,
}

struct Account {
    state: &'static str,
    claims: Option<Claims>,
}

pub(super) struct Watched {
    pub key: Key,
    epoch: i64,
    /// Counts them.
    stream: usize,
    is_open: bool,
    number: i64,
    waiting: Vec<(i64, Value)>,
    tokens: HashSet<String>,
    sessions: BTreeMap<String, Session>,
    /// Counts them, also those that are over.
    signed_in: usize,
    accounts: BTreeMap<String, Account>,
    compared: Compared,
    unread: BTreeMap<String, String>,
}

impl Watched {
    pub fn new() -> Watched {
        Watched {
            key: Key::new("e1".into()),
            epoch: 1,
            stream: 0,
            is_open: false,
            number: 0,
            waiting: vec![],
            tokens: HashSet::new(),
            sessions: BTreeMap::new(),
            signed_in: 0,
            accounts: BTreeMap::new(),
            compared: Compared::default(),
            unread: BTreeMap::new(),
        }
    }

    /// All sessions, the oldest first.
    fn in_order(&self) -> Vec<(&String, &Session)> {
        let mut all: Vec<_> = self.sessions.iter().collect();
        all.sort_by_key(|(_, one)| one.number);
        all
    }

    fn name(&self, number: i64) -> String {
        format!("stream-{}.{number}", self.stream)
    }
}

impl TestProvider {
    /// Settings of a [watch](crate::watch::Watch) that asks it.
    pub fn watch(&self, log: Log) -> Settings {
        let issuer = self.shared().issuer.clone();
        Settings {
            address: issuer.clone(),
            issuer,
            client_id: CLIENT_ID.into(),
            client_secret: CLIENT_SECRET.into(),
            ca: None,
            log,
        }
    }

    fn with<T>(&self, f: impl FnOnce(&mut Shared) -> T) -> T {
        let mut shared = self.shared();
        let result = f(&mut shared);
        shared.bell.send_modify(|n| *n += 1);
        result
    }

    /// The names of somebody's sessions, in the order in which they signed in.
    pub fn sessions(&self, sub: &str) -> Vec<String> {
        let shared = self.shared();
        let all = shared.watched.in_order().into_iter();
        let all = all.filter(|(_, one)| one.sub == sub);
        all.map(|(sid, _)| sid.clone()).collect()
    }

    /// Signs somebody out there, by [`Person::session`](crate::Person::session).
    pub fn end_session(&self, sid: &str) {
        self.with(|shared| shared.end(sid));
    }

    /// Closes somebody's account, or lets them into this program no more.
    pub fn close_account(&self, sub: &str) {
        self.turn(sub, "closed", "account-disabled");
    }

    /// Takes that back.
    pub fn open_account(&self, sub: &str) {
        self.turn(sub, "open", "account-enabled");
    }

    /// Removes it for good.
    pub fn remove_account(&self, sub: &str) {
        self.turn(sub, "gone", "account-purged");
    }

    fn turn(&self, sub: &str, state: &'static str, event: &str) {
        self.with(|shared| {
            let one = shared.watched.accounts.entry(sub.to_owned());
            let claims = None;
            let one = one.or_insert(Account { state, claims });
            one.state = state;
            if state == "gone" {
                one.claims = None;
            }
            if state != "open" {
                shared.watched.sessions.retain(|_, one| one.sub != sub);
            }
            let whom = shared.user(sub);
            shared.tell(&format!("risc/event-type/{event}"), whom, Map::new());
        });
    }

    /// Somebody is called so from now on.
    pub fn rename(&self, sub: &str, claims: &Claims) {
        self.with(|shared| {
            let account = Account {
                state: "open",
                claims: Some(claims.clone()),
            };
            shared.watched.accounts.insert(sub.to_owned(), account);
            let whom = shared.user(sub);
            let detail = Map::from_iter([("claims".into(), json!(claims))]);
            shared.tell("caep/event-type/token-claims-change", whom, detail);
        });
    }

    /// A higher one is an idp that came back from a backup, a lower one an old
    /// copy of it. It begins with 1.
    pub fn set_epoch(&self, epoch: i64) {
        self.with(|shared| shared.watched.epoch = epoch);
    }

    /// An administrator closes the stream. The next comparison opens another.
    pub fn close_stream(&self) {
        self.with(|shared| {
            shared.watched.is_open = false;
            shared.watched.waiting.clear();
        });
    }

    /// No token of the program is good any more. It gets a new one.
    pub fn end_tokens(&self) {
        self.with(|shared| shared.watched.tokens.clear());
    }

    /// What the program said when it compared last.
    pub fn compared(&self) -> Compared {
        self.shared().watched.compared.clone()
    }

    /// What the program could not read, by the name of the event.
    pub fn unread(&self) -> BTreeMap<String, String> {
        self.shared().watched.unread.clone()
    }
}

impl Shared {
    fn user(&self, sub: &str) -> Value {
        json!({ "format": "iss_sub", "iss": self.issuer, "sub": sub })
    }

    fn of(&self, sub: &str, sid: &str) -> Value {
        let session = json!({ "format": "opaque", "id": sid });
        json!({ "format": "complex", "user": self.user(sub), "session": session })
    }

    /// Adds an event, if there is a stream.
    fn tell(&mut self, typ: &str, whom: Value, mut detail: Map<String, Value>) {
        if !self.watched.is_open {
            return;
        }
        self.watched.number += 1;
        if self.switches.events.stolen {
            return;
        }
        let number = self.watched.number;
        detail.insert("event_timestamp".into(), json!(now()));
        let mut content = json!({
            "iss": self.issuer,
            "aud": CLIENT_ID,
            "iat": now(),
            "jti": self.watched.name(number),
            "idp_number": number,
            "sub_id": whom,
        });
        if let Some(txn) = detail.remove("txn") {
            content["txn"] = txn;
        }
        content["events"] = Map::from_iter([(format!("{TYPES}{typ}"), json!(detail))]).into();
        self.watched.waiting.push((number, content));
    }

    fn end(&mut self, sid: &str) {
        if let Some(one) = self.watched.sessions.remove(sid) {
            let whom = self.of(&one.sub, sid);
            self.tell("caep/event-type/session-revoked", whom, Map::new());
        }
    }

    pub(super) fn is_signed_in(&self, sid: &str) -> bool {
        self.watched.sessions.contains_key(sid)
    }

    /// Ends every other session of whoever has this one.
    pub(super) fn end_others(&mut self, sid: &str) {
        let all = &self.watched.sessions;
        let sub = all.get(sid).map(|one| one.sub.clone());
        let others = all
            .iter()
            .filter(|(other, one)| *other != sid && Some(&one.sub) == sub.as_ref());
        let others: Vec<_> = others.map(|(sid, _)| sid.clone()).collect();
        for sid in others {
            self.end(&sid);
        }
        self.bell.send_modify(|n| *n += 1);
    }

    pub(super) fn redeemed(&mut self, sid: &str) {
        if let Some(one) = self.watched.sessions.get_mut(sid) {
            one.redeemed = true;
        }
    }

    /// What goes wrong before anybody looks at a question for events.
    fn refused(&self, headers: &HeaderMap) -> Option<Option<Response>> {
        let wrong = self.astray(self.switches.events.says.as_ref());
        if wrong.is_some() {
            return wrong;
        }
        let token = headers.get(header::AUTHORIZATION);
        let token = token.and_then(|v| v.to_str().ok()?.strip_prefix("Bearer "));
        if token.is_some_and(|token| self.watched.tokens.contains(token)) {
            return None;
        }
        let body = json!({ "error": "invalid_token" });
        let mut answer = say(StatusCode::UNAUTHORIZED, &body);
        let how = HeaderValue::from_static(r#"Bearer error="invalid_token""#);
        answer.headers_mut().insert(header::WWW_AUTHENTICATE, how);
        Some(Some(answer))
    }
}

/// Begins a session for whoever comes, and says how it is called.
pub(super) fn signs_in(
    common: &Common,
    shared: &mut Shared,
    asked: &HashMap<String, String>,
) -> Option<String> {
    let claims = shared.claims(asked);
    let text = |name: &str| claims[name].as_str().map(str::to_owned);
    let sub = text("sub").filter(|sub| !sub.is_empty())?;
    let wrong = shared.switches.events.clone();
    shared
        .watched
        .accounts
        .entry(sub.clone())
        .or_insert(Account {
            state: "open",
            claims: Some(Claims {
                name: text("name"),
                username: text("preferred_username"),
                email: text("email"),
                email_verified: claims["email_verified"] == true,
                language: text("locale"),
            }),
        });
    let sid = random();
    shared.watched.signed_in += 1;
    let session = Session {
        number: shared.watched.signed_in,
        sub: sub.clone(),
        acr: text("acr").unwrap_or_default(),
        txn: asked.get("nonce").cloned().unwrap_or_default(),
        redeemed: false,
        began: Instant::now(),
        hidden: wrong.missing || wrong.late > 0,
    };
    let said = |name: &str, right: &str| {
        let other = wrong.announce.get(name).map(String::as_str);
        other.unwrap_or(right).to_owned()
    };
    let whom = shared.of(&said("sub", &sub), &said("sid", &sid));
    let detail = json!({
        "acr": said("acr", &session.acr),
        "amr": claims["amr"],
        "txn": said("txn", &session.txn),
    });
    shared.watched.sessions.insert(sid.clone(), session);
    let announce = {
        let sid = sid.clone();
        move |shared: &mut Shared| {
            if let Some(one) = shared.watched.sessions.get_mut(&sid) {
                one.hidden = false;
            }
            let detail = detail.as_object().cloned().unwrap_or_default();
            shared.tell("caep/event-type/session-established", whom, detail);
            shared.bell.send_modify(|n| *n += 1);
        }
    };
    if wrong.revoked == "before" {
        shared.end(&sid);
    }
    if wrong.late > 0 {
        let common = Arc::clone(common);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(wrong.late)).await;
            announce(&mut common.lock().expect("nobody panics here"));
        });
    } else if !wrong.missing {
        announce(shared);
    }
    if wrong.revoked == "after" {
        shared.end(&sid);
    }
    Some(sid)
}

pub(super) async fn about(State(shared): State<Common>) -> Response {
    let answer = {
        let mut shared = shared.lock().expect("nobody panics here");
        shared.count(ABOUT);
        let at = shared.at.clone();
        let mut about = json!({
            "spec_version": "1_0",
            "issuer": shared.issuer,
            "jwks_uri": format!("{at}{KEYS}"),
            "delivery_methods_supported": ["urn:ietf:rfc:8936"],
            "poll_endpoint": format!("{at}{POLL}"),
            "comparison_endpoint": format!("{at}{COMPARE}"),
            "authorization_schemes": [{ "spec_urn": "urn:ietf:rfc:6749" }],
            "default_subjects": "ALL",
        });
        let said = about.as_object_mut().expect("an object");
        shared.change(said, &shared.switches.events.about);
        let wrong = shared.astray(shared.switches.events.about_says.as_ref());
        wrong.unwrap_or_else(|| Some(say(StatusCode::OK, &about)))
    };
    late(&shared, answer).await
}

pub(super) async fn keys(State(shared): State<Common>) -> Response {
    let answer = {
        let mut shared = shared.lock().expect("nobody panics here");
        shared.count(KEYS);
        let keys = json!({ "keys": [shared.watched.key.public()] });
        let wrong = shared.astray(None);
        wrong.unwrap_or_else(|| Some(say(StatusCode::OK, &keys)))
    };
    late(&shared, answer).await
}

pub(super) async fn grant(
    State(shared): State<Common>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let answer = {
        let mut shared = shared.lock().expect("nobody panics here");
        shared.count(GRANT);
        let form = pairs(&body);
        let text = |name: &str| form.get(name).map(String::as_str);
        match shared.wrong(&headers, &form, None) {
            Some(wrong) => wrong,
            None => {
                let good = text("grant_type") == Some("client_credentials")
                    && text("scope") == Some(SCOPE);
                let mut answer = if good {
                    let token = random();
                    let body = json!({
                        "access_token": token,
                        "token_type": "Bearer",
                        "expires_in": 600,
                        "scope": SCOPE,
                    });
                    shared.watched.tokens.insert(token);
                    say(StatusCode::OK, &body)
                } else {
                    let body = json!({ "error": "invalid_scope" });
                    say(StatusCode::BAD_REQUEST, &body)
                };
                let epoch = HeaderValue::from(shared.watched.epoch);
                answer.headers_mut().insert("idp-epoch", epoch);
                Some(answer)
            }
        }
    };
    late(&shared, answer).await
}

pub(super) async fn compare(
    State(shared): State<Common>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let answer = {
        let mut shared = shared.lock().expect("nobody panics here");
        shared.count(COMPARE);
        let refused = shared.refused(&headers);
        refused.unwrap_or_else(|| {
            let has: Compared = serde_json::from_str(&body).expect("what the kit sends");
            Some(say(StatusCode::OK, &shared.watched.picture(has)))
        })
    };
    late(&shared, answer).await
}

impl Watched {
    fn picture(&mut self, has: Compared) -> Value {
        if !self.is_open {
            self.stream += 1;
            (self.is_open, self.number) = (true, 0);
        }
        self.waiting.clear();
        let old = Duration::from_secs(6 * 60);
        self.sessions.retain(|sid, one| {
            !one.redeemed || one.began.elapsed() <= old || has.sessions.contains(sid)
        });
        if has.all_accounts {
            let signed_in: BTreeSet<_> = self.sessions.values().map(|one| &one.sub).collect();
            let named = |sub: &String| has.accounts.contains(sub) || signed_in.contains(sub);
            self.accounts.retain(|sub, _| named(sub));
        }
        let sessions = self.in_order().into_iter().filter(|(_, one)| !one.hidden);
        let sessions = sessions.map(|(sid, one)| {
            // One that the program does not name yet is announced by this: its
            // event is thrown away above.
            let live = one.redeemed && has.sessions.contains(sid);
            let mut said = json!({
                "sid": sid, "sub": one.sub, "acr": one.acr, "live": live,
            });
            if !live {
                said["txn"] = json!(one.txn);
            }
            said
        });
        let known = self.accounts.iter().map(|(sub, one)| {
            let mut said = json!({ "sub": sub, "state": one.state });
            if let Some(claims) = &one.claims {
                said["claims"] = json!(claims);
            }
            said
        });
        let asked = has.accounts.iter();
        let asked = asked.filter(|sub| !self.accounts.contains_key(*sub));
        let asked = asked.map(|sub| json!({ "sub": sub, "state": "unknown" }));
        let picture = json!({
            "stream": format!("stream-{}", self.stream),
            "epoch": self.epoch,
            "number": self.number,
            "sessions": sessions.collect::<Value>(),
            "accounts": known.chain(asked).collect::<Value>(),
        });
        self.compared = has;
        picture
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Asks {
    #[serde(rename = "maxEvents")]
    most: usize,
    #[serde(rename = "returnImmediately")]
    now: bool,
    #[serde(default)]
    ack: Vec<String>,
    #[serde(default, rename = "setErrs")]
    errs: BTreeMap<String, Unread>,
}

#[derive(Deserialize)]
struct Unread {
    err: String,
    description: String,
}

pub(super) async fn poll(
    State(shared): State<Common>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let asks: Asks = serde_json::from_str(&body).expect("what the kit sends");
    let until = Instant::now() + Duration::from_secs(25);
    let mut ear = {
        let mut shared = shared.lock().expect("nobody panics here");
        shared.count(POLL);
        shared.bell.subscribe()
    };
    let mut over = false;
    let answer = loop {
        {
            let mut shared = shared.lock().expect("nobody panics here");
            if let Some(refused) = shared.refused(&headers) {
                break refused;
            }
            if let Some(answer) = shared.told(&asks, over) {
                break Some(answer);
            }
        }
        over = tokio::time::timeout_at(until, ear.changed()).await.is_err();
    };
    late(&shared, answer).await
}

impl Shared {
    /// The answer to a question for events. None: nothing has happened.
    fn told(&mut self, asks: &Asks, over: bool) -> Option<Response> {
        let watched = &mut self.watched;
        if !watched.is_open {
            let body = json!({ "error": "no_stream" });
            return Some(say(StatusCode::NOT_FOUND, &body));
        }
        let mut waiting = std::mem::take(&mut watched.waiting);
        waiting.retain(|(number, _)| {
            let id = watched.name(*number);
            let wrong = asks.errs.get(&id);
            if let Some(Unread { err, description }) = wrong {
                let text = format!("{err}: {description}");
                watched.unread.insert(id.clone(), text);
            }
            wrong.is_none() && !asks.ack.contains(&id)
        });
        watched.waiting = waiting;
        let watched = &self.watched;
        let some = watched.waiting.iter().take(asks.most);
        let sets = some.map(|(number, content)| (watched.name(*number), self.event(content)));
        let sets: Map<String, Value> = sets.collect();
        if sets.is_empty() && asks.most > 0 && !asks.now && !over {
            return None;
        }
        let more = asks.most > 0 && sets.len() < watched.waiting.len();
        let at = format!("{}.{}", watched.epoch, watched.number);
        let mut answer = say(
            StatusCode::OK,
            &json!({ "sets": sets, "moreAvailable": more }),
        );
        let at = HeaderValue::from_str(&at).expect("numbers");
        answer.headers_mut().insert("idp-events", at);
        Some(answer)
    }

    fn event(&self, content: &Value) -> Value {
        let wrong = &self.switches.events;
        let mut content = content.clone();
        let said = content.as_object_mut().expect("an object");
        self.change(said, &wrong.claims);
        let typ = wrong.typ.as_deref().unwrap_or("secevent+jwt");
        json!(self.sign(wrong.sign, typ, &content, &self.watched.key, &self.key))
    }
}
