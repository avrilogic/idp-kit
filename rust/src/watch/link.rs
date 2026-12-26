//! The way to idp: what happened there, and the comparison.

use std::collections::BTreeMap;
use std::future::pending;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rand::RngExt;
use reqwest::{RequestBuilder, StatusCode, header};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use super::event::{self, No, Unread};
use super::rule::{Heard, Kept, Picture, PicturedAccount, Question, Word};
use super::{Claims, Inner};
use crate::Secret;
use crate::token::{KEPT, KeySet, Keys};
use crate::web::{self, Answer, PATIENCE, Way, Ways, clean, refused};

/// So long idp may wait for something new.
const WAIT: Duration = Duration::from_secs(25);
/// Events in one answer, and bytes of it.
const MOST_EVENTS: usize = 100;
const MAX_EVENTS: usize = 4 << 20;
/// Bytes; 10,000 people are under 4 MB.
const MAX_PICTURE: usize = 16 << 20;
const MAX_ANSWER: usize = 1 << 20;
/// Between two questions that brought nothing.
const APART: Duration = Duration::from_secs(1);
/// After many failures.
const APART_AT_MOST: Duration = Duration::from_secs(30);
/// A token is not used any more so long before its end.
const SPARE: Duration = Duration::from_secs(30);
const SCOPE: &str = "ssf.read ssf.manage";
const STRANGE: &str = "idp answers something that this kit cannot read";

/// Where idp has things (OpenID Shared Signals Framework 1.0, 7.1).
#[derive(Deserialize)]
struct About {
    issuer: String,
    #[serde(default)]
    jwks_uri: String,
    #[serde(default)]
    poll_endpoint: String,
    #[serde(default)]
    comparison_endpoint: String,
}

#[derive(Serialize)]
struct Asks<'a> {
    #[serde(rename = "maxEvents")]
    most: usize,
    #[serde(rename = "returnImmediately")]
    now: bool,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    ack: &'a [String],
    #[serde(rename = "setErrs", skip_serializing_if = "BTreeMap::is_empty")]
    errs: &'a BTreeMap<String, Unread>,
}

/// What came of asking idp once.
#[derive(Default)]
struct Turn {
    /// There was something.
    news: bool,
    /// Why the program has to compare next.
    why: String,
}

impl Turn {
    fn compare(why: String) -> Turn {
        Turn { news: true, why }
    }
}

pub(super) struct Link {
    inner: Arc<Inner>,
    /// The one that is used. What follows belongs to it.
    way: Arc<Way>,
    about: Option<(Instant, Arc<About>)>,
    keys: Keys,
    token: Option<(Instant, Secret)>,
    /// What idp can forget, and what we could not read.
    ack: Vec<String>,
    errs: BTreeMap<String, Unread>,
    /// Something is missing.
    compare: bool,
}

/// Asks idp, whichever way the program goes.
pub(super) async fn run(inner: Arc<Inner>, mut ways: Ways) {
    let (mut link, mut failed) = (None::<Link>, 0);
    loop {
        // Not connected: nobody is asked until that changes.
        let way = match ways.wait_for(Option::is_some).await {
            Ok(way) => way.clone(),
            Err(_) => return,
        };
        let Some(way) = way else { return };
        let link = match &mut link {
            Some(link) if Arc::ptr_eq(&link.way, &way) => link,
            other => other.insert(Link::by(inner.clone(), way).await),
        };
        let began = Instant::now();
        let another = async {
            if ways.changed().await.is_err() {
                pending().await // this one stays
            }
        };
        let turn = tokio::select! {
            turn = link.turn() => turn,
            () = another => continue,
        };
        match turn {
            Err(why) => {
                failed += 1;
                link.about = None;
                inner.troubled(why);
                inner.pause(failed).await;
            }
            Ok(turn) if !turn.why.is_empty() => {
                link.compare = true;
                inner
                    .kept
                    .say(true, format!("comparing sessions with idp: {}", turn.why));
                // Once is at once; again and again is a failure like any other.
                failed += 1;
                if failed > 1 {
                    inner.pause(failed - 1).await;
                }
            }
            Ok(turn) => {
                if !link.compare {
                    failed = 0;
                }
                link.compare = false;
                inner.troubled(String::new());
                if !turn.news {
                    tokio::time::sleep(APART.saturating_sub(began.elapsed())).await;
                }
            }
        }
    }
}

impl Inner {
    /// Tells the log when something else is wrong than before, not each time.
    fn troubled(&self, now: String) {
        let before = std::mem::replace(&mut *self.trouble(), now.clone());
        if before == now {
            return;
        }
        if now.is_empty() {
            self.kept.say(false, "idp answers about sessions".into());
        } else {
            self.kept
                .say(true, format!("no news about sessions: {now}"));
        }
    }

    /// 1 s, 2 s, 4 s … 30 s, and only half of that by chance: many programs
    /// would come back at the same moment.
    async fn pause(&self, failed: u32) {
        let most = APART * 2u32.saturating_pow(failed.min(6) - 1);
        let most = most.min(APART_AT_MOST);
        let pause = most.mul_f64(rand::rng().random_range(0.5..1.0));
        // Somebody who waits for a sign-in makes it shorter, but does not take
        // it away.
        let first = pause.min(APART);
        tokio::time::sleep(first).await;
        let _ = tokio::time::timeout(pause - first, self.look.notified()).await;
    }
}

impl Link {
    /// Goes by this way from now on. What another idp said counts no more, nor
    /// what was said to the program under another name.
    async fn by(inner: Arc<Inner>, way: Arc<Way>) -> Link {
        let kept = inner.kept.now();
        if (&kept.issuer, &kept.program) != (&way.issuer, &way.id) {
            if !kept.program.is_empty() {
                let (program, issuer) = (clean(&kept.program), clean(&kept.issuer));
                let text = format!("it is for {program:?} at {issuer:?}");
                let text = format!("what was kept about sessions is no use: {text}");
                inner.kept.say(true, text);
            }
            inner.kept.begin(&way.issuer, &way.id).await;
        }
        Link {
            inner,
            way,
            about: None,
            keys: Keys::default(),
            token: None,
            ack: vec![],
            errs: BTreeMap::new(),
            compare: true,
        }
    }

    fn now(&self) -> i64 {
        (self.inner.clock)()
    }

    /// Asks idp once.
    async fn turn(&mut self) -> Result<Turn, String> {
        let about = self.describe().await?;
        let now = self.now();
        let due = self.inner.kept.change(|s| {
            s.pass(now);
            s.due(now)
        });
        self.compare |= due.await?;
        self.compare |= self.inner.changed.swap(false, Ordering::Relaxed);
        if self.compare {
            return self.see(&about).await.map(Turn::compare);
        }
        self.poll(&about).await
    }

    /// Asks where things are, once an hour.
    async fn describe(&mut self) -> Result<Arc<About>, String> {
        if let Some((at, about)) = &self.about
            && at.elapsed() < KEPT
        {
            return Ok(about.clone());
        }
        let at = format!("{}/.well-known/ssf-configuration", self.way.at);
        let about: About = get(&self.way, &at).await?;
        if about.issuer != self.way.issuer {
            let other = clean(&about.issuer);
            return Err(format!("{at} names the issuer {other:?}"));
        }
        let all = [
            &about.jwks_uri,
            &about.poll_endpoint,
            &about.comparison_endpoint,
        ];
        if !all.iter().all(|address| self.way.own(address)) {
            return Err(format!("{at} does not name its own addresses for programs"));
        }
        let about = Arc::new(about);
        self.about = Some((Instant::now(), about.clone()));
        Ok(about)
    }

    /// The program's token, for as long as it is good.
    async fn proof(&mut self) -> Result<Secret, String> {
        if let Some((until, token)) = &self.token
            && Instant::now() < *until
        {
            return Ok(token.clone());
        }
        self.token = None;
        let began = Instant::now();
        let address = format!("{}/oauth/token", self.way.at);
        let form = [("grant_type", "client_credentials"), ("scope", SCOPE)];
        let request = self.way.post(&address, &form, true)?;
        let answer = self.way.call(request, MAX_ANSWER).await?;
        if answer.status != StatusCode::OK {
            return Err(refused(&answer));
        }
        let kept = self.inner.kept.now();
        let epoch = text(&answer, "idp-epoch").parse::<i64>();
        if let Ok(epoch) = epoch
            && epoch < kept.epoch
        {
            return Err(kept.older_than(epoch, 0));
        }
        #[derive(Deserialize)]
        struct Said {
            access_token: String,
            #[serde(default)]
            expires_in: u32,
        }
        let said = serde_json::from_slice::<Said>(&answer.body).ok();
        let Some(said) = said.filter(|said| !said.access_token.is_empty()) else {
            return Err("idp gives no token".into());
        };
        let lasts = Duration::from_secs(said.expires_in.min(24 * 60 * 60).into());
        let token = Secret::from(said.access_token);
        self.token = Some((began + lasts.saturating_sub(SPARE), token.clone()));
        Ok(token)
    }

    /// Sends something with the token, and once more with a new one if idp does
    /// not know it any more.
    async fn ask(
        &mut self,
        address: &str,
        body: String,
        patience: Duration,
        most: usize,
    ) -> Result<Answer, String> {
        let mut again = false;
        loop {
            let token = self.proof().await?;
            let request: RequestBuilder = self.way.http.post(address);
            let request = request
                .bearer_auth(&token.0)
                .header(header::CONTENT_TYPE, "application/json")
                .timeout(patience)
                .body(body.clone());
            let answer = web::call(request, most).await?;
            if answer.status != StatusCode::UNAUTHORIZED || again {
                return Ok(answer);
            }
            self.token = None;
            again = true;
        }
    }

    fn question(&self, kept: &Kept) -> Question {
        Question {
            at: self.now(),
            stream: kept.stream.clone(),
            number: kept.number,
            all: false,
        }
    }

    /// Waits for events and takes them.
    async fn poll(&mut self, about: &About) -> Result<Turn, String> {
        #[derive(Deserialize)]
        struct Said {
            #[serde(default)]
            sets: BTreeMap<String, String>,
            #[serde(default, rename = "moreAvailable")]
            more: bool,
        }
        let q = self.question(&self.inner.kept.now());
        let asks = Asks {
            most: MOST_EVENTS,
            now: false,
            ack: &self.ack,
            errs: &self.errs,
        };
        let body = json(&asks);
        let inner = self.inner.clone();
        let answer = tokio::select! {
            answer = self.ask(&about.poll_endpoint, body, WAIT + PATIENCE, MAX_EVENTS) => answer?,
            // idp keeps what is not acknowledged.
            () = inner.asks.notified() => return Ok(Turn { news: true, ..Turn::default() }),
        };
        match answer.status {
            StatusCode::OK => {}
            StatusCode::NOT_FOUND => {
                let why = "idp has no events for this program";
                return Ok(Turn::compare(why.into()));
            }
            _ => return Err(refused(&answer)),
        }
        self.ack.clear();
        self.errs.clear();
        let at = numbers(&text(&answer, "idp-events"));
        let said = serde_json::from_slice::<Said>(&answer.body).ok();
        let (Some((epoch, last)), Some(said)) = (at, said) else {
            return Err(STRANGE.into());
        };
        let mut heard = Heard {
            epoch,
            last,
            more: said.more,
            ..Heard::default()
        };
        let mut errs = BTreeMap::new();
        for (id, raw) in said.sets {
            let way = &self.way;
            let keys = async |header: &jsonwebtoken::Header| {
                let fetch = || get::<KeySet>(way, &about.jwks_uri);
                self.keys.fitting(header, fetch).await
            };
            match event::read(&raw, &id, &way.issuer, &way.id, keys).await {
                Ok(event) => heard.events.push(event),
                Err(No::Keys(why)) => return Err(why),
                Err(No::Unread(unread)) => {
                    let (name, why) = (clean(&id), unread.description);
                    let text = format!("event {name} cannot be read: {why}");
                    if heard.wrong.is_empty() || text < heard.wrong {
                        heard.wrong = text;
                    }
                    errs.insert(id, unread);
                }
            }
        }
        let mut news = false;
        let mut take = |s: &mut Kept| {
            let before = s.number;
            let outcome = s.take(&q, &heard, (self.inner.clock)());
            news |= s.number != before;
            outcome
        };
        let kept = &self.inner.kept;
        let mut outcome = kept.change(&mut take).await?;
        if !outcome.compare.is_empty() {
            // Another process of this program may have it already.
            kept.refresh().await?;
            outcome = kept.change(&mut take).await?;
        }
        if !outcome.trouble.is_empty() {
            return Err(outcome.trouble);
        }
        (self.ack, self.errs) = (outcome.ack, errs);
        Ok(Turn {
            news,
            why: outcome.compare,
        })
    }

    /// Compares. The text: why that has to be done once more.
    async fn see(&mut self, about: &About) -> Result<String, String> {
        if !self.errs.is_empty() {
            // A comparison takes everything away, and then nobody at idp would
            // hear of them.
            let asks = Asks {
                most: 0,
                now: true,
                ack: &self.ack,
                errs: &self.errs,
            };
            let body = json(&asks);
            self.ask(&about.poll_endpoint, body, PATIENCE, MAX_EVENTS)
                .await?;
            self.ack.clear();
            self.errs.clear();
        }
        let said = self.inner.program.says().await?;
        let before = self.inner.kept.now();
        let holds = before.holds(said);
        let mut q = self.question(&before);
        q.all = holds.all_accounts;
        let body = json(&holds);
        let answer = self.ask(
            &about.comparison_endpoint,
            body,
            WAIT + PATIENCE,
            MAX_PICTURE,
        );
        let answer = answer.await?;
        if answer.status != StatusCode::OK {
            return Err(refused(&answer));
        }
        let picture = serde_json::from_slice::<Picture>(&answer.body).ok();
        let picture = picture.filter(|p| p.epoch >= 1 && !p.stream.is_empty());
        let mut picture = picture.ok_or(STRANGE)?;
        for one in &mut picture.sessions {
            one.acr = clean(&one.acr);
        }
        for one in &mut picture.accounts {
            one.claims = one.claims.take().map(Claims::clean);
        }
        // Whom idp does not even mention it does not know.
        for (sub, one) in &before.accounts {
            if one.state == Word::Asked && !picture.accounts.iter().any(|a| a.sub == *sub) {
                picture.accounts.push(PicturedAccount {
                    sub: sub.clone(),
                    state: "unknown".into(),
                    claims: None,
                });
            }
        }
        let kept = &self.inner.kept;
        let outcome = kept.change(|s| s.see(&q, &picture, (self.inner.clock)()));
        let outcome = outcome.await?;
        if !outcome.trouble.is_empty() {
            return Err(outcome.trouble);
        }
        if outcome.compare.is_empty() {
            self.ack.clear();
            let (epoch, number) = (picture.epoch, picture.number);
            let text = format!("sessions are compared with idp, as of {epoch}.{number}");
            kept.say(false, text);
        }
        Ok(outcome.compare)
    }
}

fn json(what: &impl Serialize) -> String {
    serde_json::to_string(what).expect("texts and numbers")
}

fn text(answer: &Answer, header: &str) -> String {
    let value = answer.headers.get(header).and_then(|v| v.to_str().ok());
    value.unwrap_or_default().to_owned()
}

/// Reads `epoch.number`.
fn numbers(text: &str) -> Option<(i64, i64)> {
    let (epoch, number) = text.split_once('.')?;
    let (epoch, number) = (epoch.parse().ok()?, number.parse().ok()?);
    (epoch > 0 && number >= 0).then_some((epoch, number))
}

async fn get<T: DeserializeOwned>(way: &Way, address: &str) -> Result<T, String> {
    let answer = web::call(way.http.get(address), MAX_ANSWER).await?;
    if answer.status != StatusCode::OK {
        return Err(format!("{address} says {}", answer.status.as_u16()));
    }
    let strange = |_| format!("{address} says something that this kit cannot read");
    serde_json::from_slice(&answer.body).map_err(strange)
}
