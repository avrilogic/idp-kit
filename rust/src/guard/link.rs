//! The way to idp: the manifest there, the rights back.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use rand::RngExt;
use reqwest::{Certificate, StatusCode};
use serde::Deserialize;
use serde_json::Value;
use url::form_urlencoded;

use super::{Inner, Settings, clock};
use crate::rights::Bundle;
use crate::web::{self, Answer, PATIENCE, clean};
use crate::{Secret, Wrong};

/// So long idp may wait for something new, in seconds.
const WAIT: u64 = 25;
/// Bytes of the rights: 10,000 people are under 2 MB.
const MAX_BUNDLE: usize = 16 << 20;
const MAX_ANSWER: usize = 1 << 20;
/// Between two questions that brought nothing.
const APART: Duration = Duration::from_secs(1);
/// After many failures.
const APART_AT_MOST: Duration = Duration::from_secs(30);
/// So often the time of the last answer is kept, in seconds. After a restart
/// the rights then look older than they are, never newer.
const KEPT_EVERY: i64 = 60;

/// Whatever went wrong in the program's store.
pub type StoreError = Box<dyn std::error::Error + Send + Sync>;

/// One text in the program's own store, for the time without idp. What stands
/// in it is the kit's business. `async fn` will do for both.
pub trait Store: Send + Sync + 'static {
    /// The text that was saved last; none: there is none yet.
    fn load(&self) -> impl Future<Output = Result<Option<String>, StoreError>> + Send;

    /// Puts it in place of the one before.
    fn save(&self, text: &str) -> impl Future<Output = Result<(), StoreError>> + Send;
}

#[derive(Deserialize)]
struct Kept {
    heard: i64,
    bundle: Value,
}

pub(super) struct Link<S> {
    inner: Arc<Inner>,
    http: reqwest::Client,
    address: String,
    id: String,
    secret: Secret,
    store: S,
    /// The rights as they came, and when this was kept.
    text: String,
    kept: i64,
    /// What was logged last about the manifest.
    said: String,
}

impl<S: Store> Link<S> {
    pub fn new(inner: Arc<Inner>, settings: Settings, store: S) -> Result<Link<S>, Wrong> {
        web::fits("address", &settings.address)?;
        web::named(&settings.client_id, &settings.client_secret)?;
        let ca = match &settings.ca {
            None => None,
            Some(pem) => match Certificate::from_pem_bundle(pem.as_bytes()) {
                Ok(all) if !all.is_empty() => Some(all),
                _ => return Err(Wrong("ca: no certificate in PEM".into())),
            },
        };
        let http = web::client(|client| match ca {
            None => client,
            Some(all) => client.tls_certs_only(all),
        })?;
        Ok(Link {
            inner,
            http,
            address: settings.address.trim_end_matches('/').to_owned(),
            id: settings.client_id,
            secret: settings.client_secret,
            store,
            text: String::new(),
            kept: 0,
            said: String::new(),
        })
    }

    pub async fn with_what_was_kept(mut self) -> Result<Link<S>, Wrong> {
        let kept = self.store.load().await;
        let Some(text) = kept.map_err(|e| Wrong(format!("the store: {e}")))? else {
            return Ok(self);
        };
        let read = || {
            let kept: Kept = serde_json::from_str(&text).map_err(|e| e.to_string())?;
            let text = kept.bundle.to_string();
            let bundle = Bundle::read(text.as_bytes())?;
            if bundle.program != self.id {
                return Err(format!("they are for {:?}", clean(&bundle.program)));
            }
            Ok((kept.heard, text, bundle))
        };
        match read() {
            Err(e) => self
                .inner
                .say(true, format!("the kept rights are no use: {e}")),
            Ok((heard, text, bundle)) => {
                self.inner.set(|held| {
                    held.bundle = Some(Arc::new(bundle));
                    held.heard = heard;
                });
                (self.text, self.kept) = (text, heard);
            }
        }
        Ok(self)
    }

    pub async fn run(mut self) {
        let (mut sent, mut failed) = (false, 0);
        loop {
            sent = sent || self.introduce().await;
            // What could not be sent is sent again soon.
            let wait = if sent { WAIT } else { 1 };
            match self.fetch(wait).await {
                Ok(new) => {
                    failed = 0;
                    self.trouble(None);
                    if !new {
                        tokio::time::sleep(APART).await;
                    }
                }
                Err(why) => {
                    failed += 1;
                    self.trouble(Some(why));
                    self.pause(failed).await;
                }
            }
        }
    }

    /// Tells the log when something else is wrong than before, not each time.
    fn trouble(&self, now: Option<String>) {
        if self.inner.held().trouble == now {
            return;
        }
        self.inner.set(|held| held.trouble = now.clone());
        match now {
            Some(why) => self.inner.say(true, format!("no news about rights: {why}")),
            None => self.inner.say(false, "idp answers about rights".into()),
        }
    }

    /// 1 s, 2 s, 4 s … 30 s, and only half of that by chance: many programs
    /// would come back at the same moment.
    async fn pause(&self, failed: u32) {
        let most = APART * 2u32.saturating_pow(failed.min(6) - 1);
        let most = most.min(APART_AT_MOST);
        let pause = most.mul_f64(rand::rng().random_range(0.5..1.0));
        // Somebody whom the copy does not know makes it shorter, but does not
        // take it away.
        let first = pause.min(APART);
        tokio::time::sleep(first).await;
        let _ = tokio::time::timeout(pause - first, self.inner.look.notified()).await;
    }

    async fn ask(&self, path: &str, form: String, time: Duration) -> Result<Answer, String> {
        let request = self
            .http
            .post(format!("{}/permissions/{path}", self.address));
        let request = web::prove(web::form(request, form), &self.id, &self.secret);
        let most = if path == "bundle" {
            MAX_BUNDLE
        } else {
            MAX_ANSWER
        };
        web::call(request.timeout(time), most).await
    }

    /// Sends the manifest. True: idp has said what it thinks of it. False: it
    /// has to be sent again.
    async fn introduce(&mut self) -> bool {
        let form = encoded(&[("manifest", &self.inner.manifest.text)]);
        let (done, trouble, text) = match self.ask("manifest", form, PATIENCE).await {
            Err(e) => (false, true, e),
            Ok(answer) => manifest_answer(&answer),
        };
        if self.said != text {
            self.inner.say(trouble, format!("manifest: {text}"));
            self.said = text;
        }
        done
    }

    /// Asks for the rights. True: there were newer ones. False: ours are the
    /// newest.
    async fn fetch(&mut self, wait: u64) -> Result<bool, String> {
        let own = self.inner.held().bundle.as_ref().map(|b| b.at);
        let have = own.map(|at| at.to_string());
        let (seconds, mode) = (wait.to_string(), self.inner.mode.to_string());
        let mut form = vec![
            ("wait", seconds.as_str()),
            ("mode", mode.as_str()),
            ("reads", "1"),
        ];
        form.extend(have.as_deref().map(|at| ("have", at)));
        let time = Duration::from_secs(wait) + PATIENCE;
        let answer = self.ask("bundle", encoded(&form), time).await?;
        let heard = clock();
        match answer.status {
            StatusCode::OK => {
                let bundle = Bundle::read(&answer.body)
                    .map_err(|e| format!("rights that this kit cannot read: {}", clean(&e)))?;
                if bundle.program != self.id {
                    let whose = clean(&bundle.program);
                    return Err(format!("rights for another program, {whose:?}"));
                }
                if let Some(own) = own.filter(|own| bundle.at < *own) {
                    return Err(format!("rights {} are older than ours, {own}", bundle.at));
                }
                self.text = String::from_utf8(answer.body).map_err(|e| e.to_string())?;
                // The store first: what is in use must still be known after a
                // restart, or an older state could come back.
                self.keep(heard).await?;
                let at = bundle.at;
                self.inner.set(|held| {
                    held.bundle = Some(Arc::new(bundle));
                    held.heard = heard;
                });
                let new = own != Some(at);
                if new {
                    self.inner.say(false, format!("rights {at} are here"));
                }
                Ok(new)
            }
            StatusCode::NO_CONTENT => {
                let at = answer.headers.get("idp-bundle");
                let at = at.and_then(|at| at.to_str().ok()).unwrap_or_default();
                if have.as_deref() != Some(at) {
                    let ours = have.as_deref().unwrap_or("none");
                    let at = clean(at);
                    return Err(format!("nothing newer than {at:?}, and ours are {ours}"));
                }
                self.inner.set(|held| held.heard = heard);
                let since = heard - self.kept;
                if !(0..KEPT_EVERY).contains(&since)
                    && let Err(e) = self.keep(heard).await
                {
                    self.inner.say(true, e);
                }
                Ok(false)
            }
            _ => Err(refused(&answer)),
        }
    }

    async fn keep(&mut self, heard: i64) -> Result<(), String> {
        let text = format!("{{\"heard\":{heard},\"bundle\":{}}}", self.text);
        let saved = self.store.save(&text).await;
        saved.map_err(|e| format!("rights cannot be kept: {}", clean(&e.to_string())))?;
        self.kept = heard;
        Ok(())
    }
}

/// Not in the async functions: the serializer is not Send.
fn encoded(pairs: &[(&str, &str)]) -> String {
    let mut form = form_urlencoded::Serializer::new(String::new());
    form.extend_pairs(pairs).finish()
}

/// idp says no, and why.
fn refused(answer: &Answer) -> String {
    let body: Value = serde_json::from_slice(&answer.body).unwrap_or_default();
    let text = |name: &str| clean(body[name].as_str().unwrap_or_default());
    let mut said = format!("idp says {}", answer.status.as_u16());
    for part in ["error", "error_description"] {
        if !text(part).is_empty() {
            said += &format!(", {}", text(part));
        }
    }
    said
}

/// Whether it was an answer to the manifest, whether it is trouble, and the text.
fn manifest_answer(answer: &Answer) -> (bool, bool, String) {
    let body: Value = serde_json::from_slice(&answer.body).unwrap_or_default();
    let number = |name: &str| body[name].as_i64().map(|n| n.to_string());
    let version = number("version").unwrap_or_default();
    match answer.status.as_u16() {
        200 => match (body["state"].as_str(), number("accepted")) {
            (Some("accepted"), _) => (true, false, format!("version {version} counts")),
            (Some("waiting"), None) => (
                true,
                true,
                format!("version {version} waits for an administrator of idp"),
            ),
            (Some("waiting"), Some(old)) => (
                true,
                true,
                format!("version {version} waits for an administrator of idp, {old} goes on"),
            ),
            (Some("older"), old) => (
                true,
                false,
                format!(
                    "version {version} is older than {}, which goes on",
                    old.unwrap_or_default()
                ),
            ),
            _ => (
                true,
                true,
                "idp says something that this kit does not know".into(),
            ),
        },
        422 => {
            let all = body["errors"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default();
            let part = |e: &Value, name: &str| clean(e[name].as_str().unwrap_or_default());
            let some = all.iter().take(20);
            let some = some.map(|e| format!("{}: {}", part(e, "at"), part(e, "says")));
            let mut some: Vec<String> = some.collect();
            if all.len() > some.len() {
                some.push(format!("and {} more", all.len() - some.len()));
            }
            (true, true, format!("idp refuses it: {}", some.join("; ")))
        }
        409 => {
            let mut text = refused(answer);
            if let Some(accepted) = body["accepted"].as_str() {
                text += &format!(", it knows {}", clean(accepted));
            }
            (true, true, text)
        }
        400 => (true, true, refused(answer)),
        // Too much at once, away, or not set up yet: that can change.
        _ => (false, true, refused(answer)),
    }
}
