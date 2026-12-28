//! The way to idp: the manifest there, the rights back.

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rand::RngExt;
use reqwest::StatusCode;
use serde::Deserialize;
use serde_json::Value;
use tokio::time::Instant;

use super::Inner;
use super::machine::Used;
use crate::Wrong;
use crate::rights::Bundle;
use crate::web::{Answer, PATIENCE, Way, Ways, clean, refused};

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

/// The formats of the rights that this kit reads: with keys, and with programs.
/// The second is asked for only if the program takes others in: that is how idp
/// knows it.
const KEYS: i64 = 2;
const PROGRAMS: i64 = 3;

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
    ways: Ways,
    /// The one that is used.
    way: Option<Arc<Way>>,
    store: S,
    /// The rights as they came, and when this was kept.
    text: String,
    kept: i64,
    /// Ask for the rights also if they are the same. Ours are of an idp that knew
    /// no keys or programs, or of a kit, and idp counts them in its versions.
    whole: bool,
    /// The newest format that was asked for.
    reads: i64,
    /// When somebody last did not want to wait for the next question.
    hurried: Option<Instant>,
    /// What was logged last about the manifest.
    said: String,
}

impl<S: Store> Link<S> {
    /// With what was kept, if there is a way already.
    pub async fn new(inner: Arc<Inner>, ways: Ways, store: S) -> Result<Link<S>, Wrong> {
        let mut link = Link {
            inner,
            way: None,
            store,
            text: String::new(),
            kept: 0,
            whole: false,
            reads: KEYS,
            hurried: None,
            said: String::new(),
            ways,
        };
        let way = link.ways.borrow().clone();
        if let Some(way) = way {
            link.go_by(way).await?;
        }
        Ok(link)
    }

    /// Goes by this way from now on. Rights that were given to the program
    /// under another name count no more.
    async fn go_by(&mut self, way: Arc<Way>) -> Result<(), Wrong> {
        let before = self.way.replace(way);
        if before.is_some_and(|before| before.id != self.id()) {
            self.inner.set(|held| {
                (held.bundle, held.programs) = (None, Arc::default());
            });
        }
        if self.inner.held().bundle.is_none() {
            self.take_what_was_kept().await?;
        }
        Ok(())
    }

    fn id(&self) -> &str {
        self.way.as_ref().map_or("", |way| &way.id)
    }

    async fn take_what_was_kept(&mut self) -> Result<(), Wrong> {
        let kept = self.store.load().await;
        let Some(text) = kept.map_err(|e| Wrong(format!("the store: {e}")))? else {
            return Ok(());
        };
        let read = || {
            let kept: Kept = serde_json::from_str(&text).map_err(|e| e.to_string())?;
            let text = kept.bundle.to_string();
            let read = Bundle::with_programs(text.as_bytes())?;
            if read.0.program != self.id() {
                return Err(format!("they are for {:?}", clean(&read.0.program)));
            }
            Ok((kept.heard, text, read))
        };
        match read() {
            Err(e) => self
                .inner
                .say(true, format!("the kept rights are no use: {e}")),
            Ok((heard, text, (bundle, programs))) => {
                self.inner.set(|held| {
                    held.bundle = Some(Arc::new(bundle));
                    held.programs = Arc::new(programs);
                    held.heard = heard;
                });
                (self.text, self.kept, self.whole) = (text, heard, true);
            }
        }
        Ok(())
    }

    pub async fn run(mut self) {
        let (mut sent, mut failed) = (false, 0);
        loop {
            // Not connected: nobody is asked until that changes.
            let way = match self.ways.wait_for(Option::is_some).await {
                Ok(way) => way.clone(),
                Err(_) => return,
            };
            if let Some(way) = way
                && !(self.way.as_ref()).is_some_and(|own| Arc::ptr_eq(own, &way))
            {
                sent = false;
                if let Err(e) = self.go_by(way).await {
                    self.inner.say(true, e.to_string());
                }
            }
            sent = sent || self.introduce().await;
            // What could not be sent is sent again soon.
            let mut wait = if sent { WAIT } else { 1 };
            let hurry = self.inner.is_in_a_hurry();
            if hurry {
                // One a second for all together.
                if let Some(last) = self.hurried {
                    tokio::time::sleep_until(last + APART).await;
                }
                (self.hurried, wait) = (Some(Instant::now()), 0);
                self.inner.round_begins();
            }
            let used = self.inner.take_used();
            let news = self.fetch(wait, &used).await;
            if !matches!(news, Ok(Some(_))) {
                // Twice is better than never.
                self.inner.used(used);
            }
            if hurry {
                self.inner.round_ends(news.is_ok());
            }
            match news {
                Ok(None) => {}
                Ok(Some(new)) => {
                    failed = 0;
                    self.trouble(None);
                    if !new {
                        tokio::select! {
                            () = tokio::time::sleep(APART) => {}
                            () = self.inner.hurry() => {}
                        }
                    }
                }
                Err(why) => {
                    failed += 1;
                    self.whole = true; // it may be another idp that comes back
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
        tokio::select! {
            () = tokio::time::sleep(pause - first) => {}
            () = self.inner.look.notified() => {}
            () = self.inner.hurry() => {}
        }
    }

    async fn ask(
        &self,
        path: &str,
        form: &[(&str, &str)],
        time: Duration,
    ) -> Result<Answer, String> {
        let way = self.way.as_ref().ok_or("not connected")?;
        let address = format!("{}/permissions/{path}", way.at);
        let request = way.post(&address, form, true)?;
        let most = if path == "bundle" {
            MAX_BUNDLE
        } else {
            MAX_ANSWER
        };
        way.call(request.timeout(time), most).await
    }

    /// Sends the manifest. True: idp has said what it thinks of it. False: it
    /// has to be sent again.
    async fn introduce(&mut self) -> bool {
        let form = [("manifest", self.inner.manifest.text.as_str())];
        let (done, trouble, text) = match self.ask("manifest", &form, PATIENCE).await {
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
    /// newest. None: it was waiting, and somebody is in a hurry.
    async fn fetch(&mut self, wait: u64, used: &Used) -> Result<Option<bool>, String> {
        let reads = match self.inner.takes_programs() {
            true => PROGRAMS,
            false => KEYS,
        };
        if self.reads != reads {
            (self.reads, self.whole) = (reads, true);
        }
        let own = self.inner.held().bundle.as_ref().map(|b| (b.at, b.format));
        let have = own.filter(|(_, format)| *format >= reads || !self.whole);
        let have = have.map(|(at, _)| at.to_string());
        let own = own.map(|(at, _)| at);
        let list = |ids: &BTreeSet<String>| Vec::from_iter(ids.iter().cloned()).join(" ");
        let (keys, programs) = (list(&used.keys), list(&used.programs));
        let (seconds, mode) = (wait.to_string(), self.inner.mode.to_string());
        let reads = reads.to_string();
        let mut form = vec![
            ("wait", seconds.as_str()),
            ("mode", mode.as_str()),
            ("reads", reads.as_str()),
        ];
        form.extend(have.as_deref().map(|at| ("have", at)));
        if self.inner.knows_where.load(Ordering::Relaxed) {
            form.push(("where", "known"));
        }
        for (name, ids) in [("used", &keys), ("programs_used", &programs)] {
            if !ids.is_empty() {
                form.push((name, ids));
            }
        }
        let time = Duration::from_secs(wait) + PATIENCE;
        let answer = tokio::select! {
            answer = self.ask("bundle", &form, time) => answer?,
            () = self.inner.hurry(), if wait > 0 => return Ok(None),
        };
        let heard = self.inner.clock();
        match answer.status {
            StatusCode::OK => {
                let (bundle, programs) = Bundle::with_programs(&answer.body)
                    .map_err(|e| format!("rights that this kit cannot read: {}", clean(&e)))?;
                if bundle.program != self.id() {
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
                    held.programs = Arc::new(programs);
                    held.heard = heard;
                });
                self.whole = false;
                let new = own != Some(at);
                if new {
                    self.inner.say(false, format!("rights {at} are here"));
                }
                Ok(Some(new))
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
                Ok(Some(false))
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
