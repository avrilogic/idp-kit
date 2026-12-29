//! What follows from what idp says, and from its silence. Nothing here asks
//! anybody or looks at a clock: `cases/watch.json` is about this file. The
//! contract is `specs/002-confirmed-sign-in/contracts/http.md` in `jean/idp`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Deserializer, Serialize};

use super::{Claims, Standing};
use crate::web::clean;

/// How what is kept is written.
const FORMAT: i64 = 1;

/// So many seconds after idp was heard last a sign-in can begin,
const FOR_SIGN_IN: i64 = 60;
/// what is sensitive goes on,
const FOR_SENSITIVE: i64 = 15 * 60;
/// anything does.
const FOR_ANYTHING: i64 = 24 * 60 * 60;
/// A little back is the clock being set right.
const CLOCKS: i64 = 60;

/// An announced session waits so long for the callback.
const ANNOUNCED_FOR: i64 = 2 * 60;
/// One that has ended is known so long.
const ENDED_FOR: i64 = 24 * 60 * 60;

/// The program compares after so long without a complete answer,
const SILENT_FOR: i64 = 60 * 60;
/// and in any case so often.
const COMPARES_EVERY: i64 = 24 * 60 * 60;

/// What a session can be. Ended is final.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Stage {
    Announced,
    Live,
    Ended,
}

/// What an account can be. Asked: the program knows it, and idp has not said
/// yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Word {
    Open,
    Closed,
    Gone,
    Unknown,
    Asked,
}

/// Nothing is as good as null.
fn or_empty<'de, D: Deserializer<'de>, T: Deserialize<'de> + Default>(d: D) -> Result<T, D::Error> {
    Ok(Option::deserialize(d)?.unwrap_or_default())
}

fn is_zero(n: &i64) -> bool {
    *n == 0
}

/// What the program knows of idp's sessions and accounts. It stands in the
/// program's store like this.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Kept {
    pub format: i64,
    /// Whose sessions these are.
    pub issuer: String,
    pub program: String,
    /// Everything up to event `number` of this stream, in this epoch of idp, is
    /// in here. Epoch 0: idp has not said anything yet.
    pub stream: String,
    pub epoch: i64,
    pub number: i64,
    /// Up to then nothing is missing here, by our own clock.
    pub fresh_at: i64,
    pub compared_at: i64,
    #[serde(deserialize_with = "or_empty")]
    pub sessions: BTreeMap<String, Session>,
    #[serde(deserialize_with = "or_empty")]
    pub accounts: BTreeMap<String, Account>,
}

impl Default for Kept {
    fn default() -> Kept {
        Kept {
            format: FORMAT,
            issuer: String::new(),
            program: String::new(),
            stream: String::new(),
            epoch: 0,
            number: 0,
            fresh_at: 0,
            compared_at: 0,
            sessions: BTreeMap::new(),
            accounts: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Session {
    pub state: Stage,
    /// Since when it is in this state, by our own clock.
    pub since: i64,
    /// Number of the event as of which idp has it.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub number: i64,
    /// The account.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sub: String,
    /// What the callback has to bring.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub txn: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub acr: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Account {
    pub state: Word,
    /// Number of the event as of which it is like this.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub number: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims: Option<Claims>,
    /// It is gone, and the program has cleared up.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub done: bool,
}

/// More than so many seconds since then. A time that is still to come was
/// written by a clock that was wrong.
fn over(since: i64, now: i64, most: i64) -> bool {
    now.saturating_sub(since) > most || since.saturating_sub(now) > CLOCKS
}

/// The events that this kit does something with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Deserialize), serde(rename_all = "kebab-case"))]
pub(super) enum Type {
    SessionEstablished,
    SessionRevoked,
    AccountDisabled,
    AccountEnabled,
    AccountPurged,
    TokenClaimsChange,
    #[cfg_attr(test, serde(rename = ""))]
    Other,
}

/// One that was checked.
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(Deserialize), serde(deny_unknown_fields))]
pub(super) struct Event {
    pub id: String,
    pub number: i64,
    #[cfg_attr(test, serde(rename = "type"))]
    pub typ: Type,
    #[cfg_attr(test, serde(default))]
    pub sid: String,
    #[cfg_attr(test, serde(default))]
    pub sub: String,
    #[cfg_attr(test, serde(default))]
    pub txn: String,
    #[cfg_attr(test, serde(default))]
    pub acr: String,
    pub claims: Option<Claims>,
}

/// When idp was asked, by our own clock, and what it was told.
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(Deserialize), serde(deny_unknown_fields))]
pub(super) struct Question {
    pub at: i64,
    pub stream: String,
    pub number: i64,
    /// idp was told every account that the program connects with it.
    #[cfg_attr(test, serde(default))]
    pub all: bool,
}

/// What idp answers when it is asked for events.
#[derive(Debug, Clone, Default)]
#[cfg_attr(test, derive(Deserialize), serde(default, deny_unknown_fields))]
pub(super) struct Heard {
    /// The last event there is, in this answer or not.
    pub epoch: i64,
    pub last: i64,
    /// This answer had no room for all.
    pub more: bool,
    pub events: Vec<Event>,
    /// What cannot be read, and why.
    pub wrong: String,
}

/// What to do after an answer. The empty one: go on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Outcome {
    /// idp can forget these.
    pub ack: Vec<String>,
    /// Why the program has to compare.
    pub compare: String,
    /// Why nothing of the answer was taken.
    pub trouble: String,
}

impl Outcome {
    fn compare(why: &str) -> Outcome {
        Outcome {
            compare: why.to_owned(),
            ..Outcome::default()
        }
    }
}

/// How everything is at idp, as of event `number` of `stream`.
#[derive(Debug, Clone, Deserialize)]
pub(super) struct Picture {
    pub stream: String,
    pub epoch: i64,
    pub number: i64,
    #[serde(default, deserialize_with = "or_empty")]
    pub sessions: Vec<PicturedSession>,
    #[serde(default, deserialize_with = "or_empty")]
    pub accounts: Vec<PicturedAccount>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct PicturedSession {
    pub sid: String,
    #[serde(default, deserialize_with = "or_empty")]
    pub sub: String,
    #[serde(default, deserialize_with = "or_empty")]
    pub acr: String,
    #[serde(default, deserialize_with = "or_empty")]
    pub txn: String,
    #[serde(default, deserialize_with = "or_empty")]
    pub live: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct PicturedAccount {
    pub sub: String,
    pub state: String,
    pub claims: Option<Claims>,
}

/// What the program knows itself. None: it does not say.
#[derive(Debug, Clone, Default)]
#[cfg_attr(test, derive(Deserialize), serde(default, deny_unknown_fields))]
pub(super) struct Said {
    pub accounts: Option<Vec<String>>,
    pub administrators: Option<Vec<String>>,
    pub kept_here: Option<u64>,
}

/// What the program tells idp when it compares: a session that is not among
/// them ends there, too, and with `all_accounts` an account is forgotten.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(Deserialize), serde(deny_unknown_fields))]
pub(super) struct Holds {
    pub sessions: Vec<String>,
    /// Each once, in order.
    pub accounts: BTreeSet<String>,
    #[cfg_attr(test, serde(default))]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub all_accounts: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub administrators: Option<BTreeSet<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kept_here: Option<u64>,
}

/// Who came back, by the ID token.
#[derive(Debug, Clone, Default)]
#[cfg_attr(test, derive(Deserialize), serde(default, deny_unknown_fields))]
pub(super) struct Callback {
    /// The nonce of the trip.
    pub txn: String,
    pub sid: String,
    pub sub: String,
    pub acr: String,
    pub claims: Claims,
}

/// About a callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Deserialize), serde(rename_all = "lowercase"))]
pub(super) enum Verdict {
    Yes,
    /// Final.
    No,
    /// Maybe in a moment.
    Later,
    /// Only if idp is heard again.
    Away,
}

/// Whose sessions go on.
fn goes_on(sessions: &BTreeMap<String, Session>) -> impl Iterator<Item = &String> {
    let on = sessions.values().filter(|one| one.state != Stage::Ended);
    on.map(|one| &one.sub)
}

/// Everybody once, in order.
fn each(subs: impl IntoIterator<Item = String>) -> BTreeSet<String> {
    let subs = subs.into_iter();
    subs.filter(|sub| !sub.is_empty()).collect()
}

impl Kept {
    /// Takes what stands in the store.
    pub fn read(text: &str) -> Result<Kept, String> {
        #[derive(Deserialize)]
        struct In {
            #[serde(default, deserialize_with = "or_empty")]
            format: i64,
        }
        let strange = |_| "this kit cannot read it".to_owned();
        let In { format } = serde_json::from_str(text).map_err(strange)?;
        if format != FORMAT {
            return Err(format!("this kit does not know format {format}"));
        }
        serde_json::from_str(text).map_err(strange)
    }

    pub fn text(&self) -> String {
        serde_json::to_string(self).expect("texts and numbers")
    }

    pub fn at(&self) -> String {
        format!("{}.{}", self.epoch, self.number)
    }

    /// The state to go on with after another one was found in the store: that
    /// one, unless it is an older copy of ours or somebody else's. What idp said
    /// to this process counts for it, too.
    pub fn or(&self, mut found: Kept) -> Kept {
        let ours = (&self.issuer, &self.program);
        if (!self.program.is_empty() && (&found.issuer, &found.program) != ours)
            || found.epoch < self.epoch
        {
            return self.clone();
        }
        if found.epoch != self.epoch || found.stream != self.stream {
            return found;
        }
        if found.number < self.number {
            return self.clone();
        }
        found.fresh_at = found.fresh_at.max(self.fresh_at);
        found
    }

    pub fn heard_at(&mut self, asked: i64) {
        if asked > self.fresh_at || over(self.fresh_at, asked, FOR_ANYTHING) {
            self.fresh_at = asked;
        }
    }

    /// Lets time go by.
    pub fn pass(&mut self, now: i64) {
        self.sessions.retain(|_, one| {
            one.state != Stage::Ended || now.saturating_sub(one.since) <= ENDED_FOR
        });
        self.end_all(now, |_, one| {
            one.state == Stage::Announced && over(one.since, now, ANNOUNCED_FOR)
        });
    }

    /// Ends a session for good, also one that nobody has heard of yet: its
    /// announcement may come later.
    pub fn end(&mut self, sid: &str, now: i64) {
        let ours = self.sessions.get(sid);
        if ours.is_none_or(|one| one.state != Stage::Ended) {
            let ended = Session {
                state: Stage::Ended,
                since: now,
                number: 0,
                sub: String::new(),
                txn: String::new(),
                acr: String::new(),
            };
            self.sessions.insert(sid.to_owned(), ended);
        }
    }

    fn end_all(&mut self, now: i64, which: impl Fn(&str, &Session) -> bool) {
        let all = self.sessions.iter().filter(|(sid, one)| which(sid, one));
        let all: Vec<String> = all.map(|(sid, _)| sid.clone()).collect();
        for sid in all {
            self.end(&sid, now);
        }
    }

    /// idp says how an account is, and with it goes what is signed in with it.
    fn set(&mut self, sub: &str, state: Word, claims: Option<Claims>, number: i64, now: i64) {
        let gone = state == Word::Gone;
        let before = self.accounts.get(sub);
        let account = Account {
            state,
            number,
            claims: claims.filter(|_| !gone),
            done: gone && before.is_some_and(|one| one.done),
        };
        self.accounts.insert(sub.to_owned(), account);
        if state != Word::Open {
            self.end_all(now, |_, one| one.sub == sub);
        }
    }

    /// Lets the next comparison ask for an account that the program knows and we
    /// do not.
    pub fn ask(&mut self, sub: &str) {
        let asked = Account {
            state: Word::Asked,
            number: 0,
            claims: None,
            done: false,
        };
        self.accounts.entry(sub.to_owned()).or_insert(asked);
    }

    /// Who is gone for good while the program has not cleared up yet, in order.
    pub fn left(&self) -> Vec<String> {
        let all = self.accounts.iter();
        let left = all.filter(|(_, one)| one.state == Word::Gone && !one.done);
        left.map(|(sub, _)| sub.clone()).collect()
    }

    /// The program has cleared up after somebody who is gone.
    pub fn done(&mut self, sub: &str) {
        let one = self.accounts.get_mut(sub);
        if let Some(one) = one.filter(|one| one.state == Word::Gone) {
            one.done = true;
        }
    }

    fn apply(&mut self, e: &Event, now: i64) {
        let before = self.accounts.get(&e.sub);
        let claims = before.and_then(|one| one.claims.clone());
        match e.typ {
            Type::SessionEstablished => {
                let announced = Session {
                    state: Stage::Announced,
                    since: now,
                    number: e.number,
                    sub: e.sub.clone(),
                    txn: e.txn.clone(),
                    acr: e.acr.clone(),
                };
                self.sessions.entry(e.sid.clone()).or_insert(announced);
            }
            Type::SessionRevoked => self.end(&e.sid, now),
            Type::AccountDisabled => self.set(&e.sub, Word::Closed, claims, e.number, now),
            Type::AccountEnabled => self.set(&e.sub, Word::Open, claims, e.number, now),
            Type::AccountPurged => self.set(&e.sub, Word::Gone, None, e.number, now),
            Type::TokenClaimsChange => {
                let state = before.map(|one| one.state);
                let account = Account {
                    state: state.filter(|s| *s != Word::Asked).unwrap_or(Word::Open),
                    number: e.number,
                    claims: e.claims.clone(),
                    done: before.is_some_and(|one| one.done),
                };
                self.accounts.insert(e.sub.clone(), account);
            }
            Type::Other => {}
        }
    }

    fn older(&self, epoch: i64, number: i64) -> Outcome {
        Outcome {
            trouble: self.older_than(epoch, number),
            ..Outcome::default()
        }
    }

    /// The trouble with an idp that knows less than we do.
    pub fn older_than(&self, epoch: i64, number: i64) -> String {
        let ours = self.at();
        format!("idp is at {epoch}.{number}, and we were at {ours} already: it is an older copy")
    }

    /// Takes the events of an answer.
    pub fn take(&mut self, q: &Question, h: &Heard, now: i64) -> Outcome {
        self.pass(now);
        if q.stream != self.stream {
            // Another process has compared since: idp is asked again.
            return Outcome::default();
        }
        if h.epoch < self.epoch {
            return self.older(h.epoch, h.last);
        }
        if h.epoch > self.epoch {
            return Outcome::compare("idp begins anew");
        }
        if h.last < q.number {
            return Outcome::compare("idp counts from the beginning");
        }
        let mut events: Vec<&Event> = h.events.iter().collect();
        events.sort_by_key(|e| e.number);
        let (mut outcome, mut missing) = (Outcome::default(), false);
        for e in events {
            if e.number > self.number + 1 {
                missing = true;
                break;
            }
            if e.number == self.number + 1 {
                self.apply(e, now);
                self.number += 1;
            }
            outcome.ack.push(e.id.clone());
        }
        if self.number >= h.last {
            self.heard_at(q.at);
        } else if !h.wrong.is_empty() {
            outcome.compare.clone_from(&h.wrong);
        } else if missing || !h.more {
            outcome.compare = format!("the event after {} is missing", self.at());
        }
        outcome
    }

    /// Takes a picture over.
    pub fn see(&mut self, q: &Question, p: &Picture, now: i64) -> Outcome {
        self.pass(now);
        let same = p.epoch == self.epoch && p.stream == self.stream;
        if p.epoch < self.epoch || (same && q.stream == self.stream && p.number < q.number) {
            return self.older(p.epoch, p.number);
        }
        if !same && q.stream != self.stream {
            return Outcome::compare("another process of this program has compared, too");
        }
        // What is newer than the picture is not judged by it.
        let judged = |number: i64| !same || number <= p.number;
        for one in &p.sessions {
            match self.sessions.get_mut(&one.sid) {
                Some(ours) if ours.state != Stage::Ended && !same => ours.number = p.number,
                None if !one.live => {
                    let announced = Session {
                        state: Stage::Announced,
                        since: now,
                        number: p.number,
                        sub: one.sub.clone(),
                        txn: one.txn.clone(),
                        acr: one.acr.clone(),
                    };
                    self.sessions.insert(one.sid.clone(), announced);
                }
                _ => {}
            }
        }
        let there: BTreeSet<&str> = p.sessions.iter().map(|one| one.sid.as_str()).collect();
        self.end_all(now, |sid, one| !there.contains(sid) && judged(one.number));
        for one in &p.accounts {
            let ours = self.accounts.get(&one.sub);
            if ours.is_some_and(|ours| !judged(ours.number)) {
                continue;
            }
            let claims = one.claims.clone();
            let claims = claims.or_else(|| ours.and_then(|ours| ours.claims.clone()));
            let state = match one.state.as_str() {
                "open" => Word::Open,
                "gone" => Word::Gone,
                "unknown" => Word::Unknown,
                _ => Word::Closed,
            };
            self.set(&one.sub, state, claims, p.number, now);
        }
        if q.all {
            // Whom the program did not tell and idp does not name is not
            // connected any more.
            let named = p.accounts.iter().map(|one| &one.sub);
            let named: BTreeSet<_> = named.chain(goes_on(&self.sessions)).collect();
            self.accounts.retain(|sub, one| {
                named.contains(sub) || one.state == Word::Asked || !judged(one.number)
            });
        }
        if !same || p.number > self.number {
            self.number = p.number;
        }
        (self.epoch, self.compared_at) = (p.epoch, q.at);
        self.stream.clone_from(&p.stream);
        self.heard_at(q.at);
        Outcome::default()
    }

    pub fn holds(&self, program: Said) -> Holds {
        let sessions = self.sessions.iter();
        let sessions = sessions.filter(|(_, one)| one.state != Stage::Ended);
        let all = program.accounts.is_some();
        let known = self.accounts.iter();
        let known = known.filter(|(_, one)| !all || one.state == Word::Asked);
        let accounts = known.map(|(sub, _)| sub).chain(goes_on(&self.sessions));
        let accounts = accounts
            .cloned()
            .chain(program.accounts.into_iter().flatten());
        Holds {
            sessions: sessions.map(|(sid, _)| sid.clone()).collect(),
            accounts: each(accounts),
            all_accounts: all,
            administrators: program.administrators.map(each),
            kept_here: program.kept_here,
        }
    }

    /// It is time to compare, though nothing is missing.
    pub fn due(&self, now: i64) -> bool {
        self.accounts.values().any(|one| one.state == Word::Asked)
            || over(self.fresh_at, now, SILENT_FOR)
            || over(self.compared_at, now, COMPARES_EVERY)
    }

    /// Makes a session live that idp has announced, or says why not.
    pub fn confirm(&mut self, c: &Callback, now: i64) -> (Verdict, String) {
        self.pass(now);
        if c.txn.is_empty() || c.sid.is_empty() {
            let why = "the ID token does not name its session";
            return (Verdict::No, why.into());
        }
        let ours = self.sessions.get(&c.sid).cloned();
        let differs = match &ours {
            Some(ours) if ours.state == Stage::Ended => {
                let why = "this session was over before it began";
                return (Verdict::No, why.into());
            }
            Some(ours) if ours.state == Stage::Live => {
                return (Verdict::No, "this session has begun already".into());
            }
            Some(ours) if ours.txn != c.txn => Some("this session for another sign-in".into()),
            Some(ours) if ours.sub != c.sub => Some("somebody else for this sign-in".into()),
            Some(ours) if ours.acr != c.acr => {
                let (theirs, ours) = (clean(&c.acr), clean(&ours.acr));
                Some(format!(
                    "that they signed in with {ours:?}, not with {theirs:?}"
                ))
            }
            Some(_) => None,
            None => {
                let mut all = self.sessions.iter();
                let other = all.find(|(_, one)| one.state == Stage::Announced && one.txn == c.txn);
                let other = other.map(|(sid, _)| sid.clone());
                other.map(|sid| {
                    self.end(&sid, now);
                    "another session for this sign-in".into()
                })
            }
        };
        if let Some(what) = differs {
            self.end(&c.sid, now);
            return (Verdict::No, format!("idp has announced {what}"));
        }
        if over(self.fresh_at, now, FOR_SIGN_IN) {
            return (Verdict::Away, "idp was not heard for too long".into());
        }
        let Some(ours) = ours else {
            let why = "idp has not announced this sign-in";
            return (Verdict::Later, why.into());
        };
        let who = self.accounts.get(&c.sub);
        let state = who.map(|who| who.state);
        if let Some(Word::Closed | Word::Gone | Word::Unknown) = state {
            return (Verdict::Later, "the account is closed".into());
        }
        if state != Some(Word::Open) || who.is_none_or(|who| who.claims.is_none()) {
            let account = Account {
                state: Word::Open,
                number: who.map_or(0, |who| who.number).max(ours.number),
                claims: Some(c.claims.clone()),
                done: false,
            };
            self.accounts.insert(c.sub.clone(), account);
        }
        let live = Session {
            state: Stage::Live,
            since: now,
            txn: String::new(),
            acr: String::new(),
            ..ours
        };
        self.sessions.insert(c.sid.clone(), live);
        (Verdict::Yes, String::new())
    }

    /// Goes on, by the age of what we know.
    pub fn goes(&self, now: i64) -> Standing {
        if over(self.fresh_at, now, FOR_ANYTHING) {
            return Standing::Rests;
        }
        Standing::Goes {
            sensitive: !over(self.fresh_at, now, FOR_SENSITIVE),
        }
    }

    /// How a session stands. False: we do not know it, maybe another process
    /// does.
    pub fn session(&self, sid: &str, now: i64) -> (Standing, bool) {
        match self.sessions.get(sid).map(|one| one.state) {
            Some(Stage::Live) => (self.goes(now), true),
            Some(Stage::Ended) => (Standing::Over, true),
            _ if self.epoch == 0 => (Standing::Rests, false),
            _ => (Standing::Over, false),
        }
    }

    /// The same for an account.
    pub fn account(&self, sub: &str, now: i64) -> (Standing, bool) {
        match self.accounts.get(sub).map(|one| one.state) {
            Some(Word::Open) => (self.goes(now), true),
            Some(Word::Asked) => (Standing::Rests, true),
            Some(_) => (Standing::Closed, true),
            None => (Standing::Rests, false),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Book {
        #[serde(rename = "about")]
        _about: String,
        kept: Value,
        stories: Vec<Story>,
        #[serde(rename = "ages_about")]
        _ages_about: String,
        ages: Vec<Age>,
        #[serde(rename = "texts_about")]
        _texts_about: String,
        texts: Vec<Text>,
        #[serde(rename = "sign_ins_about")]
        _sign_ins_about: String,
        #[serde(rename = "sign_ins")]
        _sign_ins: Value,
        #[serde(rename = "events_about")]
        _events_about: String,
        #[serde(rename = "events")]
        _events: Value,
        #[serde(rename = "answers_about")]
        _answers_about: String,
        #[serde(rename = "answers")]
        _answers: Value,
    }

    /// What is there, be it null.
    fn there<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
        Value::deserialize(d).map(Some)
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Story {
        says: String,
        #[serde(default, deserialize_with = "there")]
        kept: Option<Value>,
        steps: Vec<Step>,
        then: Then,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Then {
        epoch: Option<i64>,
        number: Option<i64>,
        fresh_at: Option<i64>,
        compared_at: Option<i64>,
        sessions: Option<BTreeMap<String, Stage>>,
        accounts: Option<BTreeMap<String, Word>>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Step {
        now: i64,
        /// Without it, idp was asked now, with what is known.
        asked: Option<Question>,
        heard: Option<Heard>,
        picture: Option<Picture>,
        callback: Option<Callback>,
        forget: Option<String>,
        ask: Option<String>,
        #[serde(default)]
        passes: bool,
        session: Option<String>,
        account: Option<String>,
        found: Option<Value>,

        #[serde(default)]
        ack: Vec<String>,
        #[serde(default)]
        compare: String,
        #[serde(default)]
        trouble: String,
        verdict: Option<Verdict>,
        #[serde(default)]
        why: String,
        is: Option<String>,
        #[serde(default)]
        sensitive: bool,
        known: Option<bool>,
        #[serde(default, deserialize_with = "there")]
        claims: Option<Value>,
        due: Option<bool>,
        #[serde(default)]
        said: Said,
        holds: Option<Holds>,
        left: Option<Vec<String>>,
        done: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Age {
        age: i64,
        signs_in: bool,
        is: String,
        sensitive: bool,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Text {
        says: String,
        change: Value,
        good: bool,
    }

    fn cases() -> Book {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../cases/watch.json");
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    /// This text with some fields changed.
    fn with(kept: &Value, change: &Value) -> String {
        let mut kept = kept.clone();
        for (name, value) in change.as_object().unwrap() {
            kept[name] = value.clone();
        }
        kept.to_string()
    }

    fn standing(is: &str, sensitive: bool) -> Standing {
        match is {
            "goes" => Standing::Goes { sensitive },
            "rests" => Standing::Rests,
            "over" => Standing::Over,
            "closed" => Standing::Closed,
            other => panic!("{other}"),
        }
    }

    impl Step {
        fn play(&self, s: &mut Kept, kept: &Value) {
            let now = self.now;
            let q = self.asked.clone().unwrap_or_else(|| Question {
                at: now,
                stream: s.stream.clone(),
                number: s.number,
                all: false,
            });
            let want = Outcome {
                ack: self.ack.clone(),
                compare: self.compare.clone(),
                trouble: self.trouble.clone(),
            };
            let stands = |(is, known): (Standing, bool)| {
                let want = standing(self.is.as_deref().unwrap(), self.sensitive);
                assert_eq!((is, known), (want, self.known.unwrap_or(true)));
            };
            if let Some(heard) = &self.heard {
                assert_eq!(s.take(&q, heard, now), want);
            } else if let Some(picture) = &self.picture {
                assert_eq!(s.see(&q, picture, now), want);
            } else if let Some(callback) = &self.callback {
                let want = (self.verdict.unwrap(), self.why.clone());
                assert_eq!(s.confirm(callback, now), want);
            } else if let Some(sid) = &self.forget {
                s.end(sid, now);
            } else if let Some(sub) = &self.ask {
                s.ask(sub);
            } else if self.passes {
                s.pass(now);
            } else if let Some(sid) = &self.session {
                stands(s.session(sid, now));
            } else if let Some(sub) = &self.account {
                stands(s.account(sub, now));
                if let Some(want) = &self.claims {
                    let want: Option<Claims> = serde_json::from_value(want.clone()).unwrap();
                    let got = s.accounts.get(sub).and_then(|one| one.claims.clone());
                    assert_eq!(got, want);
                }
            } else if let Some(found) = &self.found {
                *s = s.or(Kept::read(&with(kept, found)).unwrap());
            } else if let Some(due) = self.due {
                assert_eq!(s.due(now), due);
            } else if let Some(holds) = &self.holds {
                assert_eq!(s.holds(self.said.clone()), *holds);
            } else if let Some(left) = &self.left {
                assert_eq!(s.left(), *left);
            } else if let Some(sub) = &self.done {
                s.done(sub);
            } else {
                panic!("nothing happens");
            }
        }
    }

    #[test]
    fn stories() {
        let all = cases();
        for story in &all.stories {
            eprintln!("{}", story.says);
            let mut s = match story.kept {
                None => Kept::read(&all.kept.to_string()).unwrap(),
                Some(_) => Kept::default(),
            };
            for (i, step) in story.steps.iter().enumerate() {
                eprintln!("  step {}", i + 1);
                step.play(&mut s, &all.kept);
            }
            let then = &story.then;
            let same = |what: &str, got: i64, want: Option<i64>| {
                assert_eq!(got, want.unwrap_or(got), "{what}");
            };
            same("epoch", s.epoch, then.epoch);
            same("number", s.number, then.number);
            same("fresh_at", s.fresh_at, then.fresh_at);
            same("compared_at", s.compared_at, then.compared_at);
            if let Some(want) = &then.sessions {
                let got = s.sessions.iter().map(|(sid, one)| (sid.clone(), one.state));
                assert_eq!(&got.collect::<BTreeMap<_, _>>(), want);
            }
            if let Some(want) = &then.accounts {
                let got = s.accounts.iter().map(|(sub, one)| (sub.clone(), one.state));
                assert_eq!(&got.collect::<BTreeMap<_, _>>(), want);
            }
            // What is kept says the same as what was written.
            assert_eq!(Kept::read(&s.text()).unwrap(), s);
        }
    }

    #[test]
    fn ages() {
        let all = cases();
        for c in &all.ages {
            let mut s = Kept::read(&all.kept.to_string()).unwrap();
            let now = s.fresh_at + c.age;
            // The one that is announced waits for its callback in any case.
            s.sessions.get_mut("s-bob").unwrap().since = now;
            let want = standing(&c.is, c.sensitive);
            assert_eq!(s.session("s-ada", now).0, want, "{} s", c.age);
            assert_eq!(s.account("ada", now).0, want, "{} s", c.age);
            assert_eq!(s.account("eve", now).0, Standing::Closed, "{} s", c.age);
            let callback = Callback {
                txn: "n-bob".into(),
                sid: "s-bob".into(),
                sub: "bob".into(),
                acr: "2".into(),
                claims: Claims::default(),
            };
            let want = if c.signs_in {
                Verdict::Yes
            } else {
                Verdict::Away
            };
            assert_eq!(s.confirm(&callback, now).0, want, "{} s", c.age);
        }
    }

    #[test]
    fn texts() {
        let all = cases();
        for c in &all.texts {
            let read = Kept::read(&with(&all.kept, &c.change));
            assert_eq!(read.is_ok(), c.good, "{}: {read:?}", c.says);
        }
        for text in ["", "words", "[]", "null", "{", r#"{"format":1}x"#] {
            assert!(Kept::read(text).is_err(), "{text}");
        }
    }
}
