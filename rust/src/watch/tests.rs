//! A program that watches, against the provider for tests.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant};

use rand::RngExt;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::task::LocalSet;

use super::*;
use crate::guard::StoreError;
use crate::testing::{Compared, Events, PASSWORD, Switches, TestProvider};
use crate::{About, Moving, Provider, Typed, Typing, Wish};

const BACK: &str = "http://localhost/back";
const GOES: Standing = Standing::Goes { sensitive: true };

/// Keeps what is logged.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<String>>>);

impl Lines {
    fn log(&self) -> Log {
        let lines = self.0.clone();
        Arc::new(move |line| lines.lock().unwrap().push(line.text))
    }

    fn with(&self, start: &str) -> Vec<String> {
        let lines = self.0.lock().unwrap();
        let all = lines.iter().filter(|l| l.starts_with(start));
        all.cloned().collect()
    }

    async fn wait_for(&self, start: &str) {
        let what = || format!("{start:?} is not in {:?}", self.with(""));
        until(what, async || !self.with(start).is_empty()).await;
    }
}

async fn until(what: impl Fn() -> String, met: impl AsyncFn() -> bool) {
    let start = Instant::now();
    while !met().await {
        assert!(start.elapsed() < Duration::from_secs(20), "{}", what());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// The program's store.
#[derive(Clone, Default)]
struct Row(Arc<Mutex<Option<String>>>);

impl KeyStore for Row {
    async fn load(&self) -> Result<Option<String>, StoreError> {
        Ok(self.0.lock().unwrap().clone())
    }

    async fn swap(&self, before: Option<&str>, after: &str) -> Result<bool, StoreError> {
        let mut text = self.0.lock().unwrap();
        let same = text.as_deref() == before;
        if same {
            *text = Some(after.to_owned());
        }
        Ok(same)
    }
}

/// One process of a program.
struct Process {
    watch: Watch,
    sign_in: Arc<Provider>,
    log: Lines,
    /// So many seconds have passed.
    later: Arc<AtomicI64>,
}

async fn provider(switches: Switches) -> TestProvider {
    let there = TestProvider::start().await;
    there.set(switches);
    there
}

fn events(events: Events) -> Switches {
    Switches {
        events,
        ..Switches::default()
    }
}

async fn begin(
    there: &TestProvider,
    store: &Row,
    later: i64,
    change: impl FnOnce(&mut Settings),
) -> Process {
    begin_with(there, (), store, later, change).await
}

async fn begin_with(
    there: &TestProvider,
    program: impl Program,
    store: &Row,
    later: i64,
    change: impl FnOnce(&mut Settings),
) -> Process {
    let (log, later) = (Lines::default(), Arc::new(AtomicI64::new(later)));
    let mut settings = there.watch(log.log());
    change(&mut settings);
    let clock: Clock = {
        let later = later.clone();
        Box::new(move || web::clock() + later.load(Ordering::Relaxed))
    };
    let wait = Duration::from_millis(1200);
    let watch = Watch::fixed(
        settings,
        Box::new(program),
        store.clone(),
        wait,
        Some(clock),
    )
    .await;
    Process {
        watch: watch.unwrap(),
        sign_in: Arc::new(Provider::new(there.settings(BACK)).unwrap()),
        log,
        later,
    }
}

/// One that idp has told everything.
async fn started(there: &TestProvider, store: &Row) -> Process {
    let program = begin(there, store, 0, |_| {}).await;
    program.log.wait_for("sessions are compared with idp").await;
    program
}

impl Process {
    /// A sign-in up to the second leg.
    async fn comes(&self, there: &TestProvider) -> (Trip, Person) {
        let (address, trip) = self.sign_in.begin(Wish::SignIn).await.unwrap();
        let query = there.visit(&address).await;
        let person = self.sign_in.finish(&trip, &query).await.unwrap();
        (trip, person)
    }

    async fn signs(&self, there: &TestProvider) -> Person {
        let (trip, person) = self.comes(there).await;
        let confirmed = self.watch.confirm(&trip, &person).await;
        confirmed.unwrap_or_else(|e| panic!("{e}; {:?}", self.log.with("")));
        self.is(&person.session, GOES).await;
        person
    }

    async fn is(&self, sid: &str, want: Standing) {
        let got = self.watch.session(sid).await;
        assert_eq!(got, want, "{:?}", self.log.with(""));
    }

    async fn becomes(&self, sid: &str, met: impl Fn(Standing) -> bool) {
        let what = || format!("it does not: {:?}", self.log.with(""));
        until(what, async || met(self.watch.session(sid).await)).await;
    }

    async fn ends(&self, sid: &str) {
        self.becomes(sid, |is| is == Standing::Over).await;
    }

    async fn account_becomes(&self, sub: &str, want: Standing) {
        let what = || format!("{sub} does not become {want:?}: {:?}", self.log.with(""));
        until(what, async || self.watch.account(sub).await == want).await;
    }

    fn wait(&self, seconds: i64) {
        self.later.store(seconds, Ordering::Relaxed);
    }
}

fn unconfirmed(reason: &str) -> Result<(), Refusal> {
    refuse(Kind::Unconfirmed, reason)
}

#[derive(Deserialize)]
struct File {
    sign_ins: Vec<SignIn>,
    events: Vec<Spoiled>,
    answers: Vec<Answer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignIn {
    says: String,
    switches: Switches,
    want: String,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Spoiled {
    says: String,
    switches: Switches,
    err: Option<String>,
    why: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    says: String,
    switches: Switches,
    log: String,
}

fn cases() -> File {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../cases/watch.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// All of them at the same time.
async fn each<T, F: Future<Output = ()> + 'static>(all: Vec<T>, play: impl Fn(T) -> F) {
    assert!(!all.is_empty());
    let together = LocalSet::new();
    let all = all.into_iter().map(|c| together.spawn_local(play(c)));
    let all: Vec<_> = all.collect();
    together.await;
    for one in all {
        one.await.unwrap();
    }
}

#[tokio::test]
async fn sign_ins() {
    each(cases().sign_ins, async |c: SignIn| {
        let there = provider(c.switches).await;
        let p = started(&there, &Row::default()).await;
        let (trip, person) = p.comes(&there).await;
        let got = p.watch.confirm(&trip, &person).await;
        let is = p.watch.session(&person.session).await;
        if c.want == "ok" {
            assert_eq!((got, is), (Ok(()), GOES), "{}", c.says);
            // It counts once.
            let again = p.watch.confirm(&trip, &person).await;
            assert_eq!(again, unconfirmed("this session has begun already"));
        } else {
            assert_eq!(c.want, "unconfirmed");
            assert_eq!(got, unconfirmed(&c.reason), "{}", c.says);
            assert!(!is.goes(), "{}", c.says);
        }
    })
    .await;
}

/// A comparison takes the announcement away that a callback may be waiting for,
/// so what idp says there counts as one.
#[tokio::test]
async fn compared_meanwhile() {
    let there = provider(Switches::default()).await;
    let sign_in = Provider::new(there.settings(BACK)).unwrap();
    let (address, trip) = sign_in.begin(Wish::SignIn).await.unwrap();
    let query = there.visit(&address).await;
    let person = sign_in.finish(&trip, &query).await.unwrap();
    let p = started(&there, &Row::default()).await;
    let got = p.watch.confirm(&trip, &person).await;
    assert_eq!(got, Ok(()), "{:?}", p.log.with(""));
    p.is(&person.session, GOES).await;
}

#[tokio::test]
async fn spoiled_events() {
    each(cases().events, async |c: Spoiled| {
        let there = provider(Switches::default()).await;
        let p = started(&there, &Row::default()).await;
        let who = p.signs(&there).await;
        there.set(c.switches);
        there.end_session(&who.session);
        p.ends(&who.session).await;
        let (said, lines) = (there.unread(), p.log.with("comparing sessions with idp: "));
        let (mut heard, mut logged) = (BTreeMap::new(), vec![]);
        if let (Some(err), Some(why)) = (c.err, c.why) {
            heard.insert("stream-1.2".to_owned(), format!("{err}: {why}"));
            logged.push(format!(
                "comparing sessions with idp: event stream-1.2 cannot be read: {why}"
            ));
        }
        assert_eq!((said, lines), (heard, logged), "{}", c.says);
    })
    .await;
}

#[tokio::test]
async fn answers() {
    each(cases().answers, async |c: Answer| {
        let there = provider(c.switches).await;
        let p = begin(&there, &Row::default(), 0, |_| {}).await;
        let want = c.log.replace("{at}", there.address());
        p.log.wait_for(&want).await;
        let state = p.watch.state();
        let trouble = state.trouble.unwrap_or_default();
        let trouble = format!("no news about sessions: {trouble}");
        assert_eq!((state.connected, state.fresh_at), (true, None));
        assert_eq!(trouble, want, "{}", c.says);
        there.set(Switches::default());
        p.log.wait_for("idp answers about sessions").await;
        let state = p.watch.state();
        assert!(state.fresh_at.is_some() && state.trouble.is_none());
        p.signs(&there).await;
    })
    .await;
}

/// What stays open hears of it at once.
#[tokio::test]
async fn open_connections() {
    let there = provider(Switches::default()).await;
    let p = started(&there, &Row::default()).await;
    let (who, other) = (p.signs(&there).await, p.signs(&there).await);
    let session = p.watch.session_ends(&who.session);
    let short = tokio::time::timeout(Duration::from_millis(50), session).await;
    assert!(short.is_err(), "nothing has ended, and it is {short:?}");

    let began = Instant::now();
    let session = p.watch.session_ends(&who.session);
    let ends = async { there.end_session(&who.session) };
    let (is, ()) = tokio::join!(session, ends);
    assert_eq!(is, Standing::Over);
    assert!(began.elapsed() < Duration::from_secs(2));
    p.is(&other.session, GOES).await;

    let account = p.watch.account_ends(&who.subject);
    let ends = async { there.close_account(&who.subject) };
    let (is, ()) = tokio::join!(account, ends);
    assert_eq!(is, Standing::Closed);
    p.is(&other.session, Standing::Over).await;
}

/// Without news for a day a stream does not stay open either.
#[tokio::test]
async fn an_open_connection_rests() {
    let there = provider(Switches::default()).await;
    let p = started(&there, &Row::default()).await;
    let who = p.signs(&there).await;
    there.set(Switches {
        down: true,
        ..Switches::default()
    });
    p.log.wait_for("no news about sessions").await;
    let session = p.watch.session_ends(&who.session);
    let (is, ()) = tokio::join!(session, async { p.wait(25 * 60 * 60) });
    assert_eq!(is, Standing::Rests);
    // It goes on by itself.
    there.set(Switches::default());
    p.becomes(&who.session, Standing::goes).await;
}

#[tokio::test]
async fn idp_is_away() {
    let there = provider(Switches::default()).await;
    let p = started(&there, &Row::default()).await;
    let who = p.signs(&there).await;
    let (trip, late) = p.comes(&there).await;
    there.set(Switches {
        silent: true,
        ..Switches::default()
    });
    p.wait(90);
    let got = p.watch.confirm(&trip, &late).await;
    let want = refuse(Kind::Unavailable, "idp was not heard for too long");
    assert_eq!(got, want);
    p.is(&who.session, GOES).await;
    p.wait(20 * 60);
    let goes = Standing::Goes { sensitive: false };
    p.is(&who.session, goes).await;
    assert_eq!(p.watch.account(&who.subject).await, goes);
    p.wait(25 * 60 * 60);
    p.is(&who.session, Standing::Rests).await;
}

/// Somebody else takes events away.
#[tokio::test]
async fn a_gap() {
    let there = provider(Switches::default()).await;
    let p = started(&there, &Row::default()).await;
    let (who, next) = (p.signs(&there).await, p.signs(&there).await);
    let other = p.signs(&there).await;
    there.set(events(Events {
        stolen: true,
        ..Events::default()
    }));
    there.end_session(&who.session);
    there.set(Switches::default());
    there.end_session(&next.session);
    p.ends(&who.session).await;
    let why = "comparing sessions with idp: the event after 1.3 is missing";
    p.log.wait_for(why).await;
    p.is(&next.session, Standing::Over).await;
    p.is(&other.session, GOES).await;
    p.signs(&there).await;
}

#[tokio::test]
async fn epochs() {
    let there = provider(Switches::default()).await;
    there.set_epoch(5);
    let p = started(&there, &Row::default()).await;
    let who = p.signs(&there).await;
    there.set_epoch(6);
    there.end_session(&who.session);
    p.ends(&who.session).await;
    p.log
        .wait_for("comparing sessions with idp: idp begins anew")
        .await;
    p.log
        .wait_for("sessions are compared with idp, as of 6.2")
        .await;

    // An old copy says nothing that counts.
    let who = p.signs(&there).await;
    there.set_epoch(5);
    there.end_session(&who.session);
    let why = "idp is at 5.4, and we were at 6.3 already: it is an older copy";
    let why = format!("no news about sessions: {why}");
    p.log.wait_for(&why).await;
    p.is(&who.session, GOES).await;
    there.set_epoch(6);
    p.ends(&who.session).await;
    p.signs(&there).await;
}

#[tokio::test]
async fn streams_and_tokens_end() {
    let there = provider(Switches::default()).await;
    let p = started(&there, &Row::default()).await;
    let (who, here) = (p.signs(&there).await, p.signs(&there).await);
    there.end_tokens();
    let next = p.signs(&there).await;
    assert_eq!((there.asked("/oauth/token"), p.log.with("").len()), (2, 1));
    // Signed out in the program: idp hears it when they compare.
    p.watch.forget(&here.session).await.unwrap();
    p.is(&here.session, Standing::Over).await;
    there.close_stream();
    let why = "comparing sessions with idp: idp has no events for this program";
    p.log.wait_for(why).await;
    p.log
        .wait_for("sessions are compared with idp, as of 1.0")
        .await;
    let has = there.compared();
    let mut want = vec![who.session.clone(), next.session.clone()];
    want.sort();
    assert_eq!((has.sessions, has.accounts), (want, vec!["sub-1".into()]));
    p.is(&next.session, GOES).await;
    p.is(&here.session, Standing::Over).await;
    there.end_session(&who.session);
    p.ends(&who.session).await;
}

/// What ended while the program was not there is gone before anything goes on.
#[tokio::test]
async fn a_restart() {
    let (there, store) = (provider(Switches::default()).await, Row::default());
    let p = started(&there, &store).await;
    let (gone, stays) = (p.signs(&there).await, p.signs(&there).await);
    drop(p);
    there.end_session(&gone.session);

    // A quarter of an hour, and idp is away: they go on, as the time that was
    // kept allows.
    there.set(Switches {
        down: true,
        ..Switches::default()
    });
    let p = begin(&there, &store, 20 * 60, |_| {}).await;
    let goes = Standing::Goes { sensitive: false };
    p.is(&gone.session, goes).await;
    drop(p);

    // A day: nothing goes on before idp has said how it is.
    there.set(Switches {
        slow: 200,
        ..Switches::default()
    });
    let p = begin(&there, &store, 25 * 60 * 60, |_| {}).await;
    p.is(&gone.session, Standing::Rests).await;
    p.is(&stays.session, Standing::Rests).await;
    while !p.watch.session(&stays.session).await.goes() {
        assert!(!p.watch.session(&gone.session).await.goes());
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    p.is(&gone.session, Standing::Over).await;
}

#[tokio::test]
async fn a_store_that_is_no_use() {
    let there = provider(Switches::default()).await;
    let store = Row(Arc::new(Mutex::new(Some(r#"{"format": 2}"#.into()))));
    let p = started(&there, &store).await;
    let no_use = "what was kept about sessions is no use";
    p.log
        .wait_for(&format!("{no_use}: this kit does not know format 2"))
        .await;
    p.signs(&there).await;
    drop(p);

    // The same store for another program.
    let p = begin(&there, &store, 0, |s| s.client_id = "other".into()).await;
    let line = format!(r#"{no_use}: it is for "service" at "{}""#, there.address());
    p.log.wait_for(&line).await;
    p.log
        .wait_for("no news about sessions: idp says 401, invalid_client")
        .await;
}

/// One of them does not reach idp itself, and hears of everything from the
/// other.
#[tokio::test(flavor = "multi_thread")]
async fn two_processes() {
    let (there, store) = (provider(Switches::default()).await, Row::default());
    let one = started(&there, &store).await;
    let elsewhere = |s: &mut Settings| s.address = "http://127.0.0.1:1".into();
    let deaf = begin(&there, &store, 0, elsewhere).await;
    let who = deaf.signs(&there).await;
    one.is(&who.session, GOES).await;
    let who = one.signs(&there).await;
    deaf.is(&who.session, GOES).await;
    there.end_session(&who.session);
    let is = deaf.watch.session_ends(&who.session).await;
    assert_eq!(is, Standing::Over);

    // Two that both ask: whatever one of them takes away, the other finds.
    let two = started(&there, &store).await;
    let both = Arc::new((there, [one, two]));
    each((0..40).collect(), |i: usize| {
        let both = both.clone();
        async move {
            let (there, p) = (&both.0, &both.1[i % 2]);
            let (trip, person) = p.comes(there).await;
            assert_eq!(p.watch.confirm(&trip, &person).await, Ok(()));
        }
    })
    .await;
    for p in &both.1 {
        assert_eq!(p.log.with("comparing"), Vec::<String>::new());
    }
}

/// Whoever is signed out at any moment of the sign-in is out.
#[tokio::test(flavor = "multi_thread")]
async fn a_thousand_at_the_same_time() {
    let there = provider(Switches::default()).await;
    let p = started(&there, &Row::default()).await;
    let both = Arc::new((there, p, Mutex::new(vec![])));
    each((0..10).collect(), |_: usize| {
        let both = both.clone();
        async move {
            let (there, p, sids) = &*both;
            for _ in 0..100 {
                let (trip, person) = p.comes(there).await;
                let moment = Duration::from_micros(rand::rng().random_range(0..3000));
                let other = both.clone();
                let sid = person.session.clone();
                let ends = tokio::spawn(async move {
                    tokio::time::sleep(moment).await;
                    other.0.end_session(&sid);
                });
                let got = p.watch.confirm(&trip, &person).await;
                ends.await.unwrap();
                if got.is_err() {
                    assert_eq!(got, unconfirmed("this session was over before it began"));
                }
                sids.lock().unwrap().push((person.session, got.is_ok()));
            }
        }
    })
    .await;
    let (_, p, sids) = &*both;
    let sids = sids.lock().unwrap().clone();
    let yes = sids.iter().filter(|(_, yes)| *yes).count();
    println!("{yes} of {} began", sids.len());
    for (sid, _) in &sids {
        p.ends(sid).await;
    }
    assert_eq!(p.log.with("comparing"), Vec::<String>::new());
}

#[tokio::test]
async fn accounts() {
    let there = provider(Switches::default()).await;
    let p = started(&there, &Row::default()).await;
    let who = p.signs(&there).await;
    p.account_becomes(&who.subject, GOES).await;
    let ada = Claims {
        name: Some("Ada".into()),
        username: None,
        email: Some("ada@example.org".into()),
        email_verified: true,
        language: None,
    };
    assert_eq!(p.watch.claims(&who.subject), Some(ada));
    let renamed = Claims {
        name: Some("Ada Lovelace".into()),
        username: Some("ada".into()),
        ..Claims::default()
    };
    there.rename(&who.subject, &renamed);
    let what = || format!("{:?}", p.watch.claims(&who.subject));
    let met = async || p.watch.claims(&who.subject).as_ref() == Some(&renamed);
    until(what, met).await;
    p.account_becomes(&who.subject, GOES).await;
    there.close_account(&who.subject);
    p.account_becomes(&who.subject, Standing::Closed).await;
    p.is(&who.session, Standing::Over).await;
    let (trip, again) = p.comes(&there).await;
    let got = p.watch.confirm(&trip, &again).await;
    assert_eq!(got, unconfirmed("the account is closed"));
    there.open_account(&who.subject);
    p.account_becomes(&who.subject, GOES).await;
    p.signs(&there).await;
    there.remove_account(&who.subject);
    p.account_becomes(&who.subject, Standing::Closed).await;
    assert_eq!(p.watch.claims(&who.subject), None);
    // One that nobody has heard of here: idp is asked at once.
    assert_eq!(p.watch.account("nobody").await, Standing::Rests);
    p.account_becomes("nobody", Standing::Closed).await;
}

/// Typed in the program's own page, moved, and back again: each is a sign-in
/// like any other.
#[tokio::test]
async fn accounts_from_services() {
    let there = provider(Switches::default()).await;
    let p = started(&there, &Row::default()).await;
    let types = async || {
        let typing = Typing {
            address: "ada@example.org".into(),
            password: PASSWORD.into(),
            from: "192.0.2.7".parse().unwrap(),
            user_agent: None,
        };
        match p.sign_in.sign_in_here(typing).await.unwrap() {
            Typed::Person { trip, person } => (trip, person),
            other => panic!("{other:?}"),
        }
    };
    let (trip, person) = types().await;
    assert_eq!(p.watch.confirm(&trip, &person).await, Ok(()));
    p.is(&person.session, GOES).await;
    let subject = person.subject;
    for wish in [Wish::Move(Moving::default()), Wish::Separate { subject }] {
        let (address, trip) = p.sign_in.begin(wish).await.unwrap();
        let query = there.visit(&address).await;
        let person = p.sign_in.finish(&trip, &query).await.unwrap();
        assert!(person.purpose.is_some() && person.purpose == trip.purpose);
        assert_eq!(p.watch.confirm(&trip, &person).await, Ok(()));
    }
    there.set(events(Events {
        announce: BTreeMap::from([("sub".into(), "sub-2".into())]),
        ..Events::default()
    }));
    let (trip, person) = types().await;
    let why = "idp has announced somebody else for this sign-in";
    assert_eq!(p.watch.confirm(&trip, &person).await, unconfirmed(why));
}

/// What a program knows itself, as long as its database works.
#[derive(Clone, Default)]
struct Lists(Arc<Mutex<Option<[Vec<String>; 2]>>>);

impl Lists {
    fn set(&self, accounts: &[&str], administrators: &[&str]) {
        let all = [accounts, administrators];
        let all = all.map(|list| list.iter().map(|sub| (*sub).to_owned()).collect());
        *self.0.lock().unwrap() = Some(all);
    }

    fn get(&self, which: usize) -> Result<Option<Vec<String>>, StoreError> {
        let lists = self.0.lock().unwrap();
        let lists = lists.as_ref().ok_or("no database")?;
        Ok(Some(lists[which].clone()))
    }
}

impl Program for Lists {
    async fn accounts(&self) -> Result<Option<Vec<String>>, StoreError> {
        self.get(0)
    }

    async fn administrators(&self) -> Result<Option<Vec<String>>, StoreError> {
        self.get(1)
    }

    async fn kept_here(&self) -> Result<Option<u64>, StoreError> {
        Ok(Some(3))
    }
}

#[tokio::test]
async fn what_the_program_says() {
    let there = provider(Switches::default()).await;
    let lists = Lists::default();
    let p = begin_with(&there, lists.clone(), &Row::default(), 0, |_| {}).await;
    let why = "no news about sessions: the program cannot say its accounts: no database";
    p.log.wait_for(why).await;
    lists.set(&[], &[]);
    p.log.wait_for("sessions are compared with idp").await;
    let said = async |sessions: &[&str], accounts: &[&str], administrators: &[&str]| {
        let own = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let want = Compared {
            sessions: own(sessions),
            accounts: own(accounts),
            all_accounts: true,
            administrators: Some(own(administrators)),
            kept_here: Some(3),
        };
        let what = || format!("the program said {:?}, want {want:?}", there.compared());
        until(what, async || there.compared() == want).await;
    };
    said(&[], &[], &[]).await;

    let who = p.signs(&there).await;
    let (sid, sub) = (who.session.as_str(), who.subject.as_str());
    let before = there.asked("/events/compare");
    lists.set(&["sub-2"], &[sub]);
    for _ in 0..100 {
        p.watch.changed();
    }
    said(&[sid], &[sub, "sub-2"], &[sub]).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(there.asked("/events/compare") - before, 1);

    // Separated: idp and the watch forget it.
    there.end_session(sid);
    p.ends(sid).await;
    assert!(p.watch.claims(sub).is_some());
    lists.set(&["sub-2"], &[]);
    p.watch.changed();
    said(&[], &["sub-2"], &[]).await;
    let what = || "the watch still knows them".into();
    until(what, async || p.watch.claims(sub).is_none()).await;
}

/// A program that clears up.
#[derive(Clone, Default)]
struct Clears(Arc<Mutex<Cleared>>);

#[derive(Default)]
struct Cleared {
    linked: Vec<String>,
    told: Vec<String>,
    works: bool,
}

impl Program for Clears {
    async fn accounts(&self) -> Result<Option<Vec<String>>, StoreError> {
        Ok(Some(self.0.lock().unwrap().linked.clone()))
    }

    async fn gone(&self, sub: &str) -> Result<Option<()>, StoreError> {
        let mut now = self.0.lock().unwrap();
        now.told.push(sub.to_owned());
        if !now.works {
            return Err("no\ndatabase".into());
        }
        now.linked.retain(|one| one != sub);
        Ok(Some(()))
    }
}

/// Whoever is gone for good is told to the program until it has cleared up, and
/// not once more, also if it starts again in between.
#[tokio::test]
async fn gone_for_good() {
    let there = provider(Switches::default()).await;
    let (says, store) = (Clears::default(), Row::default());
    let p = begin_with(&there, says.clone(), &store, 0, |_| {}).await;
    p.log.wait_for("sessions are compared with idp").await;
    let who = p.signs(&there).await;
    let sub = who.subject.as_str();
    says.0.lock().unwrap().linked = vec![sub.into(), "sub-2".into()];
    p.watch.changed();

    there.close_account(sub);
    p.ends(&who.session).await;
    there.remove_account(sub);
    let why = format!("the program has not cleared up after {sub:?}, who is gone: nodatabase");
    p.log.wait_for(&why).await;
    let told = std::mem::take(&mut says.0.lock().unwrap().told);
    assert!(told.iter().all(|one| one == sub), "{told:?}");
    drop(p);

    // Another start: it is told again, and then it works.
    says.0.lock().unwrap().works = true;
    says.0.lock().unwrap().told.clear();
    let p = begin_with(&there, says.clone(), &store, 0, |_| {}).await;
    let what = || format!("idp hears of {:?}", there.compared());
    until(what, async || there.compared().accounts == ["sub-2"]).await;
    drop(p);
    let p = begin_with(&there, says.clone(), &store, 0, |_| {}).await;
    p.log.wait_for("sessions are compared with idp").await;
    assert_eq!(says.0.lock().unwrap().told, [sub]);
}

#[tokio::test]
async fn connected() {
    let there = provider(Switches::default()).await;
    let quiet: Log = Arc::new(|_| {});
    let about = About {
        redirect: BACK.into(),
        after_logout: None,
        backchannel_logout: None,
        name: None,
        software: "tests".into(),
        version: "1".into(),
        accounts: vec![],
    };
    let idp = Idp::open(None, about, Row::default(), quiet).await.unwrap();
    let log = Lines::default();
    let watch = Watch::with(&idp, (), Row::default(), log.log())
        .await
        .unwrap();
    assert_eq!(watch.state(), State::default());
    // Whoever signs with a key trusts no address but idp's own.
    let elsewhere = json!({ "poll_endpoint": "https://evil.example/events/poll" });
    let Value::Object(elsewhere) = elsewhere else {
        panic!()
    };
    there.set(events(Events {
        about: elsewhere,
        ..Events::default()
    }));
    idp.connect(&there.line()).await.unwrap();
    let at = format!("{}/.well-known/ssf-configuration", there.address());
    log.wait_for(&format!(
        "no news about sessions: {at} does not name its own addresses for programs"
    ))
    .await;
    there.set(Switches::default());
    log.wait_for("sessions are compared with idp").await;
    let p = Process {
        watch,
        sign_in: idp.provider().unwrap(),
        log,
        later: Arc::default(),
    };
    p.signs(&there).await;
    let state = p.watch.state();
    assert!(state.connected && state.fresh_at.is_some());
    assert_eq!(state.number, 1);
}

#[tokio::test]
async fn settings() {
    let good = Settings {
        issuer: "https://id.example.org".into(),
        address: "https://idp.internal".into(),
        client_id: "a".into(),
        client_secret: "geheim".into(),
        ca: None,
        log: Arc::new(|_| {}),
    };
    assert!(!format!("{good:?} {good:#?}").contains("geheim"));
    type Change = fn(&mut Settings);
    let all: [(&str, Change); 4] = [
        ("issuer", |s| s.issuer = "id.example.org".into()),
        ("address", |s| s.address = "http://idp.internal".into()),
        ("client id", |s| s.client_id = String::new()),
        ("ca: no certificate in PEM", |s| s.ca = Some("words".into())),
    ];
    for (says, change) in all {
        let mut settings = good.clone();
        change(&mut settings);
        let error = Watch::start(settings, (), Row::default())
            .await
            .unwrap_err();
        assert!(error.to_string().starts_with(says), "{says}: {error}");
    }
}

/// How a program tests hours without idp, and the idp for tests shows sessions in
/// their order.
#[tokio::test]
async fn hours_pass_for_a_program() {
    let there = TestProvider::start().await;
    let log = Lines::default();
    let settings = there.watch(log.log());
    let sign_in = Provider::new(there.settings(BACK)).unwrap();
    let watch = Watch::start(settings, (), Row::default()).await.unwrap();
    log.wait_for("sessions are compared with idp").await;
    let mut sids = vec![];
    for _ in 0..5 {
        let (address, trip) = sign_in.begin(Wish::SignIn).await.unwrap();
        let query = there.visit(&address).await;
        let person = sign_in.finish(&trip, &query).await.unwrap();
        watch.confirm(&trip, &person).await.unwrap();
        sids.push(person.session);
    }
    assert_eq!(there.sessions("sub-1"), sids);

    there.set(Switches {
        silent: true,
        ..Switches::default()
    });
    there.later(Duration::from_secs(20 * 60));
    let calm = Standing::Goes { sensitive: false };
    assert_eq!(watch.session(&sids[0]).await, calm);
    there.later(Duration::from_secs(25 * 60 * 60));
    assert_eq!(watch.session(&sids[0]).await, Standing::Rests);
}

/// Servers run on several threads; that this compiles is the test.
#[allow(dead_code)]
fn works_on_several_threads(w: Arc<Watch>, trip: Trip, person: Person) {
    tokio::spawn(async move {
        w.confirm(&trip, &person).await.unwrap();
        w.session(&person.session).await;
        w.account(&person.subject).await;
        w.session_ends(&person.session).await;
        w.account_ends(&person.subject).await;
        w.forget(&person.session).await.unwrap();
    });
}
