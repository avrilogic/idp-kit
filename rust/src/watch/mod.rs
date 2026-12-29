//! Makes sure that signed in means signed in at idp: a sign-in counts only if
//! idp announces it to the program itself, and whoever is signed out there is
//! out here within a second or two.
//!
//! ```no_run
//! # use idp_kit::{Idp, KeyStore, Log, Person, Refusal, Trip};
//! # use idp_kit::watch::{Standing, Watch};
//! # async fn example(idp: Idp, log: Log, store: impl KeyStore, trip: Trip, person: Person) -> Result<(), Box<dyn std::error::Error>> {
//! // Beside the guard, over the same connection. The store is one text more in
//! // the program's database.
//! let watch = Watch::with(&idp, (), store, log).await?;
//!
//! // In the callback, after `finish` and before the program begins a session.
//! // The error is a `Refusal`, as from `finish`: nobody is signed in.
//! watch.confirm(&trip, &person).await?;
//! // Keep `person.session` with the session.
//! let sid = person.session;
//!
//! // At each request of such a session.
//! match watch.session(&sid).await {
//!     Standing::Goes { .. } => {}
//!     Standing::Rests => {} // idp is away for more than a day: not now, but keep it
//!     Standing::Over | Standing::Closed => {} // forget it, they sign in again
//! }
//! # Ok(())
//! # }
//! ```
//!
//! It asks idp by itself, one question after the other, and never waits for idp
//! when it is asked, except in [`Watch::confirm`].

mod event;
mod gone;
mod keeper;
mod link;
mod program;
mod rule;
#[cfg(all(test, feature = "testing"))]
mod tests;

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::provider::refuse;
use crate::web::{self, Ways, clean};
use crate::{Idp, KeyStore, Kind, Log, Person, Refusal, Secret, Trip, Wrong};
use keeper::Keeper;
pub use program::Program;
use program::Says;
use rule::{Callback, Kept, Verdict};

/// How the program reaches idp, if it is not connected by [`Idp`].
#[derive(Clone)]
pub struct Settings {
    /// idp's public address, as it stands in tokens and events.
    pub issuer: String,
    /// idp's **internal** address, `https://idp.internal:8861`. The public one
    /// does not answer.
    pub address: String,
    /// The program's name at idp, as for signing in.
    pub client_id: String,
    /// Its password there.
    pub client_secret: Secret,
    /// The certificate of idp's own CA, as PEM. Then no other is believed.
    /// None: those of the system.
    pub ca: Option<String>,
    /// Where lines for the log go.
    pub log: Log,
}

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Settings({} at {})", self.client_id, self.address)
    }
}

/// How a session or an account stands at this moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// It goes on.
    Goes {
        /// What is sensitive goes on, too. Not, if idp was not heard for a
        /// quarter of an hour.
        sensitive: bool,
    },
    /// Not now, because idp was not heard for more than a day. Keep it: it goes
    /// on by itself when idp is back.
    Rests,
    /// This session has ended, for good.
    Over,
    /// Nothing of this account goes on here. That can change; whether it is for
    /// good, [`Program::gone`] is told.
    Closed,
}

impl Standing {
    /// Whether it goes on.
    #[must_use]
    pub fn goes(self) -> bool {
        matches!(self, Standing::Goes { .. })
    }

    /// Whether what is sensitive goes on, too.
    #[must_use]
    pub fn sensitive(self) -> bool {
        matches!(self, Standing::Goes { sensitive: true })
    }
}

/// What idp shows of an account, by the scopes that the program asked for. What
/// is missing is empty there, or not for this program.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    /// For showing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// What they sign in with there.
    #[serde(rename = "preferred_username", skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The address, confirmed or not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Whether it is confirmed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub email_verified: bool,
    /// What they read, such as `de` or `pt-BR`.
    #[serde(rename = "locale", skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
}

impl Claims {
    fn clean(self) -> Claims {
        let short = |text: Option<String>| text.map(|s| clean(&s)).filter(|s| !s.is_empty());
        Claims {
            name: short(self.name),
            username: short(self.username),
            email: short(self.email),
            email_verified: self.email_verified,
            language: short(self.language),
        }
    }
}

/// Where the watch stands, for a page for administrators.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    /// There is a way to idp. Without one nobody signs in with it.
    pub connected: bool,
    /// Up to then nothing is missing here, in seconds since 1970. None: idp was
    /// not heard yet.
    pub fresh_at: Option<i64>,
    /// The number of the last event that was taken.
    pub number: i64,
    /// Why idp cannot be heard at the moment. Parts of it come from outside.
    pub trouble: Option<String>,
}

/// So long a callback waits for idp's announcement.
const CONFIRM: Duration = Duration::from_secs(5);
/// While it does, it looks into the store so often: another process may have
/// taken the announcement.
const LOOKS_FOR: Duration = Duration::from_millis(300);
/// And so often everybody does, for what others have taken.
const LOOKS: Duration = Duration::from_secs(1);

/// Knows which sessions and accounts of idp go on. It stops asking idp when it
/// is dropped.
pub struct Watch {
    inner: Arc<Inner>,
    ways: Ways,
    tasks: [JoinHandle<()>; 3],
}

impl Drop for Watch {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl fmt::Debug for Watch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Watch({:?})", self.state())
    }
}

type Clock = Box<dyn Fn() -> i64 + Send + Sync>;

struct Inner {
    kept: Keeper,
    program: Box<dyn Says>,
    /// Others in tests.
    confirm: Duration,
    clock: Clock,
    trouble: Mutex<String>,
    /// Somebody waits for a sign-in.
    look: Notify,
    /// Somebody asks for an account that idp has to be asked for.
    asks: Notify,
    /// The program says something else than when it compared last.
    changed: AtomicBool,
}

impl Inner {
    fn trouble(&self) -> MutexGuard<'_, String> {
        self.trouble.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sees what other processes of the program have written, that time has
    /// passed, and that the program has something to say.
    async fn look_around(&self, ways: Ways) {
        let mut rested = false;
        loop {
            tokio::time::sleep(LOOKS).await;
            if ways.borrow().is_some() {
                // Whoever has to write into it says that it does not work.
                let _ = self.kept.refresh().await;
            }
            let rests = !self.kept.now().goes((self.clock)()).goes();
            if rests != rested {
                rested = rests;
                self.kept.ring();
            }
            if self.changed.load(Ordering::Relaxed) {
                self.asks.notify_one();
            }
        }
    }

    async fn stands(&self, look: impl Fn(&Kept, i64) -> (Standing, bool)) -> Standing {
        let (is, known) = look(&self.kept.now(), (self.clock)());
        if known {
            return is;
        }
        if self.kept.refresh().await.is_err() {
            return Standing::Rests;
        }
        look(&self.kept.now(), (self.clock)()).0
    }
}

impl Watch {
    /// Takes what was kept, and goes on asking idp for what is new, as long as
    /// it lives: over the connection of [`Idp`], as soon as there is one. It
    /// does not wait for idp.
    ///
    /// The store is one text, as for the connection, but another one. Several
    /// processes of a program share it.
    ///
    /// # Errors
    ///
    /// A store that cannot be read.
    pub async fn with(
        idp: &Idp,
        program: impl Program,
        store: impl KeyStore,
        log: Log,
    ) -> Result<Watch, Wrong> {
        let program = Box::new(program);
        Watch::by(idp.ways(), log, program, store, CONFIRM, None).await
    }

    /// The same for a program whose settings somebody carried to it.
    ///
    /// # Errors
    ///
    /// Settings that cannot work, or a store that cannot be read.
    pub async fn start(
        settings: Settings,
        program: impl Program,
        store: impl KeyStore,
    ) -> Result<Watch, Wrong> {
        let program = Box::new(program);
        Watch::fixed(settings, program, store, CONFIRM, None).await
    }

    async fn fixed(
        settings: Settings,
        program: Box<dyn Says>,
        store: impl KeyStore,
        confirm: Duration,
        clock: Option<Clock>,
    ) -> Result<Watch, Wrong> {
        let Settings {
            issuer,
            address,
            client_id,
            client_secret,
            ca,
            log,
        } = settings;
        web::fits("issuer", &issuer)?;
        let issuer = issuer.trim_end_matches('/').to_owned();
        let ways = web::fixed(&address, client_id, client_secret, ca.as_deref(), issuer)?;
        Watch::by(ways, log, program, store, confirm, clock).await
    }

    async fn by(
        ways: Ways,
        log: Log,
        program: Box<dyn Says>,
        store: impl KeyStore,
        confirm: Duration,
        clock: Option<Clock>,
    ) -> Result<Watch, Wrong> {
        let clock = clock.unwrap_or_else(|| {
            let ways = ways.clone();
            Box::new(move || web::clock_on(&ways))
        });
        let inner = Arc::new(Inner {
            kept: Keeper::new(store, log).await.map_err(Wrong)?,
            program,
            confirm,
            clock,
            trouble: Mutex::default(),
            look: Notify::new(),
            asks: Notify::new(),
            changed: AtomicBool::new(false),
        });
        let asks = tokio::spawn(link::run(inner.clone(), ways.clone()));
        let clears = tokio::spawn(gone::run(inner.clone()));
        let looks = tokio::spawn({
            let (inner, ways) = (inner.clone(), ways.clone());
            async move { inner.look_around(ways).await }
        });
        Ok(Watch {
            inner,
            ways,
            tasks: [asks, looks, clears],
        })
    }

    /// The second leg of a sign-in: idp has told this program itself that
    /// `person` signed in on this trip. It waits up to five seconds for that.
    /// Then the session at idp counts, and the program can begin one of its own
    /// with [`Person::session`].
    ///
    /// Call it after [`Provider::finish`](crate::Provider::finish), also for a
    /// trip of [`Provider::prove`](crate::Provider::prove).
    ///
    /// # Errors
    ///
    /// Nobody is signed in: [`Kind::Unconfirmed`], or [`Kind::Unavailable`] if
    /// idp was not heard for a minute.
    pub async fn confirm(&self, trip: &Trip, person: &Person) -> Result<(), Refusal> {
        let callback = Callback {
            txn: trip.nonce.clone(),
            sid: person.session.clone(),
            sub: person.subject.clone(),
            acr: person.signed_in.strength.clone(),
            claims: Claims {
                name: person.name.clone(),
                username: person.username.clone(),
                email: person.email.clone(),
                email_verified: person.email.is_some(),
                language: person.language.clone(),
            },
        };
        let Inner { kept, clock, .. } = &*self.inner;
        let over = Instant::now() + self.inner.confirm;
        let mut last = false;
        loop {
            let mut bell = kept.bell();
            let says = kept.change(|s| s.confirm(&callback, clock())).await;
            match says.or_else(|e| refuse(Kind::Unavailable, e))? {
                (Verdict::Yes, _) => return Ok(()),
                (Verdict::Away, why) if last => return refuse(Kind::Unavailable, why),
                (Verdict::No, why) => return refuse(Kind::Unconfirmed, why),
                (_, why) if last => return refuse(Kind::Unconfirmed, why),
                _ => {}
            }
            self.inner.look.notify_one();
            let until = over.min(Instant::now() + LOOKS_FOR);
            let _ = tokio::time::timeout_at(until, bell.changed()).await;
            last = Instant::now() >= over;
            let looked = kept.refresh().await;
            looked.or_else(|e| refuse(Kind::Unavailable, e))?;
        }
    }

    /// How a session stands that began with [`confirm`](Watch::confirm), by the
    /// name of the one at idp. Ask it at each request.
    ///
    /// If this process does not know it, it looks into the store once: another
    /// one may have confirmed it a moment ago.
    pub async fn session(&self, sid: &str) -> Standing {
        self.inner.stands(|s, now| s.session(sid, now)).await
    }

    /// The same for what an account does without a session of idp's: API keys,
    /// agents, a session that began with the program's own password. `sub` is
    /// [`Person::subject`].
    ///
    /// One that the program knows and the watch does not rests until idp has
    /// said how it stands, which it is asked at once.
    pub async fn account(&self, sub: &str) -> Standing {
        let is = self.inner.stands(|s, now| s.account(sub, now)).await;
        let kept = &self.inner.kept;
        if is == Standing::Rests && !sub.is_empty() && !kept.now().accounts.contains_key(sub) {
            let _ = kept.change(|s| s.ask(sub)).await; // else the next time
            self.inner.asks.notify_one();
        }
        is
    }

    /// Waits until this session does not go on any more, and says how it stands
    /// then. For what stays open: a WebSocket, a stream of events.
    pub async fn session_ends(&self, sid: &str) -> Standing {
        loop {
            let mut bell = self.inner.kept.bell();
            let is = self.session(sid).await;
            if !is.goes() {
                return is;
            }
            let _ = bell.changed().await; // it rings as long as we live
        }
    }

    /// The same for an account.
    pub async fn account_ends(&self, sub: &str) -> Standing {
        loop {
            let mut bell = self.inner.kept.bell();
            let is = self.account(sub).await;
            if !is.goes() {
                return is;
            }
            let _ = bell.changed().await;
        }
    }

    /// Says that a session has ended here: somebody signed out in the program.
    /// idp ends its own with the next comparison, a day later at most, or soon
    /// after [`changed`](Watch::changed).
    ///
    /// # Errors
    ///
    /// The store cannot be written. Then the session still goes on.
    pub async fn forget(&self, sid: &str) -> Result<(), Wrong> {
        let now = (self.inner.clock)();
        let done = self.inner.kept.change(|s| s.end(sid, now)).await;
        done.map_err(Wrong)
    }

    /// Says that [`Program`] says something else than before: an account was
    /// connected or separated, or somebody administers something or no more. The
    /// watch compares within a second or two, once for all changes until then.
    pub fn changed(&self) {
        self.inner.changed.store(true, Ordering::Relaxed);
    }

    /// What idp said last about an account. None: nothing yet.
    #[must_use]
    pub fn claims(&self, sub: &str) -> Option<Claims> {
        self.inner.kept.now().accounts.get(sub)?.claims.clone()
    }

    /// Where the watch stands.
    #[must_use]
    pub fn state(&self) -> State {
        let kept = self.inner.kept.now();
        State {
            connected: self.ways.borrow().is_some(),
            fresh_at: Some(kept.fresh_at).filter(|at| *at != 0),
            number: kept.number,
            trouble: Some(self.inner.trouble().clone()).filter(|t| !t.is_empty()),
        }
    }
}
