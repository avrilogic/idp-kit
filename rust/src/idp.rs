//! A program that connects itself with idp, by one line
//! (`docu/pairing.md` in `jean/idp`).

use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rand::RngExt;
use reqwest::header;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::time::Instant;
use url::Url;

use crate::guard::StoreError;
use crate::key::OwnKey;
use crate::line::Line;
use crate::web::{self, Login, Way, clean, refused};
use crate::{Log, Provider, Secret, Wrong};

/// Bytes of an answer.
const MAX_ANSWER: usize = 64 << 10;
/// Between two tries: 1 s, 2 s, 4 s … 1 min.
const APART: Duration = Duration::from_secs(1);
const APART_AT_MOST: Duration = Duration::from_secs(60);
/// idp is not asked more often whether it still knows the program.
const LOOKS_APART: Duration = Duration::from_secs(10);
/// So long a program that waits for an administrator asks as often as idp wants,
/// and later once a minute.
const EAGER: Duration = Duration::from_secs(10 * 60);
/// How what is kept is written.
const FORMAT: u8 = 1;

/// One text in the program's own store. **It holds the program's private key:**
/// a program that can seal what it stores does so.
pub trait KeyStore: Send + Sync + 'static {
    /// The text that stands there; none: there is none yet.
    fn load(&self) -> impl Future<Output = Result<Option<String>, StoreError>> + Send;

    /// Puts `after` in place of `before`. False, and nothing is changed: another
    /// text stands there by now. Two copies of a program that start at the same
    /// moment get one key because of it, so look and write in one transaction.
    fn swap(
        &self,
        before: Option<&str>,
        after: &str,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;
}

/// What the program says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct About {
    /// The program's own address for the way back from signing in. It is also how
    /// a copy of the program notices that it is one.
    pub redirect: String,
    /// Where people may go after signing out.
    pub after_logout: Option<String>,
    /// Where it hears that somebody is signed out.
    pub backchannel_logout: Option<String>,
    /// What this installation is called; none: as the software.
    pub name: Option<String>,
    /// The software, as in the manifest.
    pub software: String,
    /// Its version.
    pub version: String,
    /// What it can do with idp's accounts.
    pub accounts: Vec<Accounts>,
}

/// What a program can do with idp's accounts. Whether it may is decided at idp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Accounts {
    /// Accounts that are there already can be connected.
    Link,
    /// idp can keep name and password.
    Keep,
    /// They can be changed in the program.
    ChangeHere,
}

/// Where the connection stands.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum State {
    /// There is no line. The program is on its own.
    Off,
    /// It tries, and goes on trying. The text says what hinders it, for an
    /// administrator.
    Connecting(Option<String>),
    /// It has no pairing key and waits for an administrator of idp. Show this to
    /// administrators of the program only.
    Asking {
        /// What the administrator has to type.
        code: String,
        /// Where: a page at idp.
        link: String,
    },
    /// Connected, under this name at idp.
    Connected(String),
    /// It does not work, and somebody has to do something.
    Trouble(Trouble),
}

/// Why there is no connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trouble {
    /// What a page can say.
    pub why: Why,
    /// For the log and for administrators: parts of it come from outside.
    pub reason: String,
}

/// What a page can say about a [`Trouble`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Why {
    /// The pairing key was used, is too old, was withdrawn, or there is none and
    /// programs may not ask.
    Refused,
    /// The program asked, and an administrator of idp said no. It asks again only
    /// if somebody pastes the line.
    Declined,
    /// The pairing key was made for another address.
    OtherHost,
    /// Somebody else answers in place of idp. Nothing was said to them.
    NotIdp,
    /// idp cannot take what the program says about itself.
    Settings,
    /// idp knows the program at another address: this one is a copy, or it has
    /// moved.
    Elsewhere,
    /// idp does not know the program any more.
    Unknown,
}

impl Why {
    /// As a word.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Why::Refused => "refused",
            Why::Declined => "declined",
            Why::OtherHost => "other_host",
            Why::NotIdp => "not_idp",
            Why::Settings => "settings",
            Why::Elsewhere => "elsewhere",
            Why::Unknown => "unknown",
        }
    }
}

/// The connection of this program with idp. The program makes a key of its own;
/// the pairing key in the line is needed once, and nobody ever carries a secret
/// that lasts.
///
/// ```no_run
/// # use idp_kit::KeyStore;
/// # async fn example(store: impl KeyStore, line: Option<String>) -> Result<(), Box<dyn std::error::Error>> {
/// use std::sync::Arc;
/// use idp_kit::{About, Idp, State, Wish};
///
/// let about = About {
///     redirect: "https://notes.example.org/auth/idp/callback".into(),
///     after_logout: Some("https://notes.example.org/".into()),
///     backchannel_logout: None,
///     name: None,
///     software: "field_notes".into(),
///     version: "1.4.0".into(),
///     accounts: vec![],
/// };
/// // The line from the environment, if there is one.
/// let log = Arc::new(|line: idp_kit::Line| eprintln!("{}", line.text));
/// let idp = Idp::open(line.as_deref(), about, store, log).await?;
///
/// // On a page, for each request: none while it is not connected.
/// if let Some(provider) = idp.provider() {
///     let (address, trip) = provider.begin(Wish::SignIn).await?;
/// }
///
/// // An administrator pasted a line.
/// if let State::Trouble(trouble) = idp.connect("https://id.example.org/#at=…").await? {
///     eprintln!("{}", trouble.reason);
/// }
/// # Ok(())
/// # }
/// ```
///
/// Without idp the program runs all the same. It stops trying when this is
/// dropped.
pub struct Idp {
    held: watch::Receiver<Held>,
    ways: watch::Receiver<Option<Arc<Way>>>,
    orders: mpsc::Sender<Order>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Idp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl fmt::Debug for Idp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Idp({:?})", self.state())
    }
}

#[derive(Clone)]
struct Held {
    state: State,
    provider: Option<Arc<Provider>>,
    connection: Option<Connection>,
}

/// One that stands: where idp is, and who the program is there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    /// idp's name, as it stands in all tokens.
    pub issuer: String,
    /// Where programs ask.
    pub address: String,
    /// What the program is called at idp.
    pub client_id: String,
    /// The private key that idp knows the program by: P-256 as PKCS #8, in
    /// base64url without padding.
    pub key: Secret,
    /// The certificate of idp's own CA, as PEM: one, or two while it is changed.
    /// None only with http, on this machine.
    pub ca: Option<String>,
}

impl Connection {
    fn kept(self, redirect: &str) -> Result<String, Wrong> {
        web::fits("issuer", &self.issuer)?;
        web::fits("address", &self.address)?;
        if self.client_id.is_empty() {
            return Err(Wrong("client id: missing".into()));
        }
        OwnKey::read(&self.key.0)?;
        let ca = self.ca.unwrap_or_default();
        let prints = certificates(ca.as_bytes()).into_iter();
        let line = Line {
            issuer: host(&self.issuer),
            at: host(&self.address),
            ca: prints.map(|(der, _)| Sha256::digest(der).into()).collect(),
            key: None,
        };
        // What cannot be a line is none.
        if Line::read(&line.write(false)).ok().as_ref() != Some(&line) {
            let why = "connection: with https it needs idp's internal address and one or two certificates of its CA, with http neither";
            return Err(Wrong(why.into()));
        }
        let kept = Kept {
            format: FORMAT,
            now: Some(Connected {
                line: line.write(false),
                used: None,
                key: self.key.0,
                client_id: self.client_id,
                ca,
                redirect: redirect.to_owned(),
            }),
            ..Kept::default()
        };
        serde_json::to_string(&kept).map_err(|e| Wrong(e.to_string()))
    }
}

/// The store of a program that keeps its connection itself.
struct InMemory(Mutex<String>);

impl KeyStore for InMemory {
    async fn load(&self) -> Result<Option<String>, StoreError> {
        let text = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(Some(text.clone()))
    }

    async fn swap(&self, before: Option<&str>, after: &str) -> Result<bool, StoreError> {
        let mut text = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let same = before == Some(text.as_str());
        if same {
            after.clone_into(&mut text);
        }
        Ok(same)
    }
}

type Order = (Line, oneshot::Sender<Result<State, Wrong>>);

impl Idp {
    /// Takes what was kept, or begins with the line. It does not wait for idp.
    ///
    /// What was kept counts, and the line does not matter any more, unless it
    /// brings a pairing key that this program has not used yet.
    ///
    /// A line without a pairing key asks: the program waits, with a code, until
    /// an administrator of idp says yes.
    ///
    /// # Errors
    ///
    /// A line or an address that cannot be used, or a store that cannot.
    pub async fn open(
        line: Option<&str>,
        about: About,
        store: impl KeyStore,
        log: Log,
    ) -> Result<Idp, Wrong> {
        usable(&about.redirect)?;
        let line = line.map(Line::read).transpose()?;
        let (held, held_here) = watch::channel(Held {
            state: State::Off,
            provider: None,
            connection: None,
        });
        let (ways, ways_here) = watch::channel(None);
        let mut worker = Worker {
            about,
            store,
            log,
            lost: Arc::new(Notify::new()),
            held,
            ways,
            text: None,
            kept: Kept::default(),
            look: false,
            looked: None,
            failed: 0,
            every: Duration::ZERO,
            code: String::new(),
            since: Instant::now(),
            said: String::new(),
        };
        let declined = worker.begin(line).await?;
        worker.show(declined)?;
        let (orders, inbox) = mpsc::channel(1);
        Ok(Idp {
            held: held_here,
            ways: ways_here,
            orders,
            task: tokio::spawn(worker.run(inbox)),
        })
    }

    /// [`open`](Idp::open) for a program that came to its connection in another
    /// way than by a line. Nothing is kept: the program does that itself.
    ///
    /// # Errors
    ///
    /// A part of it that cannot be used.
    pub async fn known(connection: Connection, about: About, log: Log) -> Result<Idp, Wrong> {
        let kept = connection.kept(&about.redirect)?;
        Idp::open(None, about, InMemory(Mutex::new(kept)), log).await
    }

    /// The connection of this moment, for a program that has to show it to a part
    /// of its own. None: it is not connected.
    #[must_use]
    pub fn connection(&self) -> Option<Connection> {
        self.held.borrow().connection.clone()
    }

    /// Where the connection stands.
    #[must_use]
    pub fn state(&self) -> State {
        self.held.borrow().state.clone()
    }

    /// What people sign in with. None while the program is not connected: ask
    /// again for each request.
    #[must_use]
    pub fn provider(&self) -> Option<Arc<Provider>> {
        self.held.borrow().provider.clone()
    }

    /// Proves to another program at the same idp who this one is, for the header
    /// `Authorization`:
    ///
    /// ```no_run
    /// # fn example(idp: &idp_kit::Idp) -> Result<(), idp_kit::Wrong> {
    /// let proof = idp.proof_for("field-notes")?;
    /// // request.header("Authorization", proof.reveal())
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// **Ask for a new one for each call,** also for one that is sent a second
    /// time: it is good for a minute, for that program, once. Send it over https
    /// only. What this program may do there is given at idp; idp is not asked now
    /// and may be away.
    ///
    /// `program` is what the other one is called at idp. It belongs into the
    /// settings, never take it from an answer: whoever may say it gets a proof that
    /// is good elsewhere.
    ///
    /// # Errors
    ///
    /// There is nothing to prove with: the program is not connected, or it has
    /// found out that it is a copy. Or that cannot be the name of a program.
    pub fn proof_for(&self, program: &str) -> Result<Secret, Wrong> {
        let letter = |b: u8| b.is_ascii_alphanumeric() || b"-._~".contains(&b);
        if program.is_empty() || !program.bytes().all(letter) {
            return Err(Wrong(format!(
                "program {:?}: this is no id",
                clean(program)
            )));
        }
        let way = self.ways.borrow().clone();
        let Some((way, Login::Key(key))) = way.as_ref().map(|way| (way, &way.login)) else {
            let why = match self.state() {
                State::Trouble(trouble) => trouble.reason,
                _ => "there is no key that idp knows".into(),
            };
            return Err(Wrong(format!("not connected with idp: {why}")));
        };
        let audience = format!("{}/programs/{program}", way.issuer);
        let signed = key.for_program(&way.id, &audience).map_err(Wrong)?;
        Ok(format!("Bearer {signed}").into())
    }

    /// Connects by a line that an administrator pasted, also anew, with a new
    /// key. An older connection goes on until the new one stands. Returns how the
    /// first try ended.
    ///
    /// **Let only an administrator do this, who has just typed the password
    /// again:** whoever names the idp decides who people are.
    ///
    /// # Errors
    ///
    /// A line that cannot be read, or a store that cannot be used.
    pub async fn connect(&self, line: &str) -> Result<State, Wrong> {
        let (answer, wait) = oneshot::channel();
        let gone = || Wrong("the connection with idp has ended".into());
        let order = (Line::read(line)?, answer);
        self.orders.send(order).await.map_err(|_| gone())?;
        wait.await.map_err(|_| gone())?
    }

    pub(crate) fn ways(&self) -> watch::Receiver<Option<Arc<Way>>> {
        self.ways.clone()
    }
}

/// Whether idp can send people back to this address: with https, or on this
/// machine. [`Idp::open`] refuses all others.
///
/// # Errors
///
/// It cannot.
pub fn usable(redirect: &str) -> Result<(), Wrong> {
    web::fits("redirect", redirect)
}

/// What stands in the store.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
struct Kept {
    format: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    now: Option<Connected>,
    /// A line that is being tried, with the key for it. Kept before anything is
    /// sent: an answer may get lost, and the pairing key works once.
    #[serde(skip_serializing_if = "Option::is_none")]
    next: Option<Begun>,
    /// The idp at which an administrator said no.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    declined: Option<String>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Begun {
    line: String,
    key: String,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Connected {
    /// Without the pairing key.
    line: String,
    /// Which one it was.
    #[serde(skip_serializing_if = "Option::is_none")]
    used: Option<String>,
    key: String,
    client_id: String,
    /// The certificates of idp's own CA that were recognised.
    ca: String,
    /// The program's own address that idp knows.
    redirect: String,
}

impl Begun {
    fn new(line: &Line) -> Result<Begun, Wrong> {
        Ok(Begun {
            line: line.write(true),
            key: OwnKey::new()?.text().to_owned(),
        })
    }
}

/// How idp answered.
enum Said {
    Yes {
        client_id: String,
        redirects: Vec<String>,
        ca: String,
    },
    No(Trouble),
    /// It may work the next time.
    Later(String),
    /// An administrator has to say yes; idp wants to be asked again after this.
    Waits(String, String, Duration),
}

fn no(why: Why, reason: impl Into<String>) -> Said {
    let reason = reason.into();
    Said::No(Trouble { why, reason })
}

/// Whoever got a no does not ask again by itself.
fn declined() -> Trouble {
    Trouble {
        why: Why::Declined,
        reason: "an administrator of idp said no".into(),
    }
}

/// How long a program that waits for an administrator waits until it asks again.
fn pace(every: Duration, waited: Duration) -> Duration {
    if !every.is_zero() && waited > EAGER {
        return every.max(APART_AT_MOST);
    }
    every
}

/// Reads for what an administrator has to be asked. The page of the program shows
/// it, so nothing else than a code and an address at idp gets there.
fn waits(line: &Line, body: &Value) -> Said {
    let text = |name: &str| body[name].as_str().unwrap_or_default().to_owned();
    let (code, link) = (text("code"), text("link"));
    let letter = |b: u8| b == b'-' || b.is_ascii_digit() || b.is_ascii_uppercase();
    let is_code = (1..=20).contains(&code.len()) && code.bytes().all(letter);
    if !is_code || !link.starts_with(&format!("{}/", line.issuer)) || clean(&link) != link {
        return Said::Later("idp says that it waits, but not for what".into());
    }
    let every = body["interval"].as_u64().unwrap_or(0).clamp(1, 60);
    Said::Waits(code, link, Duration::from_secs(every))
}

struct Worker<S> {
    about: About,
    store: S,
    log: Log,
    /// Rings when idp did not know the program.
    lost: Arc<Notify>,
    held: watch::Sender<Held>,
    ways: watch::Sender<Option<Arc<Way>>>,
    /// The store, as it was read or written last.
    text: Option<String>,
    kept: Kept,
    /// idp has to say what it knows about this program.
    look: bool,
    looked: Option<Instant>,
    failed: u32,
    /// How often idp wants to be asked by a program that waits, with this code
    /// since then.
    every: Duration,
    code: String,
    since: Instant,
    /// What was logged last.
    said: String,
}

impl<S: KeyStore> Worker<S> {
    fn say(&mut self, trouble: bool, text: String) {
        if self.said != text {
            self.said.clone_from(&text);
            (self.log)(crate::Line { trouble, text });
        }
    }

    async fn load(&mut self) -> Result<(), Wrong> {
        let wrong = |e: &dyn fmt::Display| Wrong(format!("the store: {}", clean(&e.to_string())));
        self.text = self.store.load().await.map_err(|e| wrong(&e))?;
        self.kept = match &self.text {
            None => Kept::default(),
            Some(text) => serde_json::from_str(text).map_err(|e| wrong(&e))?,
        };
        if self.kept.format > FORMAT {
            return Err(wrong(&"what stands there was written by a newer kit"));
        }
        Ok(())
    }

    /// False: somebody else was faster, and nothing is saved.
    async fn save(&mut self) -> Result<bool, Wrong> {
        self.kept.format = FORMAT;
        let after = serde_json::to_string(&self.kept).map_err(|e| Wrong(e.to_string()))?;
        if self.text.as_ref() == Some(&after) {
            return Ok(true);
        }
        let swapped = self.store.swap(self.text.as_deref(), &after).await;
        let swapped =
            swapped.map_err(|e| Wrong(format!("the store: {}", clean(&e.to_string()))))?;
        if swapped {
            self.text = Some(after);
        }
        Ok(swapped)
    }

    /// Changes what is kept, also if others do so at the same moment.
    async fn change(
        &mut self,
        change: impl Fn(&mut Kept) -> Result<(), Wrong>,
    ) -> Result<(), Wrong> {
        for _ in 0..5 {
            change(&mut self.kept)?;
            if self.save().await? {
                return Ok(());
            }
            self.load().await?;
        }
        Err(Wrong("the store: it is changed again and again".into()))
    }

    /// Returns what hinders the line, if it is not even tried.
    async fn begin(&mut self, line: Option<Line>) -> Result<Option<Trouble>, Wrong> {
        self.load().await?;
        let Some(line) = line else { return Ok(None) };
        let mut other = false;
        if let Some(now) = &self.kept.now {
            let known = Line::kept(&now.line)?;
            other = known.issuer != line.issuer && !brings_new_key(now, &line);
        }
        if other {
            self.say(
                true,
                "the line names another idp, without a new pairing key; the one that is connected goes on".into(),
            );
            return Ok(None);
        }
        let no = self.kept.declined.as_ref() == Some(&line.issuer);
        if no && self.kept.now.is_none() && line.key.is_none() {
            return Ok(Some(declined()));
        }
        self.change(|kept| {
            match (&mut kept.now, &mut kept.next) {
                (Some(now), _) if !brings_new_key(now, &line) => moved(now, &line)?,
                // The same key pair: maybe idp knows it already, and only the
                // answer got lost.
                (_, Some(next)) if next.line == line.write(true) => {}
                (_, next) => {
                    *next = Some(Begun::new(&line)?);
                    kept.declined = None;
                }
            }
            Ok(())
        })
        .await?;
        Ok(None)
    }

    /// Shows what is kept, as far as that can be said without idp.
    fn show(&mut self, trouble: Option<Trouble>) -> Result<(), Wrong> {
        let state = match (&self.kept.now, trouble) {
            (Some(now), None) if now.redirect == self.about.redirect && !now.ca_is_missing()? => {
                let before = self.ways.borrow().clone();
                let same = before.is_some_and(|way| {
                    way.id == now.client_id
                        && matches!(&way.login, Login::Key(key) if key.text() == now.key)
                });
                // Another way only if it is one: a provider remembers things.
                if !same {
                    let line = Line::kept(&now.line)?;
                    let own = !now.ca.is_empty();
                    let way = Arc::new(Way {
                        public: false,
                        http: trusting(&now.ca)?,
                        ca: own.then(|| web::authority(&now.ca)).transpose()?,
                        at: line.at,
                        id: now.client_id.clone(),
                        login: Login::Key(Arc::new(OwnKey::read(&now.key)?)),
                        issuer: line.issuer.clone(),
                        lost: Some(self.lost.clone()),
                    });
                    let redirect = self.about.redirect.clone();
                    let provider = Provider::over(way.clone(), line.issuer, redirect);
                    self.held.send_replace(Held {
                        state: State::Connected(now.client_id.clone()),
                        provider: Some(Arc::new(provider)),
                        connection: Some(Connection {
                            issuer: way.issuer.clone(),
                            address: way.at.clone(),
                            client_id: now.client_id.clone(),
                            key: now.key.as_str().into(),
                            ca: Some(now.ca.clone()).filter(|ca| !ca.is_empty()),
                        }),
                    });
                    self.ways.send_replace(Some(way));
                }
                return Ok(());
            }
            (_, Some(trouble)) => State::Trouble(trouble),
            (Some(_), None) => {
                self.look = true;
                State::Connecting(None)
            }
            (None, None) if self.kept.next.is_some() => State::Connecting(None),
            (None, None) => State::Off,
        };
        self.ways.send_replace(None);
        self.held.send_replace(Held {
            state,
            provider: None,
            connection: None,
        });
        Ok(())
    }

    /// What hinders it, while it goes on trying.
    fn hindered(&mut self, why: String) -> State {
        self.failed = self.failed.saturating_add(1);
        self.say(true, format!("not connected with idp yet: {why}"));
        let state = State::Connecting(Some(why));
        // An older connection goes on.
        if self.ways.borrow().is_none() {
            self.held.send_modify(|held| held.state = state.clone());
        }
        state
    }

    async fn run(mut self, mut orders: mpsc::Receiver<Order>) {
        loop {
            let due = self.look || self.kept.next.is_some();
            let wait = self.pause();
            let lost = self.lost.clone();
            tokio::select! {
                order = orders.recv() => {
                    let Some((line, answer)) = order else { return };
                    let done = self.paste(line).await;
                    // Nobody may wait for it any more.
                    let _ = answer.send(done);
                }
                () = lost.notified(), if !self.look => self.look = true,
                () = tokio::time::sleep(wait), if due => {
                    if let Err(e) = self.step().await {
                        self.hindered(e.to_string());
                    }
                }
            }
        }
    }

    /// Only half of it by chance: many programs would come back at the same
    /// moment.
    fn pause(&self) -> Duration {
        let mut wait = Duration::ZERO;
        if self.failed > 0 {
            let most = APART * 2u32.saturating_pow(self.failed.min(7) - 1);
            wait = most
                .min(APART_AT_MOST)
                .mul_f64(rand::rng().random_range(0.5..1.0));
        } else if self.kept.next.is_some() {
            wait = pace(self.every, self.since.elapsed());
        }
        if let Some(at) = self.looked.filter(|_| self.kept.next.is_none()) {
            wait = wait.max(LOOKS_APART.saturating_sub(at.elapsed()));
        }
        wait
    }

    async fn step(&mut self) -> Result<State, Wrong> {
        match self.kept.next.clone() {
            Some(next) => self.pair(next).await,
            None => self.look().await,
        }
    }

    async fn paste(&mut self, line: Line) -> Result<State, Wrong> {
        self.load().await?;
        let connected = self.ways.borrow().is_some();
        let same = match &self.kept.now {
            Some(now) if !brings_new_key(now, &line) => {
                let known = Line::kept(&now.line)?;
                let elsewhere = (&known.at, &known.ca) != (&line.at, &line.ca);
                known.issuer == line.issuer && (connected || elsewhere)
            }
            _ => false,
        };
        if same {
            self.change(|kept| match &mut kept.now {
                Some(now) => moved(now, &line),
                None => Ok(()),
            })
            .await?;
            self.show(None)?;
            return match self.look {
                true => self.look().await,
                false => Ok(self.held.borrow().state.clone()),
            };
        }
        // The same line once more: the key, and with it the code, stay.
        let there = self.kept.next.clone();
        let next = match there.filter(|next| next.line == line.write(true)) {
            Some(next) => next,
            None => Begun::new(&line)?,
        };
        self.change(|kept| {
            (kept.next, kept.declined) = (Some(next.clone()), None);
            Ok(())
        })
        .await?;
        (self.failed, self.said) = (0, String::new());
        self.pair(next).await
    }

    /// Tries a line.
    async fn pair(&mut self, next: Begun) -> Result<State, Wrong> {
        let line = Line::kept(&next.line)?;
        let key = OwnKey::read(&next.key)?;
        let said = self.knock(&line, &key, line.key.as_ref(), None).await;
        self.every = Duration::ZERO;
        match said {
            Said::Later(why) => Ok(self.hindered(why)),
            Said::Waits(code, link, every) => {
                if self.code != code {
                    (self.code, self.since) = (code.clone(), Instant::now());
                }
                (self.failed, self.every) = (0, every);
                self.say(
                    false,
                    format!(
                        "asks {} to be connected; an administrator there needs the code {code}: {link}",
                        line.issuer
                    ),
                );
                let state = State::Asking { code, link };
                // An older connection goes on.
                if self.ways.borrow().is_none() {
                    self.held.send_modify(|held| held.state = state.clone());
                }
                Ok(state)
            }
            Said::No(trouble) => {
                self.change(|kept| {
                    kept.next.take_if(|there| *there == next);
                    if trouble.why == Why::Declined {
                        kept.declined = Some(line.issuer.clone());
                    }
                    Ok(())
                })
                .await?;
                self.say(true, format!("not connected with idp: {}", trouble.reason));
                self.failed = 0;
                // An older connection goes on.
                self.show(self.kept.now.is_none().then(|| trouble.clone()))?;
                Ok(State::Trouble(trouble))
            }
            Said::Yes { client_id, ca, .. } => {
                let now = Connected {
                    line: line.write(false),
                    used: line.mark(),
                    key: next.key.clone(),
                    client_id: client_id.clone(),
                    ca,
                    redirect: self.about.redirect.clone(),
                };
                self.change(|kept| {
                    kept.next.take_if(|there| *there == next);
                    kept.now = Some(now.clone());
                    Ok(())
                })
                .await?;
                (self.failed, self.look) = (0, false);
                self.show(None)?;
                self.say(
                    false,
                    format!("connected with {} as {client_id}", line.issuer),
                );
                Ok(self.held.borrow().state.clone())
            }
        }
    }

    /// Asks idp what it knows about this program.
    async fn look(&mut self) -> Result<State, Wrong> {
        self.looked = Some(Instant::now());
        let before = self.text.clone();
        self.load().await?;
        let changed = before != self.text;
        let Some(now) = self.kept.now.clone().filter(|_| !changed) else {
            // Another copy of the program has connected anew.
            self.look = false;
            self.show(None)?;
            return Ok(self.held.borrow().state.clone());
        };
        let line = Line::kept(&now.line)?;
        let key = OwnKey::read(&now.key)?;
        match self.knock(&line, &key, None, Some(&now.client_id)).await {
            Said::Later(why) => return Ok(self.hindered(why)),
            // Not for a program that says who it is.
            Said::Waits(..) => return Ok(self.hindered("idp takes it for a new one".into())),
            Said::No(t) if t.why == Why::Refused => {
                let why = Why::Unknown;
                let reason = "idp does not know this program any more; it has to be connected anew";
                self.trouble(why, reason.into())?;
            }
            // That says nothing about whether idp knows the program.
            Said::No(t) if t.why == Why::Settings => return Ok(self.hindered(t.reason)),
            Said::No(t) => self.trouble(t.why, t.reason)?,
            Said::Yes { redirects, ca, .. } if redirects.contains(&self.about.redirect) => {
                let redirect = self.about.redirect.clone();
                self.change(|kept| {
                    if let Some(there) = kept.now.as_mut().filter(|there| there.key == now.key) {
                        (there.redirect, there.ca) = (redirect.clone(), ca.clone());
                    }
                    Ok(())
                })
                .await?;
                self.show(None)?;
                self.said.clear();
            }
            Said::Yes { redirects, .. } => {
                let known = redirects.first().map(String::as_str).unwrap_or_default();
                let reason = format!(
                    "idp knows this program at {}, not at {}: this one is a copy, or it has moved",
                    host(known),
                    host(&self.about.redirect)
                );
                self.trouble(Why::Elsewhere, reason)?;
            }
        }
        (self.failed, self.look) = (0, false);
        Ok(self.held.borrow().state.clone())
    }

    fn trouble(&mut self, why: Why, reason: String) -> Result<(), Wrong> {
        self.say(true, format!("not connected with idp: {reason}"));
        self.show(Some(Trouble { why, reason }))
    }

    /// Registers the program, or asks what is registered. Whoever answers has to
    /// be recognised before anything is said.
    async fn knock(
        &self,
        line: &Line,
        key: &OwnKey,
        pairing: Option<&Secret>,
        known: Option<&str>,
    ) -> Said {
        let ca = match recognised(line).await {
            Ok(ca) => ca,
            Err(said) => return said,
        };
        let http = match trusting(&ca) {
            Ok(http) => http,
            Err(e) => return Said::Later(e.to_string()),
        };
        let address = format!("{}/oauth/register", line.at);
        let proof = match key.proof(&address) {
            Ok(proof) => proof,
            Err(e) => return Said::Later(e),
        };
        let mut request = http
            .post(address)
            .header("DPoP", proof)
            .header(header::CONTENT_TYPE, "application/json")
            .body(self.words(key, known).to_string());
        if let Some(pairing) = pairing {
            request = request.bearer_auth(&pairing.0);
        }
        let answer = match web::call(request, MAX_ANSWER).await {
            Ok(answer) => answer,
            Err(e) => return Said::Later(e),
        };
        let body: Value = serde_json::from_slice(&answer.body).unwrap_or_default();
        match answer.status.as_u16() {
            201 => {
                let all = body["redirect_uris"].as_array();
                let all = all.map(Vec::as_slice).unwrap_or_default().iter();
                let redirects = all.filter_map(|a| a.as_str().map(str::to_owned));
                match body["client_id"].as_str().filter(|id| !id.is_empty()) {
                    None => Said::Later("idp does not say what this program is called".into()),
                    Some(id) => Said::Yes {
                        client_id: id.to_owned(),
                        redirects: redirects.collect(),
                        ca,
                    },
                }
            }
            202 => waits(line, &body),
            // The pairing key is still open: nothing is lost by trying again.
            400 if body["error"] == "invalid_dpop_proof" => Said::Later(format!(
                "{}; is the clock of this machine right?",
                refused(&answer)
            )),
            400 => no(
                Why::Settings,
                format!("what this program says about itself: {}", refused(&answer)),
            ),
            403 if body["error"] == "other_host" => no(
                Why::OtherHost,
                format!(
                    "the pairing key was made for another address than {}",
                    host(&self.about.redirect)
                ),
            ),
            403 if body["error"] == "access_denied" && pairing.is_none() => Said::No(declined()),
            401 | 403 if pairing.is_none() => {
                no(Why::Refused, "idp takes no program without a pairing key")
            }
            401 | 403 => no(
                Why::Refused,
                "the pairing key was used before, is too old, or was withdrawn",
            ),
            _ => Said::Later(refused(&answer)),
        }
    }

    /// What the program says about itself (RFC 7591).
    fn words(&self, key: &OwnKey, known: Option<&str>) -> Value {
        let about = &self.about;
        let mut words = json!({
            "redirect_uris": [about.redirect],
            "token_endpoint_auth_method": "private_key_jwt",
            "software_id": about.software,
            "software_version": about.version,
            "jwks": { "keys": [key.public()] },
            "idp_accounts": about.accounts,
        });
        if let Some(name) = &about.name {
            words["client_name"] = json!(name);
        }
        if let Some(address) = &about.after_logout {
            words["post_logout_redirect_uris"] = json!([address]);
        }
        if let Some(address) = &about.backchannel_logout {
            words["backchannel_logout_uri"] = json!(address);
        }
        if let Some(id) = known {
            words["client_id"] = json!(id);
        }
        words
    }
}

impl Connected {
    fn ca_is_missing(&self) -> Result<bool, Wrong> {
        Ok(self.ca.is_empty() && !Line::kept(&self.line)?.ca.is_empty())
    }
}

/// Somebody made a new pairing key for this program, and it did not use it yet.
fn brings_new_key(now: &Connected, line: &Line) -> bool {
    line.mark().is_some_and(|mark| now.used != Some(mark))
}

/// The same idp at another internal address or with another CA.
fn moved(now: &mut Connected, line: &Line) -> Result<(), Wrong> {
    let known = Line::kept(&now.line)?;
    if (&known.at, &known.ca) != (&line.at, &line.ca) {
        (now.line, now.ca) = (line.write(false), String::new());
    }
    Ok(())
}

/// The part of an address that says whose it is.
pub(crate) fn host(address: &str) -> String {
    let url = Url::parse(address);
    url.map_or_else(|_| clean(address), |u| u.origin().ascii_serialization())
}

/// A connection that believes this CA alone. Without one it is on this machine.
fn trusting(ca: &str) -> Result<reqwest::Client, Wrong> {
    if ca.is_empty() {
        return web::client(|client| client);
    }
    let all = web::authority(ca)?;
    web::client(|client| client.tls_certs_only(all))
}

/// The certificates of idp's own CA, if they are those of the line. This is the
/// one request that does not check who answers; it says nothing about the
/// program, and brings back nothing else.
async fn recognised(line: &Line) -> Result<String, Said> {
    if line.ca.is_empty() {
        return Ok(String::new());
    }
    let later = |e: String| Said::Later(e);
    let blind = web::client(|client| client.tls_danger_accept_invalid_certs(true));
    let blind = blind.map_err(|e| later(e.to_string()))?;
    let answer = web::call(blind.get(format!("{}/ca", line.at)), MAX_ANSWER).await;
    let answer = answer.map_err(later)?;
    if !answer.status.is_success() {
        let status = answer.status.as_u16();
        return Err(later(format!("{}/ca says {status}", line.at)));
    }
    let ours: String = certificates(&answer.body)
        .into_iter()
        .filter(|(der, _)| line.ca.contains(&Sha256::digest(der).into()))
        .map(|(_, pem)| pem)
        .collect();
    if ours.is_empty() {
        let reason = format!(
            "whoever answers at {} is not the idp of this line: its CA is another one",
            line.at
        );
        return Err(no(Why::NotIdp, reason));
    }
    Ok(ours)
}

/// Every certificate in a PEM text, with its own piece of it.
fn certificates(pem: &[u8]) -> Vec<(Vec<u8>, String)> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let text = String::from_utf8_lossy(pem);
    let pieces = text.split(BEGIN).skip(1);
    let bodies = pieces.filter_map(|piece| piece.split_once(END));
    let read = |(body, _): (&str, &str)| {
        let letters: String = body.split_whitespace().collect();
        let der = STANDARD.decode(letters).ok()?;
        Some((der, format!("{BEGIN}\n{}\n{END}\n", body.trim())))
    };
    bodies.filter_map(read).collect()
}

#[cfg(test)]
mod tests {
    use super::{Duration, pace};

    #[test]
    fn asks_less_often_after_a_while() {
        let (five, minute) = (Duration::from_secs(5), Duration::from_secs(60));
        assert_eq!(pace(Duration::ZERO, 60 * minute), Duration::ZERO);
        assert_eq!(pace(five, Duration::ZERO), five);
        assert_eq!(pace(five, 10 * minute), five);
        assert_eq!(pace(five, 11 * minute), minute);
    }
}
