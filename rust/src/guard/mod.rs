//! Says whether somebody may do something: by the roles that idp gave them, by
//! those of the program's own database, or by the one while it looks at the
//! other.
//!
//! ```no_run
//! # use idp_kit::guard::Store;
//! # async fn example(store: impl Store, sub: Option<String>) -> Result<(), Box<dyn std::error::Error>> {
//! use std::sync::Arc;
//! use idp_kit::guard::{Account, Guard, Now, Settings};
//!
//! let settings = Settings {
//!     address: "https://idp.internal:8861".into(),
//!     client_id: "field-notes".into(),
//!     client_secret: "from a file".into(),
//!     ca: None,
//!     mode: "compare".parse()?,
//!     log: Arc::new(|line| eprintln!("{}", line.text)),
//! };
//! // As JSON, built into the program: include_str!("manifest.json").
//! let manifest = "{…}";
//! let guard = Guard::start(manifest, settings, store).await?;
//!
//! let account = Account {
//!     id: "7",
//!     sub: sub.as_deref(),
//!     roles: &["editor"],
//!     ..Account::default()
//! };
//! let answer = guard.check(&account, "page.edit", &[], &Now::default());
//! if let Some(refusal) = answer.for_person() {
//!     eprintln!("{}", answer.for_log()); // person, action, reason, version
//!     println!("{refusal}"); // This needs “Write pages”. Ada can help.
//! }
//! # Ok(())
//! # }
//! ```
//!
//! It never waits for idp when it is asked; only [`Guard::machine`] and
//! [`Guard::caller`] do, for a key or a program that is not known here. Every
//! error is a no.

mod link;
mod machine;
mod manifest;
mod program;
mod resource;
pub(crate) mod token;

use std::collections::{BTreeSet, HashSet};
use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use serde::Serialize;
use tokio::sync::{Notify, watch};

pub use crate::rights::{Answer, Key, Needed, Now, Reason, Thing};
pub use crate::{Line, Log};
pub use link::{Store, StoreError};
pub use machine::{KeyRefused, Machine};
pub use manifest::{Manifest, Role};
pub use program::{Caller, Program};
pub use resource::{Resource, challenge};

use crate::rights::{At, Bundle, By, Grant, Level, Programs, Rights, Who};
use crate::web::{self, clean, clock};
use crate::{Idp, Secret, Wrong};

/// Who decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// The roles of the program's own database. idp is neither told nor asked.
    Own,
    /// They too, and the log names every answer that idp would give differently.
    Compare,
    /// idp's roles for accounts that are connected with it, the program's own
    /// for the others.
    Idp,
}

impl FromStr for Mode {
    type Err = Wrong;

    fn from_str(s: &str) -> Result<Mode, Wrong> {
        match s {
            "own" => Ok(Mode::Own),
            "compare" => Ok(Mode::Compare),
            "idp" => Ok(Mode::Idp),
            _ => Err(Wrong(format!("rights {s:?}: own, compare or idp"))),
        }
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Mode::Own => "own",
            Mode::Compare => "compare",
            Mode::Idp => "idp",
        })
    }
}

/// How the program reaches idp, and who decides.
#[derive(Clone)]
pub struct Settings {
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
    /// Who decides.
    pub mode: Mode,
    /// Where lines for the log go.
    pub log: Log,
}

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Settings {
            address, client_id, ..
        } = self;
        write!(f, "Settings({client_id} at {address}, {})", self.mode)
    }
}

/// Who asks, as the program knows them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Account<'a> {
    /// The account in the program, for the log.
    pub id: &'a str,
    /// The person at idp, if the account is connected with one.
    pub sub: Option<&'a str>,
    /// Its roles in the program's own database, by their names in the manifest.
    /// Others give nothing.
    pub roles: &'a [&'a str],
    /// Actions that it has there besides: from roles that people made in the
    /// program itself.
    pub also: &'a [&'a str],
    /// Who asks in their place by a key of idp: [`Guard::machine`]. Then `sub` is
    /// whose key it is, whatever is said here, and `chosen` counts for nothing.
    pub machine: Option<&'a Machine>,
    /// It asks by a key of the program's own.
    pub key: Option<Key<'a>>,
    /// The role that they chose to use alone, out of [`Guard::roles`]. Keep it
    /// with the session and leave it out for keys. It only takes away.
    pub chosen: Option<&'a str>,
}

/// Where the rights of idp stand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standing {
    /// Who decides.
    pub mode: Mode,
    /// Which rights of idp are here. None: none yet.
    pub at: Option<At>,
    /// So many seconds ago idp said that they are still these.
    pub heard: Option<i64>,
    /// Why idp cannot be asked at the moment.
    pub trouble: Option<String>,
}

/// Knows what everybody may do. It stops asking idp when it is dropped.
pub struct Guard {
    inner: Arc<Inner>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl fmt::Debug for Guard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Guard({:?})", self.standing())
    }
}

struct Inner {
    manifest: Manifest,
    mode: Mode,
    log: Log,
    held: RwLock<Held>,
    /// What was logged today already.
    logged: Mutex<(i64, HashSet<(String, String)>)>,
    /// Somebody is not in the copy: maybe there is a newer one.
    look: Notify,
    /// The program has said where somebody is. idp shows it to whoever writes a
    /// rule about networks.
    knows_where: AtomicBool,
    /// None without idp.
    ways: Option<web::Ways>,
    rounds: watch::Sender<machine::Rounds>,
    /// The keys and programs that idp has not been told about yet.
    used: Mutex<machine::Used>,
    /// Other programs may come for themselves.
    takes_programs: AtomicBool,
    /// What they brought already.
    seen: Mutex<program::Seen>,
}

#[derive(Default)]
struct Held {
    bundle: Option<Arc<Bundle>>,
    /// They came with it.
    programs: Arc<Programs>,
    /// When idp said that this still holds, by the clock on the wall: it has to
    /// be right after a restart, too.
    heard: i64,
    trouble: Option<String>,
}

/// Two looks at the same clock. A little back is the clock being set right.
const CLOCK: i64 = 60;

impl Guard {
    /// Without idp: the roles of the program's own database decide.
    ///
    /// # Errors
    ///
    /// A manifest that cannot be decided by.
    pub fn own(manifest: &str, log: Log) -> Result<Guard, Wrong> {
        let inner = Inner::new(manifest, Mode::Own, log)?;
        Ok(Guard {
            inner: Arc::new(inner),
            task: None,
        })
    }

    /// Takes what was kept, sends the manifest and goes on asking idp for what
    /// is new, as long as it lives. It does not wait for idp. With
    /// [`Mode::Own`] idp is left alone.
    ///
    /// # Errors
    ///
    /// Settings or a manifest that cannot work, or a store that cannot be read:
    /// without it nobody knows which rights would be old ones.
    pub async fn start(
        manifest: &str,
        settings: Settings,
        store: impl Store,
    ) -> Result<Guard, Wrong> {
        let inner = Inner::new(manifest, settings.mode, settings.log.clone())?;
        let Settings {
            address,
            client_id,
            client_secret,
            ca,
            ..
        } = settings;
        // The guard does not ask who idp is.
        let issuer = String::new();
        let ways = web::fixed(&address, client_id, client_secret, ca.as_deref(), issuer)?;
        Guard::by(inner, ways, store).await
    }

    /// The same for a program that is connected by [`Idp`], or will be: until
    /// then everybody is an account of its own, and those of idp may nothing.
    ///
    /// # Errors
    ///
    /// As with [`Guard::start`].
    pub async fn with(
        idp: &Idp,
        manifest: &str,
        mode: Mode,
        log: Log,
        store: impl Store,
    ) -> Result<Guard, Wrong> {
        Guard::by(Inner::new(manifest, mode, log)?, idp.ways(), store).await
    }

    async fn by(mut inner: Inner, ways: web::Ways, store: impl Store) -> Result<Guard, Wrong> {
        inner.ways = Some(ways.clone());
        let inner = Arc::new(inner);
        let task = match inner.mode {
            Mode::Own => None,
            Mode::Compare | Mode::Idp => {
                let link = link::Link::new(inner.clone(), ways, store).await?;
                Some(tokio::spawn(link.run()))
            }
        };
        Ok(Guard { inner, task })
    }

    /// May this account do this, to this thing, now?
    ///
    /// `thing` is what it is done to, and then what that lies in, nearest first;
    /// empty: the whole program. Of `now`, the guard fills in `time` and `heard`
    /// itself; the rest is [`SignedIn::now`](crate::SignedIn::now).
    ///
    /// `from` is the address of the person, not of a proxy in between. A program
    /// that is not sure leaves it out: then no network is met, and nobody gets
    /// more by it.
    pub fn check(&self, who: &Account<'_>, action: &str, thing: &[Thing], now: &Now) -> Decision {
        let now = self.inner.circumstances(now);
        let (mut who, actions) = (*who, who.machine.map(|m| &*m.actions));
        let actions = actions.unwrap_or_default().iter();
        let actions: Vec<&str> = actions.map(String::as_str).collect();
        if let Some(machine) = who.machine {
            (who.sub, who.chosen) = (Some(machine.sub.as_str()), None);
            who.key = Some(Key::Only(&actions));
        }
        let ask = Ask {
            who: &who,
            action,
            thing,
            now,
        };
        let decision = match (self.inner.mode, who.sub) {
            (Mode::Own, _) | (_, None) => self.inner.own(&ask),
            (Mode::Idp, Some(sub)) => self.inner.idp(&ask, sub),
            (Mode::Compare, Some(sub)) => {
                let own = self.inner.own(&ask);
                self.inner.compare(&own, &self.inner.idp(&ask, sub));
                own
            }
        };
        self.inner.say_mistakes(decision)
    }

    /// Of which roles this account can choose one to use alone, the widest first:
    /// its own, and those that lie in one of them. None: there is nothing to
    /// switch, because it has one role and no more.
    ///
    /// Roles that an administrator made at idp are not among them: idp does not
    /// tell their names. As long as nothing is chosen they count like all others.
    /// And a machine has nothing to choose.
    #[must_use]
    pub fn roles(&self, who: &Account<'_>) -> Vec<Role> {
        if who.machine.is_some() {
            return vec![];
        }
        let bundle = self.bundle();
        let (names, besides) = match (self.inner.mode, who.sub) {
            (Mode::Idp, Some(sub)) => match &bundle {
                Some(bundle) => (bundle.rights.choices(sub, self.inner.clock()), false),
                None => (vec![], false),
            },
            _ => {
                let all = self.manifest().rights();
                let given = who.roles.iter().filter_map(|role| all.roles.get(*role));
                let mut also = who.also.iter().filter(|a| all.actions.contains_key(**a));
                let besides = also.any(|a| !given.clone().any(|role| role.contains(*a)));
                (all.choices_of(who.roles), besides)
            }
        };
        if names.len() < 2 && !besides {
            return vec![];
        }
        let known = names.iter().filter_map(|name| self.manifest().role(name));
        known.cloned().collect()
    }

    /// The rights that idp gave, for its other questions: who may do something,
    /// and to which things. They may be old: [`Standing::heard`].
    #[must_use]
    pub fn bundle(&self) -> Option<Arc<Bundle>> {
        self.inner.held().bundle.clone()
    }

    /// Where the rights of idp stand, for a page about the program's health.
    #[must_use]
    pub fn standing(&self) -> Standing {
        let held = self.inner.held();
        Standing {
            mode: self.inner.mode,
            at: held.bundle.as_ref().map(|b| b.at),
            heard: (held.bundle.as_ref()).map(|_| age(held.heard, self.inner.clock())),
            trouble: held.trouble.clone(),
        }
    }

    /// The program's manifest.
    #[must_use]
    pub fn manifest(&self) -> &Manifest {
        &self.inner.manifest
    }
}

fn age(heard: i64, now: i64) -> i64 {
    let age = now.saturating_sub(heard);
    if (-CLOCK..0).contains(&age) { 0 } else { age }
}

struct Ask<'a> {
    who: &'a Account<'a>,
    action: &'a str,
    thing: &'a [Thing],
    now: Now,
}

impl Inner {
    fn new(manifest: &str, mode: Mode, log: Log) -> Result<Inner, Wrong> {
        Ok(Inner {
            manifest: Manifest::read(manifest)?,
            mode,
            log,
            held: RwLock::default(),
            logged: Mutex::default(),
            look: Notify::new(),
            knows_where: AtomicBool::new(false),
            ways: None,
            rounds: watch::Sender::default(),
            used: Mutex::default(),
            takes_programs: AtomicBool::new(false),
            seen: Mutex::default(),
        })
    }

    /// What the program says about it, as of now.
    fn circumstances(&self, now: &Now) -> Now {
        if now.from.is_some() {
            self.knows_where.store(true, Ordering::Relaxed);
        }
        Now {
            time: self.clock(),
            heard: 0,
            ..*now
        }
    }

    fn say_mistakes(&self, decision: Decision) -> Decision {
        if let Answer::No(Reason::Unknown | Reason::Mistake) = decision.answer {
            let text = decision.for_log();
            let text = format!("asked for what the manifest does not say: {text}");
            self.once_a_day("", &decision.action, text);
        }
        decision
    }

    fn clock(&self) -> i64 {
        self.ways.as_ref().map_or_else(clock, web::clock_on)
    }

    fn held(&self) -> std::sync::RwLockReadGuard<'_, Held> {
        self.held.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, change: impl FnOnce(&mut Held)) {
        change(&mut self.held.write().unwrap_or_else(PoisonError::into_inner));
    }

    fn say(&self, trouble: bool, text: String) {
        (self.log)(Line { trouble, text });
    }

    fn once_a_day(&self, person: &str, action: &str, text: String) {
        let today = self.clock() / (24 * 60 * 60);
        let new = {
            let logged = self.logged.lock();
            let mut logged = logged.unwrap_or_else(PoisonError::into_inner);
            if logged.0 != today {
                *logged = (today, HashSet::new());
            }
            logged.1.insert((person.to_owned(), action.to_owned()))
        };
        if new {
            self.say(true, text);
        }
    }

    /// By the roles of the program's own database.
    fn own(&self, ask: &Ask<'_>) -> Decision {
        let (all, who) = (self.manifest.rights(), ask.who);
        let contains = |role: &str| all.roles.get(role).is_some_and(|r| r.contains(ask.action));
        // Only what this question is about.
        let mut rights = Rights {
            things: all.things.clone(),
            ..Rights::default()
        };
        let action = all.actions.get(ask.action);
        rights.actions = action
            .map(|a| (ask.action.to_owned(), a.clone()))
            .into_iter()
            .collect();
        let only = BTreeSet::from([ask.action.to_owned()]);
        // Whether one role lies in another depends on all that is in them.
        let content = |role: &str| match who.chosen {
            Some(_) => all.roles.get(role).cloned().unwrap_or_default(),
            None => only.clone(),
        };
        if let Some(chosen) = who.chosen {
            rights.roles.insert(chosen.to_owned(), content(chosen));
        }
        let mut given = vec![];
        for role in who.roles.iter().filter(|r| contains(r)) {
            given.push(Grant::new(*role, *role));
            rights.roles.insert((*role).to_owned(), content(role));
        }
        if who.also.contains(&ask.action) {
            given.push(Grant::new("also", "also:"));
            rights.roles.insert("also:".to_owned(), only.clone());
        }
        for role in all.everyone.iter().filter(|r| contains(r)) {
            rights.everyone.insert(role.clone());
            rights.roles.insert(role.clone(), content(role));
        }
        rights.people.insert(String::new(), given);
        let one = Who {
            sub: "",
            key: who.key,
            chosen: who.chosen,
        };
        let answer = rights.check(&one, ask.action, ask.thing, &ask.now);
        self.decision(ask, answer, None)
    }

    /// By the roles that idp gave.
    fn idp(&self, ask: &Ask<'_>, sub: &str) -> Decision {
        let (bundle, heard) = {
            let held = self.held();
            (held.bundle.clone(), held.heard)
        };
        let Some(bundle) = bundle else {
            return self.decision(ask, Answer::No(Reason::Away), None);
        };
        let who = Who {
            sub,
            key: ask.who.key,
            chosen: ask.who.chosen,
        };
        let now = Now {
            heard: age(heard, ask.now.time),
            ..ask.now
        };
        let answer = bundle.rights.check(&who, ask.action, ask.thing, &now);
        if answer == Answer::No(Reason::NotLetIn) {
            self.look.notify_one();
        }
        self.decision(ask, answer, Some(&bundle))
    }

    fn decision(&self, ask: &Ask<'_>, answer: Answer, bundle: Option<&Bundle>) -> Decision {
        let thing = ask.thing.iter();
        let thing = thing.map(|t| format!("{}:{}", t.kind, t.id));
        Decision {
            answer,
            person: ask.who.id.to_owned(),
            by: match (ask.who.machine, ask.who.key) {
                (Some(machine), _) => Some(format!("{}:{}", machine.kind(), machine.id)),
                (None, key) => key.map(|_| "key".into()),
            },
            machine: ask.who.machine.is_some(),
            program: false,
            scope: match self.manifest.rights().actions.get(ask.action) {
                Some(action) if action.level == Level::Read => Some("read"),
                Some(action) if action.level == Level::Change => Some("change"),
                _ => None,
            },
            chosen: ask.who.chosen.map(str::to_owned),
            action: ask.action.to_owned(),
            thing: thing.collect::<Vec<_>>().join("/"),
            title: self.manifest.title(ask.action).unwrap_or_default().into(),
            help: bundle.map(|b| b.help.clone()).unwrap_or_default(),
            at: bundle.map(|b| b.at),
        }
    }

    fn compare(&self, own: &Decision, idp: &Decision) {
        /// What it comes down to; the reasons may differ.
        fn result(a: &Answer) -> Option<Option<Needed>> {
            match a {
                Answer::Yes(_) => Some(None),
                Answer::Needs { factor, .. } => Some(Some(*factor)),
                Answer::No(_) => None,
            }
        }
        // Too old, or not there yet: that says nothing about rights.
        let away = idp.answer == Answer::No(Reason::Away);
        if away || result(&own.answer) == result(&idp.answer) {
            return;
        }
        let text = format!(
            "idp would answer differently: {} own={}",
            idp.for_log(),
            said(&own.answer)
        );
        self.once_a_day(&own.person, &own.action, text);
    }
}

/// An answer, and what to say about it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct Decision {
    /// The answer, with its reason. Not for the page.
    pub answer: Answer,
    person: String,
    by: Option<String>,
    machine: bool,
    /// Then `person` is its id.
    program: bool,
    /// What an app asks for to do this. None: nothing that it could.
    scope: Option<&'static str>,
    chosen: Option<String>,
    action: String,
    thing: String,
    title: String,
    help: Vec<String>,
    at: Option<At>,
}

impl Decision {
    /// Whether it is a yes. Everything else is none.
    #[must_use]
    pub fn is_yes(&self) -> bool {
        self.answer.is_yes()
    }

    /// What the person may read. Nothing about rules and networks: that could
    /// help an attacker. None: it is a yes.
    #[must_use]
    pub fn for_person(&self) -> Option<Refusal> {
        let code = match &self.answer {
            Answer::Yes(_) => return None,
            Answer::Needs { factor, .. } => match factor {
                Needed::Again => Code::Again,
                Needed::SecondFactor => Code::SecondFactor,
                Needed::Passkey => Code::Passkey,
            },
            Answer::No(reason) => match reason {
                Reason::Away => Code::Away,
                Reason::PersonOnly | Reason::Proof => Code::InPerson,
                Reason::Key => Code::Key,
                Reason::OtherRole => Code::OtherRole,
                Reason::Unknown
                | Reason::Mistake
                | Reason::NotLetIn
                | Reason::Missing
                | Reason::Rule(_) => Code::Refused,
            },
        };
        let help = match code {
            Code::Refused => self.help.clone(),
            _ => vec![],
        };
        let names = code == Code::Key && self.machine;
        Some(Refusal {
            code,
            action: self.title.clone(),
            help,
            name: names.then(|| self.action.clone()),
        })
    }

    /// Everything, in one line for the program's log. Log where something is
    /// refused, not where a page asks what to show.
    #[must_use]
    pub fn for_log(&self) -> String {
        let who = if self.program { "program" } else { "person" };
        let mut text = format!(
            "{who}={} action={}",
            clean(&self.person),
            clean(&self.action)
        );
        if !self.thing.is_empty() {
            text += &format!(" thing={}", clean(&self.thing));
        }
        if let Some(by) = &self.by {
            text += &format!(" by={}", clean(by));
        }
        if let Some(chosen) = &self.chosen {
            text += &format!(" as={}", clean(chosen));
        }
        text += &format!(" answer={}", said(&self.answer));
        if let Some(at) = self.at {
            text += &format!(" rights={at}");
        }
        text
    }
}

fn said(answer: &Answer) -> String {
    match answer {
        Answer::Yes(By::Grant(id) | By::Everyone(id)) => format!("yes:{}", clean(id)),
        Answer::Needs { factor, rule } => {
            let rule = rule.as_ref().map(|r| format!(":{}", clean(r)));
            format!("needs:{}{}", factor.word(), rule.unwrap_or_default())
        }
        Answer::No(reason) => match reason {
            Reason::Away => "no:away".into(),
            Reason::Unknown => "no:unknown".into(),
            Reason::Mistake => "no:mistake".into(),
            Reason::NotLetIn => "no:not_let_in".into(),
            Reason::PersonOnly => "no:person_only".into(),
            Reason::Key => "no:key".into(),
            Reason::Missing => "no:missing".into(),
            Reason::OtherRole => "no:other_role".into(),
            Reason::Rule(id) => format!("no:rule:{}", clean(id)),
            Reason::Proof => "no:proof".into(),
        },
    }
}

/// What the person may read about a no. As JSON for a web app that has words
/// of its own, or as an English sentence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Refusal {
    /// What kind of no it is.
    pub code: Code,
    /// The title of the action. Empty: the program has none for it.
    pub action: String,
    /// Who can help. Empty: nobody is known.
    pub help: Vec<String>,
    /// The action in the manifest, for a [`Machine`] whose key was not made for
    /// it: an agent can ask its owner for it at idp.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// What kind of no it is, as far as the person may know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    /// They lack the right.
    Refused,
    /// idp was not heard for too long.
    Away,
    /// Not by a key or an agent.
    InPerson,
    /// The key was not made for it.
    Key,
    /// Another role of theirs has it, not the one that they chose.
    OtherRole,
    /// Once they have signed in again.
    Again,
    /// Once they have signed in again with a second factor.
    SecondFactor,
    /// Once they have signed in again with a passkey.
    Passkey,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.action.as_str() {
            "" => "this".to_owned(),
            title => format!("“{title}”"),
        };
        match self.code {
            Code::Refused if self.action.is_empty() => f.write_str("You may not do this.")?,
            Code::Refused => write!(f, "This needs {what}.")?,
            Code::Away => {
                f.write_str("Rights cannot be checked at the moment. Try again later.")?
            }
            Code::InPerson => write!(f, "No key and no agent can do {what}, only a person.")?,
            Code::Key => {
                let name = self.name.as_ref().map(|name| format!(" ({name})"));
                let name = name.unwrap_or_default();
                write!(f, "This key was not made for {what}{name}.")?;
            }
            Code::OtherRole if self.action.is_empty() => {
                f.write_str("This belongs to another of your roles.")?;
            }
            Code::OtherRole => write!(f, "This needs {what}, from another of your roles.")?,
            Code::Again => write!(f, "Sign in again for {what}.")?,
            Code::SecondFactor => write!(f, "Sign in again with a second factor for {what}.")?,
            Code::Passkey => write!(f, "Sign in again with a passkey for {what}.")?,
        }
        match self.help.as_slice() {
            [] => Ok(()),
            [one] => write!(f, " {one} can help."),
            [all @ .., last] => write!(f, " {} or {last} can help.", all.join(", ")),
        }
    }
}
