//! Says whether somebody may do something in a program, by the rights that idp
//! gave.
//!
//! ```
//! use idp_rights::*;
//!
//! let mut rights = Rights::default();
//! rights.actions.insert("page.edit".into(), Action::new(Level::Change));
//! rights.roles.insert("editor".into(), ["page.edit".into()].into());
//! rights.people.insert("ada".into(), vec![Grant::new("g1", "editor")]);
//!
//! let now = Now { time: 1_800_000_000, heard: 5, ..Now::default() };
//! assert!(rights.check(&Who::person("ada"), "page.edit", &[], &now).is_yes());
//! assert_eq!(
//!     rights.check(&Who::person("bob"), "page.edit", &[], &now),
//!     Answer::No(Reason::NotLetIn)
//! );
//! ```
//!
//! Three sentences carry it. Nothing said means no. Roles allow, rules only take
//! away, so no order matters. What is not known is not met.
//!
//! It is a closed form and no language: the conditions are a short list, and so
//! every question has an exact answer by trying all cases.

mod check;
mod network;

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

pub use check::{AsProgram, Grants, Step};
pub use network::{Network, NoNetwork};

/// What an action does if the wrong person does it once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    /// They saw something.
    Read,
    /// Something is different.
    Change,
    /// Others get rights, secrets or money move, or the whole program breaks.
    Manage,
}

/// What an action asks for besides the right.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Proof {
    /// Signed in within the last 15 minutes.
    Again,
    /// So, and with a second factor.
    SecondFactor,
}

/// What somebody signed in with. A passkey is a second factor as well.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Factor {
    /// Only a password, or another service.
    Password,
    /// A password and a code.
    SecondFactor,
    /// A passkey.
    Passkey,
}

/// One thing that can be done in a program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    /// How much is in it.
    pub level: Level,
    /// The kinds of things it is done to; empty: the whole program.
    pub on: Vec<String>,
    /// What it asks for besides the right.
    pub proof: Option<Proof>,
    /// Never by a key, an agent or a program.
    pub person_only: bool,
}

impl Action {
    /// An action for the whole program that asks for nothing more.
    #[must_use]
    pub fn new(level: Level) -> Self {
        Action {
            level,
            on: vec![],
            proof: None,
            person_only: false,
        }
    }
}

/// One thing in a program.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Thing {
    /// What it is: `notebook`.
    pub kind: String,
    /// Which one.
    pub id: String,
}

impl Thing {
    /// The thing of this kind with this id.
    pub fn new(kind: impl Into<String>, id: impl Into<String>) -> Self {
        Thing {
            kind: kind.into(),
            id: id.into(),
        }
    }
}

/// Somebody has a role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// Names it in logs and on pages.
    pub id: String,
    /// The role.
    pub role: String,
    /// Holds before this second and not from it on.
    pub until: Option<i64>,
    /// For this thing and what lies in it; none: the whole program.
    pub on: Option<Thing>,
}

impl Grant {
    /// A grant for the whole program, without an end.
    pub fn new(id: impl Into<String>, role: impl Into<String>) -> Self {
        Grant {
            id: id.into(),
            role: role.into(),
            until: None,
            on: None,
        }
    }
}

/// Takes away: whom it concerns may not do this, unless one condition is met.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// Names it in logs and on pages.
    pub id: String,
    /// Whom it concerns.
    pub who: Whom,
    /// What it concerns.
    pub what: What,
    /// One of them is enough. None: never.
    pub unless: Vec<Condition>,
}

/// Whom a rule concerns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Whom {
    /// Everybody, in person or by a key, and programs that ask for themselves.
    Everybody,
    /// These, in person or by a key.
    People(BTreeSet<String>),
    /// What has no person in front of it: keys and agents, not their owners in
    /// person, and programs that ask for themselves.
    Keys,
}

/// What a rule concerns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum What {
    /// Every action.
    Everything,
    /// The actions of this level and above.
    From(Level),
    /// These actions.
    Actions(BTreeSet<String>),
}

/// Lifts a rule. What is not known is not met.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    /// The address lies in one of these ranges.
    Network(Vec<Network>),
    /// Signed in with this or better.
    With(Factor),
    /// Signed in within so many seconds.
    Within(i64),
}

/// How old the rights may be, in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fresh {
    /// For what manages.
    pub manage: i64,
    /// For everything.
    pub other: i64,
}

impl Default for Fresh {
    fn default() -> Self {
        Fresh {
            manage: 15 * 60,
            other: 24 * 60 * 60,
        }
    }
}

/// Everything that counts in one program.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rights {
    /// How old this may be.
    pub fresh: Fresh,
    /// What can be done.
    pub actions: BTreeMap<String, Action>,
    /// The kinds of things, and what each lies in.
    pub things: BTreeMap<String, Vec<String>>,
    /// What each role contains. It may name actions that are not there (any
    /// more): nobody can do them.
    pub roles: BTreeMap<String, BTreeSet<String>>,
    /// The roles of whoever may use the program.
    pub everyone: BTreeSet<String>,
    /// Whoever may use the program, with what they were given.
    pub people: BTreeMap<String, Vec<Grant>>,
    /// What is taken away again.
    pub rules: Vec<Rule>,
}

/// Who asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Who<'a> {
    /// The person, or the owner of the key.
    pub sub: &'a str,
    /// By a key or an agent.
    pub key: Option<Key<'a>>,
    /// They chose to use this role alone, out of [`Rights::choices`]. It only
    /// takes away: the answer is as if it were all that they were given. A role
    /// that they do not have gives nothing.
    pub chosen: Option<&'a str>,
}

impl<'a> Who<'a> {
    /// Somebody in person.
    #[must_use]
    pub fn person(sub: &'a str) -> Self {
        Who {
            sub,
            key: None,
            chosen: None,
        }
    }

    /// A key of somebody.
    #[must_use]
    pub fn key(sub: &'a str, key: Key<'a>) -> Self {
        Who {
            sub,
            key: Some(key),
            chosen: None,
        }
    }
}

/// What a key was made for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key<'a> {
    /// All that its owner may do.
    All,
    /// These actions at most.
    Only(&'a [&'a str]),
}

/// The circumstances. What is not known is left out, and left out means not met.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Now {
    /// Seconds since 1970.
    pub time: i64,
    /// So many seconds ago idp said that the rights are still these.
    pub heard: i64,
    /// Where the person is.
    pub from: Option<IpAddr>,
    /// So many seconds ago they signed in.
    pub signed_in: Option<i64>,
    /// With this.
    pub with: Option<Factor>,
}

/// May they?
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Yes, by this.
    Yes(By),
    /// Yes, once they have proved again who they are.
    Needs {
        /// What is enough.
        factor: Needed,
        /// The rule that asks for it; none: the action does.
        rule: Option<String>,
    },
    /// No.
    No(Reason),
}

impl Answer {
    /// Whether it is a yes. Everything else is none.
    #[must_use]
    pub fn is_yes(&self) -> bool {
        matches!(self, Answer::Yes(_))
    }
}

/// How somebody has to sign in once more, each including the one before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Needed {
    /// As they like.
    Again,
    /// With a second factor.
    SecondFactor,
    /// With a passkey.
    Passkey,
}

impl Needed {
    /// For a log or an address: `again`, `second_factor` or `passkey`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Needed::Again => "again",
            Needed::SecondFactor => "second_factor",
            Needed::Passkey => "passkey",
        }
    }
}

impl std::str::FromStr for Needed {
    type Err = String;

    fn from_str(word: &str) -> Result<Needed, String> {
        let all = [Needed::Again, Needed::SecondFactor, Needed::Passkey];
        let found = all.into_iter().find(|n| n.word() == word);
        found.ok_or_else(|| "again, second_factor or passkey".to_owned())
    }
}

/// By what somebody may do something.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum By {
    /// The grant with this id.
    Grant(String),
    /// The role with this name, which whoever may use the program has.
    Everyone(String),
}

/// Why not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    /// The rights are too old: idp has not been heard for too long.
    Away,
    /// The program has no such action.
    Unknown,
    /// The program asked in a way that its manifest does not allow.
    Mistake,
    /// They may not use the program.
    NotLetIn,
    /// Only in person, never by a key or a program.
    PersonOnly,
    /// The key was not made for it.
    Key,
    /// No role of theirs contains it.
    Missing,
    /// The role that they chose does not contain it, but another of theirs does.
    OtherRole,
    /// The rule with this id, and signing in again would not help.
    Rule(String),
    /// It asks for a proof that neither a key nor a program can give.
    Proof,
}

/// The things for which somebody may do something.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Which {
    /// All there are.
    All,
    /// These, and what lies in them.
    These(BTreeSet<Thing>),
}
