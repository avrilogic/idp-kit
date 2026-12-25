//! What idp sends: everything that counts in one program.

use std::collections::{BTreeMap, BTreeSet};

use idp_rights as r;
use serde::Deserialize;

/// The rights in one program, with where they stand in time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    /// The program's name at idp.
    pub program: String,
    /// Which life of idp this is, and which state within it. It only goes up.
    pub at: At,
    /// The version of the program's manifest that counts.
    pub manifest: i64,
    /// Who can help somebody who lacks a right.
    pub help: Vec<String>,
    /// The rights.
    pub rights: r::Rights,
}

/// A point in the life of the rights: the epoch and the version within it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct At {
    /// Set when idp is set up or restored.
    pub epoch: i64,
    /// Counts up.
    pub version: i64,
}

impl std::fmt::Display for At {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.epoch, self.version)
    }
}

impl Bundle {
    /// Reads what idp sent.
    ///
    /// # Errors
    ///
    /// What is wrong with it. That includes everything this kit does not know:
    /// it must not guess what a new kind of rule would have taken away.
    pub fn read(json: &[u8]) -> Result<Bundle, String> {
        let b: Wire = serde_json::from_slice(json).map_err(|e| e.to_string())?;
        if b.format != 1 {
            return Err(format!("format {} is not known", b.format));
        }
        let keep = |(name, a): (String, Action)| {
            let action = r::Action {
                level: a.level.into(),
                on: a.on,
                proof: a.proof.map(Into::into),
                person_only: a.person_only,
            };
            (name, action)
        };
        let grant = |g: Grant| r::Grant {
            id: g.id,
            role: g.role,
            until: g.until,
            on: g.on.map(|t| r::Thing::new(t.kind, t.id)),
        };
        let rights = r::Rights {
            fresh: r::Fresh {
                manage: b.fresh.manage,
                other: b.fresh.other,
            },
            actions: b.actions.into_iter().map(keep).collect(),
            things: b.things,
            roles: b.roles,
            everyone: b.everyone,
            people: b
                .people
                .into_iter()
                .map(|(sub, grants)| (sub, grants.into_iter().map(grant).collect()))
                .collect(),
            rules: b
                .rules
                .into_iter()
                .map(Rule::read)
                .collect::<Result<_, _>>()?,
        };
        Ok(Bundle {
            program: b.program,
            at: At {
                epoch: b.epoch,
                version: b.version,
            },
            manifest: b.manifest,
            help: b.help,
            rights,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    format: i64,
    program: String,
    epoch: i64,
    version: i64,
    manifest: i64,
    fresh: Fresh,
    #[serde(default)]
    help: Vec<String>,
    actions: BTreeMap<String, Action>,
    #[serde(default)]
    things: BTreeMap<String, Vec<String>>,
    roles: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    everyone: BTreeSet<String>,
    people: BTreeMap<String, Vec<Grant>>,
    #[serde(default)]
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fresh {
    manage: i64,
    other: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Action {
    level: Level,
    #[serde(default)]
    on: Vec<String>,
    proof: Option<Proof>,
    #[serde(default)]
    person_only: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Level {
    Read,
    Change,
    Manage,
}

impl From<Level> for r::Level {
    fn from(l: Level) -> Self {
        match l {
            Level::Read => r::Level::Read,
            Level::Change => r::Level::Change,
            Level::Manage => r::Level::Manage,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Proof {
    Again,
    SecondFactor,
}

impl From<Proof> for r::Proof {
    fn from(p: Proof) -> Self {
        match p {
            Proof::Again => r::Proof::Again,
            Proof::SecondFactor => r::Proof::SecondFactor,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    id: String,
    role: String,
    until: Option<i64>,
    on: Option<Thing>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Thing {
    kind: String,
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    id: String,
    who: Whom,
    what: What,
    unless: Vec<Condition>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Whom {
    Everybody,
    Keys,
    People(BTreeSet<String>),
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum What {
    Everything(bool),
    Level(Level),
    Actions(BTreeSet<String>),
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Condition {
    Network(Vec<String>),
    SignedInWith(Factor),
    SignedInWithin(i64),
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Factor {
    SecondFactor,
    Passkey,
}

impl Rule {
    fn read(self) -> Result<r::Rule, String> {
        let place = |e: &str| format!("rule {}: {e}", self.id);
        let what = match self.what {
            What::Everything(true) => r::What::Everything,
            What::Everything(false) => return Err(place("everything: false says nothing")),
            What::Level(level) => r::What::From(level.into()),
            What::Actions(actions) => r::What::Actions(actions),
        };
        let condition = |c: Condition| {
            Ok(match c {
                Condition::Network(ranges) => {
                    let ranges = ranges.iter().map(|n| n.parse());
                    let ranges: Result<_, r::NoNetwork> = ranges.collect();
                    r::Condition::Network(ranges.map_err(|e| place(&e.to_string()))?)
                }
                Condition::SignedInWith(Factor::SecondFactor) => {
                    r::Condition::With(r::Factor::SecondFactor)
                }
                Condition::SignedInWith(Factor::Passkey) => r::Condition::With(r::Factor::Passkey),
                Condition::SignedInWithin(seconds) => r::Condition::Within(seconds),
            })
        };
        let unless: Result<Vec<_>, String> = self.unless.into_iter().map(condition).collect();
        Ok(r::Rule {
            unless: unless?,
            who: match self.who {
                Whom::Everybody => r::Whom::Everybody,
                Whom::Keys => r::Whom::Keys,
                Whom::People(people) => r::Whom::People(people),
            },
            what,
            id: self.id,
        })
    }
}
