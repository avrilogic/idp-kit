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
    /// How it was written. 1 is that of an idp that knows no keys yet.
    pub format: i64,
    /// The keys of agents and scripts for this program, by their id.
    pub issued: BTreeMap<String, Issued>,
    /// The rights.
    pub rights: r::Rights,
}

/// A key that idp gave to an agent or a script of somebody.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    /// Whose it is.
    pub sub: String,
    /// What they call it.
    pub name: String,
    /// An AI works with it, not a script.
    pub agent: bool,
    /// Until then it is good, in seconds since 1970. None: it does not end by
    /// itself.
    pub until: Option<i64>,
    /// All that it was made for.
    pub actions: Vec<String>,
    /// Those that are good for it: two while one takes the place of the other.
    pub secrets: Vec<IssuedSecret>,
}

/// What a secret is known by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedSecret {
    /// The SHA-256 of the whole text.
    pub hash: [u8; 32],
    /// Until then it is good. None: as long as the key.
    pub until: Option<i64>,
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
        if !matches!(b.format, 1 | 2) {
            return Err(format!("format {} is not known", b.format));
        }
        if (b.format == 2) != b.keys.is_some() {
            return Err("keys belong to format 2".into());
        }
        let keys = b.keys.unwrap_or_default().into_iter();
        let issued = keys.map(|(id, key)| match key.read() {
            Some(key) => Ok((id, key)),
            None => Err(format!("key {id}: a hash is none")),
        });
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
            format: b.format,
            issued: issued.collect::<Result<_, _>>()?,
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
    keys: Option<BTreeMap<String, WireKey>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireKey {
    sub: String,
    name: String,
    agent: bool,
    until: Option<i64>,
    actions: Vec<String>,
    secrets: Vec<WireSecret>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSecret {
    hash: String,
    until: Option<i64>,
}

impl WireKey {
    fn read(self) -> Option<Issued> {
        let secrets = self.secrets.iter().map(|secret| {
            let until = secret.until;
            unhex(&secret.hash).map(|hash| IssuedSecret { hash, until })
        });
        Some(Issued {
            secrets: secrets.collect::<Option<_>>()?,
            sub: self.sub,
            name: self.name,
            agent: self.agent,
            until: self.until,
            actions: self.actions,
        })
    }
}

fn unhex(text: &str) -> Option<[u8; 32]> {
    let digit = |b: u8| char::from(b).to_digit(16);
    let mut bytes = [0; 32];
    if text.len() != 2 * bytes.len() {
        return None;
    }
    for (byte, pair) in bytes.iter_mut().zip(text.as_bytes().chunks(2)) {
        *byte = u8::try_from(digit(pair[0])? * 16 + digit(pair[1])?).ok()?;
    }
    Some(bytes)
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
