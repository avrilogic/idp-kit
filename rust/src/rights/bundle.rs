//! What idp sends: everything that counts in one program.

use std::collections::{BTreeMap, BTreeSet};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, ParsedPublicKey};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use idp_rights as r;
use jsonwebtoken::DecodingKey;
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
    /// How it was written. 1 is that of an idp that knows no keys yet, 2 that of
    /// one that says nothing about programs.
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

/// The other programs that may ask here for themselves.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Programs {
    /// How this program is called in what the others sign. Empty: idp does not
    /// know yet that programs can ask.
    pub audience: String,
    /// Each of them, by its id.
    pub all: BTreeMap<String, Known>,
}

/// Another program, as idp describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Known {
    /// What it is called.
    pub name: String,
    /// What it was given here, by name.
    pub given: Vec<r::Grant>,
    pub(crate) keys: Vec<PublicKey>,
}

/// The public half of a program's own key: EC on P-256, its two numbers in
/// base64url.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "WirePublicKey")]
pub(crate) struct PublicKey {
    x: String,
    y: String,
}

impl PublicKey {
    /// None: this cannot happen, both were read before.
    pub fn decoding(&self) -> Option<DecodingKey> {
        DecodingKey::from_ec_components(&self.x, &self.y).ok()
    }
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
        Bundle::with_programs(json).map(|(bundle, _)| bundle)
    }

    /// The same, and which other programs may ask for themselves.
    ///
    /// # Errors
    ///
    /// As with [`Bundle::read`].
    pub fn with_programs(json: &[u8]) -> Result<(Bundle, Programs), String> {
        let b: Wire = serde_json::from_slice(json).map_err(|e| e.to_string())?;
        if !matches!(b.format, 1..=3) {
            return Err(format!("format {} is not known", b.format));
        }
        if (b.format >= 2) != b.keys.is_some() {
            return Err("keys belong to format 2".into());
        }
        let said = [b.programs.is_some(), b.audience.is_some()];
        if said != [b.format == 3; 2] {
            return Err("programs and audience belong to format 3".into());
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
        let given = |grants: Vec<Grant>| grants.into_iter().map(grant).collect();
        let programs = b.programs.unwrap_or_default().into_iter();
        let programs = Programs {
            audience: b.audience.unwrap_or_default(),
            all: programs
                .map(|(id, program)| {
                    let known = Known {
                        name: program.name,
                        given: given(program.roles),
                        keys: program.keys,
                    };
                    (id, known)
                })
                .collect(),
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
                .map(|(sub, grants)| (sub, given(grants)))
                .collect(),
            rules: b
                .rules
                .into_iter()
                .map(Rule::read)
                .collect::<Result<_, _>>()?,
        };
        let bundle = Bundle {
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
        };
        Ok((bundle, programs))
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
    audience: Option<String>,
    programs: Option<BTreeMap<String, WireProgram>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireProgram {
    name: String,
    keys: Vec<PublicKey>,
    roles: Vec<Grant>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePublicKey {
    crv: String,
    kty: String,
    x: String,
    y: String,
}

impl TryFrom<WirePublicKey> for PublicKey {
    type Error = String;

    fn try_from(key: WirePublicKey) -> Result<PublicKey, String> {
        let WirePublicKey { crv, kty, x, y } = key;
        let number = |text: &str| URL_SAFE_NO_PAD.decode(text).ok().filter(|n| n.len() == 32);
        let (Some(first), Some(second)) = (number(&x), number(&y)) else {
            return Err("a public key is none".into());
        };
        let point = [&[4], &*first, &*second].concat();
        let on_the_curve = ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point).is_ok();
        if (crv.as_str(), kty.as_str(), on_the_curve) != ("P-256", "EC", true) {
            return Err("a public key is not one on P-256".into());
        }
        Ok(PublicKey { x, y })
    }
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
