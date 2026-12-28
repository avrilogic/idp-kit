//! Questions about rights as the case files write them.
#![allow(missing_docs, dead_code)]

use std::fmt;

use idp_kit::rights::{
    Answer, AsProgram, Bundle, By, Factor, Key, Needed, Now, Programs, Reason, Rights, Thing, Who,
};
use serde::Deserialize;
use serde_json::value::RawValue;

#[derive(Deserialize)]
pub struct File {
    pub bundle: Box<RawValue>,
    pub now: Times,
    pub cases: Vec<Case>,
    #[serde(default)]
    pub choices: Vec<Choices>,
}

impl File {
    pub fn read(&self) -> (Rights, Programs) {
        let (bundle, programs) = Bundle::with_programs(self.bundle.get().as_bytes()).unwrap();
        (bundle.rights, programs)
    }
}

/// Of which roles somebody can choose one.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Choices {
    pub says: String,
    pub who: String,
    pub time: Option<i64>,
    pub are: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub says: String,
    #[serde(default)]
    pub who: String,
    /// It asks for itself, and nobody does.
    pub program: Option<String>,
    pub key: Option<Made>,
    pub chosen: Option<String>,
    pub action: String,
    #[serde(default)]
    pub thing: Vec<String>,
    #[serde(default)]
    pub now: Change,
    pub is: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum Made {
    All(String),
    Only(Vec<String>),
}

#[derive(Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
pub struct Times {
    pub time: i64,
    pub heard: i64,
    pub from: Option<std::net::IpAddr>,
    pub signed_in: Option<i64>,
    #[serde(default, deserialize_with = "factor")]
    pub with: Option<Factor>,
}

/// What a case changes. `null` takes something away, so it is not the same as
/// saying nothing.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Change {
    pub time: Option<i64>,
    pub heard: Option<i64>,
    #[serde(deserialize_with = "some")]
    pub from: Option<Option<std::net::IpAddr>>,
    #[serde(deserialize_with = "some")]
    pub signed_in: Option<Option<i64>>,
    #[serde(deserialize_with = "factor_or_none")]
    pub with: Option<Option<Factor>>,
}

fn some<'d, T: Deserialize<'d>, D: serde::Deserializer<'d>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

fn factor_or_none<'d, D: serde::Deserializer<'d>>(
    d: D,
) -> Result<Option<Option<Factor>>, D::Error> {
    factor(d).map(Some)
}

fn factor<'d, D: serde::Deserializer<'d>>(d: D) -> Result<Option<Factor>, D::Error> {
    Ok(match Option::<String>::deserialize(d)?.as_deref() {
        None => None,
        Some("password") => Some(Factor::Password),
        Some("second_factor") => Some(Factor::SecondFactor),
        Some("passkey") => Some(Factor::Passkey),
        Some(other) => return Err(serde::de::Error::custom(format!("{other} is no factor"))),
    })
}

/// A case made ready to be asked.
pub struct Asked<'a> {
    case: &'a Case,
    pub keys: Vec<String>,
    pub thing: Vec<Thing>,
    pub now: Now,
}

impl<'a> Asked<'a> {
    pub fn new(case: &'a Case, times: Times) -> Self {
        let c = &case.now;
        Asked {
            case,
            keys: match &case.key {
                Some(Made::Only(list)) => list.clone(),
                _ => vec![],
            },
            thing: case
                .thing
                .iter()
                .map(|t| t.split_once(':').map(|(k, id)| Thing::new(k, id)).unwrap())
                .collect(),
            now: Now {
                time: c.time.unwrap_or(times.time),
                heard: c.heard.unwrap_or(times.heard),
                from: c.from.unwrap_or(times.from),
                signed_in: c.signed_in.unwrap_or(times.signed_in),
                with: c.with.unwrap_or(times.with),
            },
        }
    }

    pub fn who<'b>(&'b self, keys: &'b [&'b str]) -> Who<'b> {
        let who = match &self.case.key {
            None => Who::person(&self.case.who),
            Some(Made::Only(_)) => Who::key(&self.case.who, Key::Only(keys)),
            Some(Made::All(all)) => {
                assert_eq!(all, "all");
                Who::key(&self.case.who, Key::All)
            }
        };
        Who {
            chosen: self.case.chosen.as_deref(),
            ..who
        }
    }
}

impl Case {
    pub fn ask(&self, rights: &Rights, programs: &Programs, times: Times) -> Said {
        let asked = Asked::new(self, times);
        if let Some(program) = self.program(rights, programs) {
            return Said(program.check(&self.action, &asked.thing, &asked.now));
        }
        let keys: Vec<&str> = asked.keys.iter().map(String::as_str).collect();
        Said(rights.check(&asked.who(&keys), &self.action, &asked.thing, &asked.now))
    }

    pub fn program<'a>(&self, rights: &'a Rights, programs: &'a Programs) -> Option<AsProgram<'a>> {
        let known = |id: &String| programs.all.get(id).map(|known| &*known.given);
        self.program
            .as_ref()
            .map(|id| rights.for_program(known(id)))
    }
}

/// The same rights, but that everybody was given only this role: wherever they
/// have one that contains it. To ask in another way what a choice means.
pub fn narrowed(rights: &Rights, chosen: &str) -> Rights {
    let mut only = rights.clone();
    let wanted = rights.roles.get(chosen);
    for g in only.people.values_mut().flatten() {
        let theirs = rights.roles.get(&g.role);
        let within = wanted.zip(theirs).is_some_and(|(w, t)| w.is_subset(t));
        g.role = if within { chosen } else { "none of theirs" }.to_owned();
    }
    only
}

/// An answer as the case files write it.
pub struct Said(pub Answer);

impl fmt::Display for Said {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Answer::Yes(By::Grant(id) | By::Everyone(id)) => write!(f, "yes:{id}"),
            Answer::Needs { factor, rule } => {
                f.write_str(match factor {
                    Needed::Again => "needs:again",
                    Needed::SecondFactor => "needs:second_factor",
                    Needed::Passkey => "needs:passkey",
                })?;
                rule.iter().try_for_each(|r| write!(f, ":{r}"))
            }
            Answer::No(reason) => match reason {
                Reason::Rule(id) => write!(f, "no:rule:{id}"),
                other => f.write_str(match other {
                    Reason::Away => "no:away",
                    Reason::Unknown => "no:unknown",
                    Reason::Mistake => "no:mistake",
                    Reason::NotLetIn => "no:not_let_in",
                    Reason::PersonOnly => "no:person_only",
                    Reason::Key => "no:key",
                    Reason::Missing => "no:missing",
                    Reason::OtherRole => "no:other_role",
                    Reason::Proof => "no:proof",
                    Reason::Rule(_) => unreachable!(),
                }),
            },
        }
    }
}

pub fn read(file: &str) -> File {
    let file: File = parsed(file);
    assert!(!file.cases.is_empty());
    file
}

pub fn read_all(file: &str) -> Vec<File> {
    parsed(file)
}

fn parsed<T: serde::de::DeserializeOwned>(file: &str) -> T {
    // Two crates share this file, and one lies deeper.
    let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut above = here
        .ancestors()
        .map(|d| d.join(format!("cases/{file}.json")));
    let path = above.find(|p| p.is_file()).expect("the file of cases");
    let text = std::fs::read_to_string(&path).unwrap();
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path:?}: {e}"))
}
