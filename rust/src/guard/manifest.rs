//! What the program says can be done in it.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::Wrong;
use crate::rights::bundle::{Level, Proof};
use crate::rights::{self as r, Rights};

/// The manifest of a program: its actions, and the roles it brings.
#[derive(Debug, Clone)]
pub struct Manifest {
    /// As the program wrote it.
    pub(super) text: String,
    titles: BTreeMap<String, String>,
    roles: BTreeMap<String, Role>,
    rights: Rights,
}

/// A role that the program brings, for a list to choose from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Role {
    /// Its name in the manifest.
    pub name: String,
    /// What people call it.
    pub title: String,
    /// More about it, or empty.
    pub help: String,
}

impl Manifest {
    /// Reads one, in JSON. idp looks at it more closely; here it is enough that
    /// it can be decided by.
    ///
    /// # Errors
    ///
    /// All mistakes, each with its place, as idp names them.
    pub fn read(json: &str) -> Result<Manifest, Wrong> {
        let wrong = |why: String| Wrong(format!("manifest: {why}"));
        let wire: Wire = serde_json::from_str(json).map_err(|e| wrong(e.to_string()))?;
        let mistakes = wire.mistakes();
        if !mistakes.is_empty() {
            return Err(wrong(mistakes.join("; ")));
        }
        let roles = wire.roles.iter();
        let flat = roles.map(|(name, _)| (name.clone(), wire.content(name).0));
        let everyone = wire
            .roles
            .iter()
            .filter(|(_, role)| role.everyone.is_some());
        let rights = Rights {
            roles: flat.collect(),
            everyone: everyone.map(|(name, _)| name.clone()).collect(),
            things: (wire.things.iter())
                .map(|(name, thing)| (name.clone(), thing.lies_in.clone()))
                .collect(),
            ..Rights::default()
        };
        let mut manifest = Manifest {
            text: json.to_owned(),
            titles: BTreeMap::new(),
            roles: BTreeMap::new(),
            rights,
        };
        for (name, role) in wire.roles {
            let role = Role {
                name: name.clone(),
                title: role.title,
                help: role.help.unwrap_or_default(),
            };
            manifest.roles.insert(name, role);
        }
        for (name, a) in wire.actions {
            let action = r::Action {
                level: a.level.into(),
                on: a.on,
                proof: a.proof.map(Into::into),
                person_only: a.person_only.is_some(),
            };
            manifest.rights.actions.insert(name.clone(), action);
            manifest.titles.insert(name, a.title);
        }
        Ok(manifest)
    }

    /// What people call an action.
    #[must_use]
    pub fn title(&self, action: &str) -> Option<&str> {
        self.titles.get(action).map(String::as_str)
    }

    /// A role that it brings.
    #[must_use]
    pub fn role(&self, name: &str) -> Option<&Role> {
        self.roles.get(name)
    }

    /// What it says, with nobody in it: the actions, and the roles with what
    /// they include.
    #[must_use]
    pub fn rights(&self) -> &Rights {
        &self.rights
    }

    /// For a test of the program: these are the actions that its code asks for,
    /// and there are no others in the manifest.
    ///
    /// # Errors
    ///
    /// What is only on one side.
    pub fn is_asked_for(&self, actions: &[&str]) -> Result<(), Wrong> {
        let asked: BTreeSet<&str> = actions.iter().copied().collect();
        let known: BTreeSet<&str> = self.titles.keys().map(String::as_str).collect();
        let missing = asked.difference(&known);
        let missing = missing.map(|a| format!("{a} is asked for and not in the manifest"));
        let idle = known.difference(&asked);
        let idle = idle.map(|a| format!("{a} is in the manifest and nobody asks for it"));
        let all: Vec<String> = missing.chain(idle).collect();
        if all.is_empty() {
            Ok(())
        } else {
            Err(Wrong(all.join("; ")))
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    manifest: i64,
    software: String,
    version: i64,
    title: String,
    actions: BTreeMap<String, Action>,
    roles: BTreeMap<String, WireRole>,
    #[serde(default)]
    things: BTreeMap<String, Thing>,
    #[serde(default)]
    renamed: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Action {
    title: String,
    #[serde(rename = "help")]
    _help: Option<String>,
    level: Level,
    proof: Option<Proof>,
    person_only: Option<bool>,
    #[serde(default)]
    on: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRole {
    title: String,
    help: Option<String>,
    #[serde(default)]
    includes: Vec<String>,
    actions: Vec<String>,
    everyone: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Thing {
    title: String,
    #[serde(default, rename = "in")]
    lies_in: Vec<String>,
}

impl Wire {
    fn mistakes(&self) -> Vec<String> {
        let mut all = vec![];
        let mut wrong = |at: String, says: &str| all.push(format!("{at}: {says}"));
        if self.manifest != 1 {
            wrong("/manifest".into(), "this kit reads format 1 only");
        }
        if self.software.is_empty() {
            wrong("/software".into(), "is empty");
        }
        if self.version < 1 {
            wrong("/version".into(), "must be a whole number from 1 on");
        }
        if self.title.is_empty() {
            wrong("/title".into(), "is empty");
        }
        for (name, a) in &self.actions {
            let at = format!("/actions/{name}");
            if a.title.is_empty() {
                wrong(format!("{at}/title"), "is empty");
            }
            if a.person_only == Some(false) {
                wrong(format!("{at}/person_only"), "must be true, or left out");
            }
            for (i, kind) in a.on.iter().enumerate() {
                if !self.things.contains_key(kind) {
                    let says = format!("there is no thing {kind}");
                    wrong(format!("{at}/on/{i}"), &says);
                }
            }
        }
        for (name, role) in &self.roles {
            let at = format!("/roles/{name}");
            if role.title.is_empty() {
                wrong(format!("{at}/title"), "is empty");
            }
            for (i, other) in role.includes.iter().enumerate() {
                if !self.roles.contains_key(other) {
                    let says = format!("there is no role {other}");
                    wrong(format!("{at}/includes/{i}"), &says);
                }
            }
            for (i, action) in role.actions.iter().enumerate() {
                if !self.actions.contains_key(action) {
                    let says = format!("there is no action {action}");
                    wrong(format!("{at}/actions/{i}"), &says);
                }
            }
            let (content, circle) = self.content(name);
            if circle {
                wrong(format!("{at}/includes"), "includes itself in the end");
            }
            match role.everyone {
                Some(false) => wrong(format!("{at}/everyone"), "must be true, or left out"),
                None => {}
                Some(true) => {
                    for name in &content {
                        let much = self.actions.get(name).is_some_and(|a| {
                            matches!(a.level, Level::Manage)
                                || a.proof.is_some()
                                || a.person_only == Some(true)
                        });
                        if much {
                            let says =
                                format!("{name} is too much for everyone who may use the program");
                            wrong(format!("{at}/everyone"), &says);
                        }
                    }
                }
            }
        }
        let above = |name: &str| self.things.get(name).map(|t| t.lies_in.as_slice());
        for (name, thing) in &self.things {
            let at = format!("/things/{name}");
            if thing.title.is_empty() {
                wrong(format!("{at}/title"), "is empty");
            }
            for (i, other) in thing.lies_in.iter().enumerate() {
                if !self.things.contains_key(other) {
                    let says = format!("there is no thing {other}");
                    wrong(format!("{at}/in/{i}"), &says);
                }
            }
            if reached(name, above).1 {
                wrong(format!("{at}/in"), "lies in itself in the end");
            }
        }
        for (old, new) in &self.renamed {
            let at = format!("/renamed/{old}");
            if self.actions.contains_key(old) {
                wrong(at.clone(), "this action still exists");
            }
            if !self.actions.contains_key(new) {
                wrong(at, &format!("there is no action {new}"));
            }
        }
        all
    }

    /// What a role contains, and whether it includes itself in the end.
    fn content(&self, role: &str) -> (BTreeSet<String>, bool) {
        let next = |name: &str| self.roles.get(name).map(|r| r.includes.as_slice());
        let (roles, circle) = reached(role, next);
        let roles = roles.iter().filter_map(|name| self.roles.get(*name));
        let actions = roles.flat_map(|r| r.actions.iter().cloned());
        (actions.collect(), circle)
    }
}

/// Everything that is reached from a name, with it, and whether it is reached
/// again itself.
fn reached<'a>(
    from: &'a str,
    next: impl Fn(&str) -> Option<&'a [String]>,
) -> (BTreeSet<&'a str>, bool) {
    let mut seen = BTreeSet::from([from]);
    let (mut open, mut circle) = (vec![from], false);
    while let Some(name) = open.pop() {
        for other in next(name).unwrap_or_default() {
            circle |= other == from;
            if seen.insert(other) {
                open.push(other);
            }
        }
    }
    (seen, circle)
}
