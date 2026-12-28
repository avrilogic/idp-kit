//! What the provider for tests says about rights. It takes every manifest at
//! once, and gives the roles that the test gives.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use super::{CLIENT_ID, CLIENT_SECRET, Common, Shared, TestProvider, pairs, programs, say};
use crate::guard::{Log, Manifest, Mode, Settings};
use crate::rights::{Level, Proof};

pub(super) const MANIFEST: &str = "/permissions/manifest";
pub(super) const BUNDLE: &str = "/permissions/bundle";

/// An answer that stands in for the right one.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Says {
    /// Its status.
    pub status: u16,
    /// Its body.
    #[serde(default)]
    pub body: Value,
}

/// What the test gave.
#[derive(Default)]
pub(super) struct Given {
    manifest: Option<Manifest>,
    people: BTreeMap<String, Vec<String>>,
    version: i64,
    pub said: HashMap<&'static str, HashMap<String, String>>,
}

impl TestProvider {
    /// Settings of a [guard](crate::guard::Guard) that asks it.
    pub fn guard(&self, mode: Mode, log: Log) -> Settings {
        Settings {
            address: self.shared().issuer.clone(),
            client_id: CLIENT_ID.into(),
            client_secret: CLIENT_SECRET.into(),
            ca: None,
            mode,
            log,
        }
    }

    /// Lets somebody in, with these roles and no others from now on.
    pub fn give(&self, sub: &str, roles: &[&str]) {
        let roles = roles.iter().map(|r| (*r).to_owned()).collect();
        self.shared().given.people.insert(sub.to_owned(), roles);
        self.ring();
    }

    /// Lets somebody in no more.
    pub fn take(&self, sub: &str) {
        self.shared().given.people.remove(sub);
        self.ring();
    }

    /// What a program sent last to `/permissions/manifest`,
    /// `/permissions/bundle`, `/par`, `/oauth/challenge` or `/oauth/password`.
    /// For `/authorize` it is the request, pushed or not.
    pub fn said(&self, path: &str) -> HashMap<String, String> {
        let shared = self.shared();
        shared.given.said.get(path).cloned().unwrap_or_default()
    }

    pub(super) fn ring(&self) {
        let mut shared = self.shared();
        shared.given.version += 1;
        shared.bell.send_modify(|n| *n += 1);
    }
}

impl Shared {
    /// Counts a form, and keeps it for [`TestProvider::said`].
    pub(super) fn hears(&mut self, path: &'static str, body: &str) -> HashMap<String, String> {
        let form = pairs(body);
        self.count(path);
        self.given.said.insert(path, form.clone());
        form
    }

    /// What goes wrong before anybody looks at the question. The outer none:
    /// nothing. The inner: there is no answer.
    pub(super) fn astray(&self, says: Option<&Says>) -> Option<Option<Response>> {
        if self.switches.silent {
            return Some(None);
        }
        if self.switches.down {
            return Some(Some(StatusCode::BAD_GATEWAY.into_response()));
        }
        let says = says?;
        let status = StatusCode::from_u16(says.status).expect("a status");
        Some(Some(say(status, &self.fill(&says.body))))
    }

    /// The same, or it is not the program that it knows.
    pub(super) fn wrong(
        &mut self,
        headers: &HeaderMap,
        form: &HashMap<String, String>,
        says: Option<&Says>,
    ) -> Option<Option<Response>> {
        let astray = self.astray(says);
        if astray.is_some() || self.knows(headers, form) {
            return astray;
        }
        let body = json!({ "error": "invalid_client" });
        Some(Some(say(StatusCode::UNAUTHORIZED, &body)))
    }

    fn bundle(&self, reads: i64) -> Option<Map<String, Value>> {
        let manifest = self.given.manifest.as_ref()?;
        let rights = manifest.rights();
        let actions = rights.actions.iter().map(|(name, a)| {
            let mut action = Map::new();
            let level = match a.level {
                Level::Read => "read",
                Level::Change => "change",
                Level::Manage => "manage",
            };
            action.insert("level".into(), json!(level));
            if !a.on.is_empty() {
                action.insert("on".into(), json!(a.on));
            }
            if let Some(proof) = a.proof {
                let again = proof == Proof::Again;
                let proof = if again { "again" } else { "second_factor" };
                action.insert("proof".into(), json!(proof));
            }
            if a.person_only {
                action.insert("person_only".into(), json!(true));
            }
            (name.clone(), Value::Object(action))
        });
        let people = self.given.people.iter().map(|(sub, roles)| {
            let grants = roles.iter();
            let grant = |role| json!({ "id": format!("{sub}-{role}"), "role": role });
            (sub.clone(), grants.map(grant).collect::<Value>())
        });
        let bundle = json!({
            "format": 1,
            "program": CLIENT_ID,
            "epoch": 1,
            "version": self.given.version,
            "manifest": 1,
            "fresh": { "manage": 900, "other": 86400 },
            "help": ["Ada"],
            "actions": actions.collect::<Map<_, _>>(),
            "things": rights.things,
            "roles": rights.roles,
            "everyone": rights.everyone,
            "people": people.collect::<Map<_, _>>(),
            "rules": [],
        });
        let Value::Object(mut bundle) = bundle else {
            return None;
        };
        if reads >= 2 && !self.switches.format_1 {
            bundle["format"] = json!(2);
            bundle.insert("keys".into(), self.machines.wire());
            if reads >= 3 {
                bundle["format"] = json!(3);
                bundle.insert("audience".into(), json!(programs::audience(self)));
                bundle.insert("programs".into(), self.programs.wire());
            }
        }
        self.change(&mut bundle, &self.switches.rights);
        Some(bundle)
    }
}

pub(super) async fn late(shared: &Common, answer: Option<Response>) -> Response {
    let slow = shared.lock().expect("nobody panics here").switches.slow;
    tokio::time::sleep(Duration::from_millis(slow)).await;
    match answer {
        Some(answer) => answer,
        None => std::future::pending().await,
    }
}

pub(super) async fn manifest(
    State(shared): State<Common>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let answer = {
        let mut shared = shared.lock().expect("nobody panics here");
        shared.count(MANIFEST);
        let form = pairs(&body);
        let text = form.get("manifest").cloned().unwrap_or_default();
        shared.given.said.insert(MANIFEST, form.clone());
        let says = shared.switches.manifest_says.clone();
        match shared.wrong(&headers, &form, says.as_ref()) {
            Some(wrong) => wrong,
            None => Some(match Manifest::read(&text) {
                Err(e) => {
                    let errors = json!([{ "at": "", "says": e.to_string() }]);
                    let body = json!({ "errors": errors });
                    say(StatusCode::UNPROCESSABLE_ENTITY, &body)
                }
                Ok(manifest) => {
                    let sent: Value = serde_json::from_str(&text).expect("it was read before");
                    shared.given.manifest = Some(manifest);
                    shared.given.version += 1;
                    shared.bell.send_modify(|n| *n += 1);
                    let body = json!({ "state": "accepted", "version": sent["version"] });
                    say(StatusCode::OK, &body)
                }
            }),
        }
    };
    late(&shared, answer).await
}

pub(super) async fn bundle(
    State(shared): State<Common>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let form = pairs(&body);
    let wait = form.get("wait").and_then(|w| w.parse().ok()).unwrap_or(0);
    let until = Instant::now() + Duration::from_secs(wait);
    let have = form.get("have").cloned();
    let reads = form.get("reads").and_then(|r| r.parse().ok()).unwrap_or(1);
    let mut ear = {
        let mut shared = shared.lock().expect("nobody panics here");
        shared.count(BUNDLE);
        shared.given.said.insert(BUNDLE, form.clone());
        shared.bell.subscribe()
    };
    let (mut over, mut known) = (false, false);
    let answer = loop {
        {
            let mut shared = shared.lock().expect("nobody panics here");
            let says = shared.switches.rights_says.clone();
            // What a program signed is good for one look.
            if !known || says.is_some() || shared.switches.down || shared.switches.silent {
                if let Some(wrong) = shared.wrong(&headers, &form, says.as_ref()) {
                    break wrong;
                }
                if !known {
                    let used = |name: &str| {
                        let ids = form.get(name).map(String::as_str).unwrap_or_default();
                        ids.split_whitespace().map(str::to_owned)
                    };
                    shared.machines.used.extend(used("used"));
                    shared.programs.used.extend(used("programs_used"));
                }
                known = true;
            }
            let Some(bundle) = shared.bundle(reads) else {
                let body = json!({ "error": "no manifest is accepted yet" });
                break Some(say(StatusCode::NOT_FOUND, &body));
            };
            let at = format!("{}.{}", bundle["epoch"], bundle["version"]);
            if have.as_ref() != Some(&at) {
                break Some(say(StatusCode::OK, &Value::Object(bundle)));
            }
            if over {
                break Some((StatusCode::NO_CONTENT, [("idp-bundle", at)]).into_response());
            }
        }
        over = tokio::time::timeout_at(until, ear.changed()).await.is_err();
    };
    late(&shared, answer).await
}
