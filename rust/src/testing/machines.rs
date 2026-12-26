//! The keys that people made at the provider for tests, for agents and scripts.

use std::collections::BTreeMap;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use rand::RngExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{Common, TestProvider, now, say};
use crate::guard::token::{self, Sort};

pub(super) const AGENTS: &str = "/.well-known/oauth-authorization-server/agents";

/// What somebody made a key for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MachineKey {
    /// Whose it is.
    pub sub: String,
    /// What they call it.
    pub name: String,
    /// An AI works with it, not a script.
    pub agent: bool,
    /// All that it was made for.
    pub actions: Vec<String>,
    /// Until then it is good, in seconds since 1970. None: it does not end by
    /// itself.
    pub until: Option<i64>,
}

#[derive(Default)]
pub(super) struct Machines {
    keys: BTreeMap<String, (MachineKey, Vec<Secret>)>,
    pub used: Vec<String>,
}

struct Secret {
    hash: String,
    until: Option<i64>,
}

fn hash(text: &str) -> String {
    let hash = Sha256::digest(text);
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn write(sort: Sort, id: &str) -> String {
    token::write(sort, id, &rand::rng().random())
}

fn read(text: &str) -> (Sort, &str) {
    token::read(text).expect("a key")
}

impl Machines {
    /// How the bundle says it.
    pub fn wire(&self) -> Value {
        let with = |mut said: Value, until: Option<i64>| {
            if let Some(until) = until {
                said["until"] = json!(until);
            }
            said
        };
        let keys = self.keys.iter().map(|(id, (key, secrets))| {
            let secrets = secrets.iter();
            let secrets = secrets.map(|one| with(json!({ "hash": one.hash }), one.until));
            let said = json!({
                "sub": key.sub,
                "name": key.name,
                "agent": key.agent,
                "actions": key.actions,
                "secrets": secrets.collect::<Value>(),
            });
            (id.clone(), with(said, key.until))
        });
        Value::Object(keys.collect())
    }
}

impl TestProvider {
    fn makes(&self, change: impl FnOnce(&mut Machines)) {
        change(&mut self.shared().machines);
        self.ring();
    }

    fn key(&self, sort: Sort, key: MachineKey) -> String {
        let id: String = (0..32)
            .map(|_| char::from_digit(rand::rng().random_range(0..16), 16).expect("a digit"))
            .collect();
        let text = write(sort, &id);
        let secret = Secret {
            hash: hash(&text),
            until: None,
        };
        self.makes(|all| {
            all.keys.insert(id, (key, vec![secret]));
        });
        text
    }

    /// Makes a key for this program, as its owner does it at idp, and shows it
    /// once.
    pub fn make_key(&self, key: MachineKey) -> String {
        self.key(Sort::Key, key)
    }

    /// An app connects itself, and somebody says yes to it at idp. It gets a token
    /// for the program, and one that is good at idp alone.
    pub fn connect(&self, key: MachineKey) -> (String, String) {
        let access = self.key(Sort::Access, key);
        let refresh = write(Sort::Refresh, read(&access).1);
        (access, refresh)
    }

    /// Gives the key another text. The one before is good for so long.
    pub fn new_secret(&self, text: &str, keep: Duration) -> String {
        let (sort, id) = read(text);
        let fresh = write(sort, id);
        let mut secrets = vec![Secret {
            hash: hash(&fresh),
            until: None,
        }];
        if !keep.is_zero() {
            secrets.push(Secret {
                hash: hash(text),
                until: Some(now() + keep.as_secs() as i64),
            });
        }
        self.makes(|all| all.keys.get_mut(id).expect("a key").1 = secrets);
        fresh
    }

    /// Ends the key with this text, at once.
    pub fn end_key(&self, text: &str) {
        self.makes(|all| {
            all.keys.remove(read(text).1);
        });
    }

    /// The ids of the keys that a program said were used, in the order in which it
    /// did, each time.
    pub fn used(&self) -> Vec<String> {
        self.shared().machines.used.clone()
    }
}

/// What an app reads that found the way here from a 401 of the program. What comes
/// after it is between the app and idp: [`TestProvider::connect`].
pub(super) async fn about(State(shared): State<Common>) -> Response {
    let mut shared = shared.lock().expect("nobody panics here");
    shared.count(AGENTS);
    let issuer = format!("{}/agents", shared.issuer);
    say(
        StatusCode::OK,
        &json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "revocation_endpoint": format!("{issuer}/revoke"),
            "code_challenge_methods_supported": ["S256"],
            "client_id_metadata_document_supported": true,
            "token_endpoint_auth_methods_supported": ["none"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "scopes_supported": ["read", "change"],
            "authorization_response_iss_parameter_supported": true,
        }),
    )
}
