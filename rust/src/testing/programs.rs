//! Other programs at the provider for tests, that come for themselves.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use super::{CLIENT_ID, Shared, TestProvider};
use crate::key::OwnKey;

#[derive(Default)]
pub(super) struct Programs {
    all: BTreeMap<String, Other>,
    pub used: Vec<String>,
}

struct Other {
    key: OwnKey,
    roles: Vec<String>,
}

impl Other {
    fn new(roles: Vec<String>) -> Other {
        let key = OwnKey::new().expect("a key");
        Other { key, roles }
    }
}

impl Programs {
    /// How the bundle says it.
    pub fn wire(&self) -> Value {
        let all = self.all.iter().map(|(id, other)| {
            let grant = |role| json!({ "id": format!("{id}-{role}"), "role": role });
            let roles: Value = other.roles.iter().map(grant).collect();
            let known = json!({ "name": id, "keys": [other.key.public()], "roles": roles });
            (id.clone(), known)
        });
        Value::Object(Map::from_iter(all))
    }
}

/// How a program is called in what others sign for it.
pub(super) fn audience(shared: &Shared) -> String {
    format!("{}/programs/{CLIENT_ID}", shared.issuer)
}

impl TestProvider {
    /// Gives another program, that is called by its id, these roles in this one,
    /// and no others from now on.
    pub fn give_program(&self, id: &str, roles: &[&str]) {
        let roles = roles.iter().map(|r| (*r).to_owned()).collect();
        let mut shared = self.shared();
        match shared.programs.all.get_mut(id) {
            Some(other) => other.roles = roles,
            None => drop(shared.programs.all.insert(id.into(), Other::new(roles))),
        }
        drop(shared);
        self.ring();
    }

    /// Takes them all, and with them the program.
    pub fn take_program(&self, id: &str) {
        self.shared().programs.all.remove(id);
        self.ring();
    }

    /// The other program is connected anew: it has another key, and the same
    /// roles.
    pub fn connect_program_anew(&self, id: &str) {
        let mut shared = self.shared();
        let other = shared.programs.all.get_mut(id);
        other.expect("a program with a role").key = OwnKey::new().expect("a key");
        drop(shared);
        self.ring();
    }

    /// What the other program sends to this one as `Authorization`, for one call.
    pub fn proof(&self, id: &str) -> String {
        let shared = self.shared();
        let other = shared.programs.all.get(id).expect("a program with a role");
        let proof = other.key.for_program(id, &audience(&shared));
        format!("Bearer {}", proof.expect("a proof"))
    }

    /// The ids of the programs that this one said have come, in the order in which
    /// it did, each time.
    pub fn programs_used(&self) -> Vec<String> {
        self.shared().programs.used.clone()
    }
}
