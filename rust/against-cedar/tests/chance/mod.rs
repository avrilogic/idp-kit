//! Rights and questions made up by chance, always the same ones.

use serde_json::{Map, Value, json};

/// Numbers by chance from a seed (xorshift64*).
pub struct Chance(u64);

impl Chance {
    pub fn new(seed: u64) -> Self {
        Chance(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let n = n as u64;
        ((self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) % n) as usize
    }

    /// So many times of a hundred.
    fn now_and_then(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    fn one<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())]
    }

    fn some<T: Copy>(&mut self, of: &[T], percent: usize) -> Vec<T> {
        let mut found = of.to_vec();
        found.retain(|_| self.now_and_then(percent));
        found
    }
}

const TIME: i64 = 1_800_000_000;
const PEOPLE: [&str; 6] = ["ada", "bob", "cleo", "dan", "eve", "finn"];
const PROGRAMS: [&str; 3] = ["ada", "digest", "scribe"];
const ACTIONS: [&str; 7] = [
    "a.read", "a.edit", "b.read", "b.drop", "c.run", "c.rule", "d.old",
];
const ROLES: [&str; 5] = ["reader", "editor", "admin", "own:x", "gone"];
/// `box` lies in nothing, `book` in a box, `page` in a book or a box.
const CHAINS: [&[&str]; 9] = [
    &[],
    &["box:1"],
    &["box:2"],
    &["book:1", "box:1"],
    &["book:2", "box:2"],
    &["page:1", "book:1", "box:1"],
    &["page:2", "box:2"],
    // These are wrong.
    &["page:1", "book:1"],
    &["box:1", "book:1"],
];
const RANGES: [&str; 4] = [
    "192.168.0.0/16",
    "10.1.0.0/16",
    "10.1.2.3/32",
    "2001:db8::/32",
];
const PLACES: [&str; 6] = [
    "192.168.1.9",
    "10.1.2.3",
    "10.1.9.9",
    "203.0.113.7",
    "::ffff:10.1.2.3",
    "2001:db8::5",
];

/// Rights with everything there is, though not always.
pub fn bundle(c: &mut Chance) -> Value {
    let mut actions = Map::new();
    for name in ACTIONS {
        // Now and then one is missing that the roles still name.
        if name == "d.old" || c.now_and_then(4) {
            continue;
        }
        let mut a = json!({ "level": c.one(&["read", "read", "change", "change", "manage"]) });
        if c.now_and_then(55) {
            let on = c.some(&["box", "book", "page"], 70);
            if !on.is_empty() {
                a["on"] = json!(on);
            }
        }
        if c.now_and_then(20) {
            a["proof"] = json!(c.one(&["again", "second_factor"]));
        }
        if c.now_and_then(12) {
            a["person_only"] = json!(true);
        }
        actions.insert(name.into(), a);
    }
    let mut roles = Map::new();
    for role in ROLES.iter().filter(|r| **r != "gone") {
        roles.insert((*role).into(), json!(c.some(&ACTIONS, 50)));
    }
    let (mut people, mut programs) = (Map::new(), Map::new());
    let mut n = 0;
    for who in PEOPLE {
        if !c.now_and_then(12) {
            people.insert(who.into(), json!(given(c, &mut n)));
        }
    }
    for id in PROGRAMS {
        if !c.now_and_then(12) {
            let known = json!({ "name": id, "keys": [], "roles": given(c, &mut n) });
            programs.insert(id.into(), known);
        }
    }
    let mut rules = vec![];
    for n in 1..=c.below(4) {
        let who = match c.below(4) {
            0 => json!("keys"),
            1 => json!({ "people": c.some(&PEOPLE, 40) }),
            _ => json!("everybody"),
        };
        let what = match c.below(5) {
            0 => json!({ "everything": true }),
            1 | 2 => json!({ "level": c.one(&["change", "manage"]) }),
            _ => json!({ "actions": c.some(&ACTIONS, 35) }),
        };
        let mut unless = vec![];
        if c.now_and_then(55) {
            unless.push(json!({ "network": c.some(&RANGES, 50) }));
        }
        if c.now_and_then(35) {
            unless.push(json!({ "signed_in_with": c.one(&["second_factor", "passkey"]) }));
        }
        if c.now_and_then(30) {
            unless.push(json!({ "signed_in_within": c.one(&[60, 900]) }));
        }
        rules.push(json!({ "id": format!("r{n}"), "who": who, "what": what, "unless": unless }));
    }
    json!({
        "format": 3, "program": "p", "audience": "p", "keys": {}, "epoch": 1, "version": 1, "manifest": 1,
        "fresh": { "manage": 900, "other": 86400 },
        "actions": actions,
        "things": { "box": [], "book": ["box"], "page": ["book", "box"] },
        "roles": roles,
        "everyone": c.some(&["reader", "own:x"], 40),
        "people": people,
        "programs": programs,
        "rules": rules
    })
}

fn given(c: &mut Chance, n: &mut usize) -> Vec<Value> {
    let mut grants = vec![];
    for _ in 0..c.below(4) {
        *n += 1;
        let mut g = json!({ "id": format!("g{n}"), "role": c.one(&ROLES) });
        if c.now_and_then(25) {
            g["until"] = json!(TIME + c.one(&[-1, 0, 1, 1000]));
        }
        if c.now_and_then(40) {
            let kind = c.one(&["box", "book", "page"]);
            g["on"] = json!({ "kind": kind, "id": c.one(&["1", "2"]) });
        }
        grants.push(g);
    }
    grants
}

/// A question about them, without its answer.
pub fn question(c: &mut Chance, about: &Value) -> Value {
    let action = if c.now_and_then(3) {
        "e.none"
    } else {
        c.one(&ACTIONS)
    };
    let mut q = json!({ "who": c.one(&PEOPLE), "action": action });
    // Mostly asked in the right way: otherwise nearly all answers were the same.
    let on = about["actions"][action]["on"].as_array();
    let fits = |chain: &&&[&str]| match (on, chain.first()) {
        (None, first) => first.is_none(),
        (Some(_), None) => false,
        (Some(on), Some(first)) => on.iter().any(|k| first.split(':').next() == k.as_str()),
    };
    let right: Vec<&[&str]> = CHAINS.iter().filter(fits).copied().collect();
    let chain = if right.is_empty() || c.now_and_then(6) {
        c.one(&CHAINS)
    } else {
        c.one(&right)
    };
    if !chain.is_empty() {
        q["thing"] = json!(chain);
    }
    let program = c.now_and_then(20);
    if program {
        q = json!({ "program": c.one(&PROGRAMS), "action": action });
        if !chain.is_empty() {
            q["thing"] = json!(chain);
        }
    }
    match c.below(6) {
        _ if program => {}
        0 => q["key"] = json!("all"),
        1 => q["key"] = json!(c.some(&ACTIONS, 70)),
        _ => {}
    }
    if !program && c.now_and_then(25) {
        q["chosen"] = json!(c.one(&ROLES));
    }
    let mut now = json!({
        "time": TIME, "heard": c.one(&[0, 5, 5, 5, 5, 5, 5, 900, 901, 86400, 86401, -1]),
    });
    if c.now_and_then(80) {
        now["from"] = json!(c.one(&PLACES));
    }
    if c.now_and_then(85) {
        now["signed_in"] = json!(c.one(&[-61, -60, 0, 30, 60, 61, 900, 901, 9000]));
    }
    if c.now_and_then(85) {
        now["with"] = json!(c.one(&["password", "second_factor", "passkey"]));
    }
    q["now"] = now;
    q
}
