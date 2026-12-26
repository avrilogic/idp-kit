//! A second opinion: the same rights, written as policies of Cedar, say yes
//! where `idp-rights` says yes, and nowhere else.

#[path = "../../tests/asked/mod.rs"]
mod asked;
mod chance;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write;

use asked::{Case, File, Times, read};
use cedar_policy::{Authorizer, Context, Decision, Entities, EntityUid, PolicySet, Request};
use chance::Chance;
use idp_kit::rights::{
    Bundle, Condition, Factor, Key, Level, Now, Proof, Rights, Thing, What, Who, Whom,
};
use serde_json::{Value, json};

/// The rights as policies. Roles become `permit`, everything else `forbid`.
fn policies(r: &Rights) -> PolicySet {
    let mut p = String::new();
    let mut add = |text: std::fmt::Arguments<'_>| {
        p.write_fmt(text).unwrap();
        p.push('\n');
    };
    let list = |names: &mut dyn Iterator<Item = &String>| {
        let names: Vec<String> = names.map(|n| format!("Action::{n:?}")).collect();
        names.join(", ")
    };
    // What a role names and the program still has.
    let of = |role: &str| {
        let names = r.roles.get(role).into_iter().flatten();
        list(&mut names.filter(|a| r.actions.contains_key(*a)))
    };
    for (sub, grants) in &r.people {
        for g in grants {
            let mut when = vec!["true".to_owned()];
            when.extend(g.until.map(|end| format!("context.time < {end}")));
            let what = match &g.on {
                None => "resource".to_owned(),
                Some(t) => format!("resource in Thing::{:?}", format!("{}:{}", t.kind, t.id)),
            };
            add(format_args!(
                "permit(principal == Person::{sub:?}, action in [{}], {what}) when {{ {} }};",
                of(&g.role),
                when.join(" && ")
            ));
        }
    }
    for role in &r.everyone {
        add(format_args!(
            "permit(principal in Let::\"in\", action in [{}], resource);",
            of(role)
        ));
    }

    add(format_args!(
        "forbid(principal, action, resource) unless {{ resource.well }};"
    ));
    add(format_args!(
        "forbid(principal, action, resource) unless {{ 0 <= context.heard && context.heard <= {} }};",
        r.fresh.other
    ));
    let lately = "!context.by_key && context has signed_in && -60 <= context.signed_in";
    let with = |factor: &Factor| {
        let least = match factor {
            Factor::Password => 1,
            Factor::SecondFactor => 2,
            Factor::Passkey => 3,
        };
        format!("(!context.by_key && context has with && context.with >= {least})")
    };
    for (name, a) in &r.actions {
        let on = if a.on.is_empty() {
            vec![String::new()]
        } else {
            a.on.clone()
        };
        add(format_args!(
            "forbid(principal, action == Action::{name:?}, resource) unless {{ {on:?}.contains(resource.kind) }};"
        ));
        add(format_args!(
            "forbid(principal, action == Action::{name:?}, resource) \
             unless {{ !context.by_key || context.key_all || context.key_actions.contains({name:?}) }};"
        ));
        if a.person_only {
            add(format_args!(
                "forbid(principal, action == Action::{name:?}, resource) when {{ context.by_key }};"
            ));
        }
        if a.level == Level::Manage {
            add(format_args!(
                "forbid(principal, action == Action::{name:?}, resource) when {{ context.heard > {} }};",
                r.fresh.manage
            ));
        }
        if let Some(proof) = a.proof {
            let second = match proof {
                Proof::Again => "true".to_owned(),
                Proof::SecondFactor => with(&Factor::SecondFactor),
            };
            add(format_args!(
                "forbid(principal, action == Action::{name:?}, resource) \
                 unless {{ {lately} && context.signed_in <= 900 && {second} }};"
            ));
        }
    }
    for rule in &r.rules {
        let who = match &rule.who {
            Whom::Everybody => "true".to_owned(),
            Whom::Keys => "context.by_key".to_owned(),
            Whom::People(people) => {
                let people: Vec<String> = people.iter().map(|s| format!("Person::{s:?}")).collect();
                format!("[{}].contains(principal)", people.join(", "))
            }
        };
        let what = match &rule.what {
            What::Everything => "action".to_owned(),
            What::Actions(names) => format!("action in [{}]", list(&mut names.iter())),
            What::From(level) => {
                let mut above = r.actions.iter().filter(|(_, a)| a.level >= *level);
                format!("action in [{}]", list(&mut above.by_ref().map(|(n, _)| n)))
            }
        };
        let mut unless = vec!["false".to_owned()];
        for c in &rule.unless {
            unless.push(match c {
                Condition::With(factor) => with(factor),
                Condition::Within(s) => format!("({lately} && context.signed_in <= {s})"),
                Condition::Network(ranges) => {
                    let mut any = "false".to_owned();
                    for range in ranges {
                        write!(any, " || context.from.isInRange(ip(\"{range}\"))").unwrap();
                    }
                    format!("(context has from && ({any}))")
                }
            });
        }
        add(format_args!(
            "forbid(principal, {what}, resource) when {{ {who} }} unless {{ {} }};",
            unless.join(" || ")
        ));
    }
    p.parse().unwrap_or_else(|e| panic!("{e}\n{p}"))
}

/// Every way in which a kind can lie in others, up to the top, written out.
fn ways(things: &BTreeMap<String, Vec<String>>) -> HashSet<String> {
    fn from(kind: &str, things: &BTreeMap<String, Vec<String>>) -> Vec<String> {
        match things.get(kind) {
            Some(up) if up.is_empty() => vec![kind.to_owned()],
            Some(up) => {
                let ways = up.iter().flat_map(|k| from(k, things));
                ways.map(|w| format!("{kind}>{w}")).collect()
            }
            None => vec![],
        }
    }
    let all = things.keys().flat_map(|k| from(k, things));
    all.chain([String::new()]).collect()
}

/// Whether Cedar says yes.
fn cedar(
    rights: &Rights,
    set: &PolicySet,
    who: &Who<'_>,
    action: &str,
    thing: &[Thing],
    now: &Now,
) -> bool {
    let uid = |kind: &str, id: &str| -> EntityUid { format!("{kind}::{id:?}").parse().unwrap() };
    let named = |t: &Thing| format!("{}:{}", t.kind, t.id);
    let resource = thing.first().map_or_else(|| "whole".to_owned(), named);
    let kinds: Vec<&str> = thing.iter().map(|t| t.kind.as_str()).collect();
    let well =
        ways(&rights.things).contains(&kinds.join(">")) && thing.iter().all(|t| !t.id.is_empty());

    let entity = |kind: &str, id: &str, attrs: Value, parents: Value| json!({ "uid": { "type": kind, "id": id }, "attrs": attrs, "parents": parents });
    let let_in = match rights.people.contains_key(who.sub) {
        true => json!([{ "type": "Let", "id": "in" }]),
        false => json!([]),
    };
    let mut all = vec![entity("Person", who.sub, json!({}), let_in)];
    let mut seen = BTreeSet::new();
    for (i, t) in thing.iter().enumerate() {
        let up = thing
            .get(i + 1)
            .map(|t| json!({ "type": "Thing", "id": named(t) }));
        let attrs = json!({ "kind": t.kind, "well": well });
        assert!(seen.insert(named(t)), "twice in one chain");
        all.push(entity("Thing", &named(t), attrs, up.into_iter().collect()));
    }
    if thing.is_empty() {
        all.push(entity(
            "Thing",
            "whole",
            json!({ "kind": "", "well": well }),
            json!([]),
        ));
    }
    let entities = Entities::from_json_value(Value::Array(all), None).unwrap();

    let mut context = json!({
        "time": now.time, "heard": now.heard, "by_key": who.key.is_some(),
        "key_all": who.key == Some(Key::All),
        "key_actions": match who.key { Some(Key::Only(list)) => json!(list), _ => json!([]) },
    });
    if let Some(from) = now.from {
        // Cedar does not know that one is the other.
        let from = from.to_canonical().to_string();
        context["from"] = json!({ "__extn": { "fn": "ip", "arg": from } });
    }
    if let Some(ago) = now.signed_in {
        context["signed_in"] = json!(ago);
    }
    if let Some(with) = now.with {
        context["with"] = json!(match with {
            Factor::Password => 1,
            Factor::SecondFactor => 2,
            Factor::Passkey => 3,
        });
    }
    let context = Context::from_json_value(context, None).unwrap();
    let request = Request::new(
        uid("Person", who.sub),
        uid("Action", action),
        uid("Thing", &resource),
        context,
        None,
    );
    let said = Authorizer::new().is_authorized(&request.unwrap(), set, &entities);
    // Cedar leaves out a policy that fails, also a forbid. So none may fail.
    let errors: Vec<_> = said.diagnostics().errors().collect();
    assert!(errors.is_empty(), "{errors:?}");
    said.decision() == Decision::Allow
}

/// Asks both. Returns what was asked and answered differently.
fn compare(rights: &Rights, cases: &[Case], times: Times) -> Vec<String> {
    // What a choice means to the policies: that they have nothing else.
    let mut sets = BTreeMap::from([(None, policies(rights))]);
    let mut different = vec![];
    for case in cases {
        let asked = asked::Asked::new(case, times);
        let keys: Vec<&str> = asked.keys.iter().map(String::as_str).collect();
        let who = asked.who(&keys);
        let ours = rights
            .check(&who, &case.action, &asked.thing, &asked.now)
            .is_yes();
        let set = sets.entry(case.chosen.as_deref()).or_insert_with(|| {
            let chosen = case.chosen.as_deref().unwrap_or_default();
            policies(&asked::narrowed(rights, chosen))
        });
        if cedar(rights, set, &who, &case.action, &asked.thing, &asked.now) != ours {
            different.push(format!("{}: we say {ours}, Cedar does not", case.says));
        }
    }
    different
}

#[test]
fn the_cases() {
    let File {
        bundle, now, cases, ..
    } = read("rights");
    let rights = Bundle::read(bundle.get().as_bytes()).unwrap().rights;
    let different = compare(&rights, &cases, now);
    assert!(different.is_empty(), "{different:#?}");
}

/// Made up by chance. The first of them are kept in a file that the Go module
/// answers as well.
/// After a change of what is right: `UPDATE=1 cargo test -p against-cedar`.
#[test]
fn ten_thousand_by_chance() {
    const BUNDLES: u64 = 200;
    const QUESTIONS: usize = 50;
    const KEPT: u64 = 40;
    let mut file = String::from("[\n");
    let mut answers: BTreeMap<String, usize> = BTreeMap::new();
    let mut different = vec![];
    for seed in 1..=BUNDLES {
        let c = &mut Chance::new(seed);
        let bundle = chance::bundle(c);
        let rights = Bundle::read(bundle.to_string().as_bytes()).unwrap().rights;
        let mut lines = vec![];
        let mut cases = vec![];
        for n in 1..=QUESTIONS {
            let mut q = chance::question(c, &bundle);
            q["says"] = json!(format!("{seed}.{n}"));
            q["is"] = json!("");
            let case: Case = serde_json::from_value(q.clone()).unwrap();
            let said = case.ask(&rights, NEVER).to_string();
            q["is"] = json!(said);
            let kind = said.split(':').take(2).collect::<Vec<_>>().join(":");
            let kind = if said.starts_with("yes") {
                "yes".to_owned()
            } else {
                kind
            };
            *answers.entry(kind).or_default() += 1;
            lines.push(q.to_string());
            cases.push(case);
        }
        different.extend(compare(&rights, &cases, NEVER));
        if seed > KEPT {
            continue;
        }
        let end = if seed == KEPT { "" } else { "," };
        writeln!(
            file,
            "{{\"bundle\":{bundle},\n\"now\":{{\"time\":0,\"heard\":0}},\n\"cases\":[\n{}\n]}}{end}",
            lines.join(",\n")
        )
        .unwrap();
    }
    file.push_str("]\n");
    println!("{answers:?}");
    assert!(
        different.is_empty(),
        "{} different: {different:#?}",
        different.len()
    );
    // Chance has to reach every answer often enough to mean something.
    assert_eq!(answers.len(), 14, "{answers:?}");
    assert!(answers.values().all(|n| *n >= 20), "{answers:?}");

    let path = format!(
        "{}/../../cases/rights-by-chance.json",
        env!("CARGO_MANIFEST_DIR")
    );
    if std::env::var_os("UPDATE").is_some() {
        std::fs::write(&path, &file).unwrap();
    }
    let kept = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        kept == file,
        "cases/rights-by-chance.json is of yesterday: UPDATE=1"
    );
}

/// A question by chance says everything itself.
const NEVER: Times = Times {
    time: 0,
    heard: 0,
    from: None,
    signed_in: None,
    with: None,
};
