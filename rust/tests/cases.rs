//! The cases of `cases/`, which the Go module passes as well.

use std::collections::BTreeMap;
use std::fs;
use std::time::Duration;

use idp_kit::rights::Factor;
use idp_kit::testing::{Switches, TestProvider};
use idp_kit::{Kind, Person, Provider, Refusal, Settings, Trip, Wish, own_path};
use serde::Deserialize;
use serde::de::DeserializeOwned;

const BACK: &str = "http://localhost/back";

fn cases<T: DeserializeOwned>(file: &str) -> Vec<T> {
    let path = format!("{}/../cases/{file}.json", env!("CARGO_MANIFEST_DIR"));
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let all: Vec<T> = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"));
    assert!(!all.is_empty());
    all
}

/// One case against a provider and a service of its own.
async fn run(wish: Wish, switches: Switches) -> (String, Result<Person, Refusal>) {
    let there = TestProvider::start().await;
    there.set(switches);
    let provider = Provider::new(there.settings(BACK)).unwrap();
    let (address, trip) = match provider.begin(wish).await {
        Ok(begun) => begun,
        Err(refusal) => return (String::new(), Err(refusal)),
    };
    let query = there.visit(&address).await;
    let person = provider.finish(&trip, &query).await;
    assert!(there.asked("/token") <= 1, "a code works once");
    (address, person)
}

fn outcome(result: &Result<Person, Refusal>) -> &'static str {
    match result {
        Ok(_) => "ok",
        Err(r) => match r.kind {
            Kind::Cancelled => "cancelled",
            Kind::Unavailable => "unavailable",
            Kind::Invalid => "invalid",
            Kind::SomebodyElse => "somebody_else",
            Kind::NotEnough => "not_enough",
            Kind::Unconfirmed => "unconfirmed",
        },
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    #[serde(default)]
    switches: Switches,
    want: String,
}

#[tokio::test]
async fn tokens_and_answers() {
    for file in ["tokens", "answers"] {
        for case in cases::<Case>(file) {
            let (_, result) = run(Wish::SignIn, case.switches).await;
            assert_eq!(
                outcome(&result),
                case.want,
                "{file}: {}: {result:?}",
                case.name
            );
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Discovery {
    name: String,
    #[serde(default)]
    wish: String,
    #[serde(default)]
    switches: Switches,
    prompt: Option<String>,
    want: String,
}

#[tokio::test]
async fn discovery() {
    for case in cases::<Discovery>("discovery") {
        let wish = match case.wish.as_str() {
            "sign_up" => Wish::SignUp,
            "again" => Wish::Again,
            _ => Wish::SignIn,
        };
        let (address, result) = run(wish, case.switches).await;
        let name = format!("{} ({}): {result:?}", case.name, case.wish);
        assert_eq!(outcome(&result), case.want, "{name}");
        if case.want == "ok" {
            let address = url::Url::parse(&address).unwrap();
            let sent = address.query_pairs().find(|(name, _)| name == "prompt");
            assert_eq!(sent.map(|(_, v)| v.into_owned()), case.prompt, "{name}");
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct People {
    name: String,
    switches: Switches,
    person: Named,
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Named {
    subject: String,
    email: String,
    name: String,
    // Not every case is about these.
    username: Option<String>,
    session: Option<String>,
    with: Option<Vec<String>>,
}

#[tokio::test]
async fn people() {
    for case in cases::<People>("people") {
        let (_, result) = run(Wish::SignIn, case.switches).await;
        let person = result.unwrap_or_else(|e| panic!("{}: {e}", case.name));
        assert!(person.issuer.starts_with("http://127.0.0.1:"));
        let username = person.username.unwrap_or_default();
        let named = Named {
            subject: person.subject,
            email: person.email.unwrap_or_default(),
            name: person.name.unwrap_or_default(),
            username: case.person.username.as_ref().map(|_| username),
            session: case.person.session.as_ref().map(|_| person.session),
            with: case.person.with.as_ref().map(|_| person.with),
        };
        assert_eq!(named, case.person, "{}", case.name);
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proving {
    name: String,
    needed: String,
    #[serde(default)]
    switches: Switches,
    asks: Option<BTreeMap<String, String>>,
    want: String,
    with: Option<String>,
}

#[tokio::test]
async fn proving() {
    for case in cases::<Proving>("proving") {
        let there = TestProvider::start().await;
        there.set(case.switches);
        let provider = Provider::new(there.settings(BACK)).unwrap();
        let needed = case.needed.parse().unwrap();
        let (address, trip) = provider.prove(needed, "sub-1").await.unwrap();
        if let Some(asks) = case.asks {
            let address = url::Url::parse(&address).unwrap();
            let sent = address.query_pairs().into_owned();
            let own = ["prompt", "max_age", "acr_values"];
            let sent = sent.filter(|(name, _)| own.contains(&name.as_str()));
            assert_eq!(sent.collect::<BTreeMap<_, _>>(), asks, "{}", case.name);
        }
        // As it comes out of the program's store.
        let trip = serde_json::to_string(&trip).unwrap();
        let trip = serde_json::from_str(&trip).unwrap();
        let query = there.visit(&address).await;
        let result = provider.finish(&trip, &query).await;
        let name = format!("{}: {result:?}", case.name);
        assert_eq!(outcome(&result), case.want, "{name}");
        let Ok(person) = result else { continue };
        let now = person.signed_in.now("192.0.2.7".parse().ok());
        assert!(needed.is_met(&now) && now.from.is_some(), "{name}");
        let with = match now.with {
            None => "",
            Some(Factor::Password) => "password",
            Some(Factor::SecondFactor) => "second_factor",
            Some(Factor::Passkey) => "passkey",
        };
        assert_eq!(Some(with), case.with.as_deref(), "{name}");
    }
    // A trip that was kept before there was anything to prove.
    let old: Trip = serde_json::from_str(r#"{"state":"a","nonce":"b","verifier":"c"}"#).unwrap();
    assert!(old.proves.is_none());
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Path {
    next: String,
    want: String,
}

#[test]
fn paths() {
    for case in cases::<Path>("paths") {
        assert_eq!(own_path(&case.next), case.want, "{:?}", case.next);
    }
    assert_eq!(own_path(&format!("/{}", "a".repeat(2000))), "/");
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Set {
    name: String,
    issuer: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    redirect: Option<String>,
    wrong: String,
}

#[test]
fn settings() {
    for case in cases::<Set>("settings") {
        let or = |given: Option<String>, usual: &str| given.unwrap_or(usual.to_owned());
        let result = Provider::new(Settings {
            issuer: or(case.issuer, "https://id.example"),
            client_id: or(case.client_id, "service"),
            client_secret: or(case.client_secret, "secret").into(),
            redirect: or(case.redirect, "https://service.example/auth/idp/callback"),
        });
        match result {
            Ok(_) => assert_eq!(case.wrong, "", "{}", case.name),
            Err(e) => {
                let right = !case.wrong.is_empty() && e.to_string().starts_with(&case.wrong);
                assert!(right, "{}: {e}", case.name);
            }
        }
    }
}

/// Lets time pass for the memory of the kit; the network needs the real clock.
async fn later(seconds: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
}

async fn sign_in(there: &TestProvider, provider: &Provider) -> Result<Person, Refusal> {
    let (address, trip) = provider.begin(Wish::SignIn).await?;
    provider.finish(&trip, &there.visit(&address).await).await
}

#[tokio::test]
async fn a_new_key_is_fetched_but_not_all_the_time() {
    let there = TestProvider::start().await;
    let provider = Provider::new(there.settings(BACK)).unwrap();
    sign_in(&there, &provider).await.unwrap();
    sign_in(&there, &provider).await.unwrap();
    assert_eq!(there.asked("/keys"), 1);

    there.change_key();
    let refused = sign_in(&there, &provider).await.unwrap_err();
    assert_eq!((refused.kind, there.asked("/keys")), (Kind::Invalid, 1));
    later(31).await;
    sign_in(&there, &provider).await.unwrap();
    assert_eq!(there.asked("/keys"), 2);
    assert_eq!(there.asked("/.well-known/openid-configuration"), 1);

    // Everything is looked up again after an hour: a key may be withdrawn.
    later(3601).await;
    sign_in(&there, &provider).await.unwrap();
    assert_eq!(there.asked("/keys"), 3);
    assert_eq!(there.asked("/.well-known/openid-configuration"), 2);
}

#[tokio::test]
async fn a_dead_provider_is_asked_once() {
    let there = TestProvider::start().await;
    let provider = std::sync::Arc::new(Provider::new(there.settings(BACK)).unwrap());
    let down = Switches {
        down: true,
        ..Switches::default()
    };
    there.set(down);
    let mut all = tokio::task::JoinSet::new();
    for _ in 0..50 {
        let provider = provider.clone();
        all.spawn(async move { provider.begin(Wish::SignIn).await.map(drop) });
    }
    while let Some(result) = all.join_next().await {
        assert_eq!(result.unwrap().unwrap_err().kind, Kind::Unavailable);
    }
    assert_eq!(there.asked("/.well-known/openid-configuration"), 1);

    there.set(Switches::default());
    later(11).await;
    sign_in(&there, &provider).await.unwrap();
}

#[tokio::test]
async fn the_answer_names_everything_once_and_works_once() {
    let there = TestProvider::start().await;
    let provider = Provider::new(there.settings(BACK)).unwrap();
    let (address, trip) = provider.begin(Wish::SignIn).await.unwrap();
    let query = there.visit(&address).await;
    let twice = provider.finish(&trip, &format!("{query}&code=x")).await;
    assert_eq!(twice.unwrap_err().kind, Kind::Invalid);
    assert_eq!(there.asked("/token"), 0);

    provider.finish(&trip, &query).await.unwrap();
    let again = provider.finish(&trip, &query).await;
    assert_eq!(again.unwrap_err().kind, Kind::Invalid);
}
