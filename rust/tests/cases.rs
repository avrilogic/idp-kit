//! The cases of `cases/`, which the Go module passes as well.

use std::collections::BTreeMap;
use std::fs;
use std::time::Duration;

use idp_kit::rights::Factor;
use idp_kit::testing::{PASSWORD, Switches, TestProvider};
use idp_kit::{
    Change, Changed, Kind, Moving, Person, Provider, Purpose, Refusal, Settings, Trip, Typed,
    Typing, Wish, own_path,
};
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

fn outcome<T>(result: &Result<T, Refusal>) -> &'static str {
    match result {
        Ok(_) => "ok",
        Err(r) => match r.kind {
            Kind::Cancelled => "cancelled",
            Kind::Unavailable => "unavailable",
            Kind::Invalid => "invalid",
            Kind::SomebodyElse => "somebody_else",
            Kind::NotEnough => "not_enough",
            Kind::Unconfirmed => "unconfirmed",
            Kind::Wrong => "wrong",
            Kind::SlowDown => "slow_down",
            Kind::NotAllowed => "not_allowed",
            Kind::Weak => "weak",
            Kind::NoSession => "no_session",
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
struct Public {
    name: String,
    issuer: Option<String>,
    #[serde(default)]
    wish: String,
    #[serde(default)]
    switches: Switches,
    want: String,
}

/// A provider that a stranger has named leads nowhere inside.
#[tokio::test]
async fn public() {
    for case in cases::<Public>("public") {
        let name = case.name;
        let there = TestProvider::start().await;
        there.set(case.switches);
        let mut settings = there.settings(BACK);
        settings.issuer = case.issuer.unwrap_or(settings.issuer);
        let provider = match Provider::public(settings) {
            Ok(provider) => provider,
            Err(e) => {
                assert_eq!(case.want, "wrong", "{name}: {e}");
                assert!(e.to_string().starts_with("issuer "), "{name}: {e}");
                continue;
            }
        };
        let wish = match case.wish.as_str() {
            "separate" => Wish::Separate {
                subject: "sub-1".into(),
            },
            _ => Wish::SignIn,
        };
        let result = match provider.begin(wish).await {
            Ok((address, trip)) => {
                let query = there.visit(&address).await;
                provider.finish(&trip, &query).await
            }
            Err(refusal) => Err(refusal),
        };
        assert_eq!(outcome(&result), case.want, "{name}: {result:?}");
        // Nobody listens there either, and that would be no reason.
        if let Err(e) = result {
            assert!(e.reason.contains("no public address"), "{name}: {e:?}");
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
    language: Option<String>,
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
            language: person.language,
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

// Accounts from services.

const ADA: &str = "ada@example.org";

/// The reason and the sentence, too.
fn says<T: std::fmt::Debug>(
    name: &str,
    result: &Result<T, Refusal>,
    want: &str,
    reason: &str,
    tell: Option<&str>,
) {
    assert_eq!(outcome(result), want, "{name}: {result:?}");
    if let Err(refusal) = result {
        let said = (refusal.reason.as_str(), refusal.tell.as_deref());
        assert_eq!(said, (reason, tell), "{name}");
    }
}

fn typing(address: &str, password: &str) -> Typing {
    Typing {
        address: address.into(),
        password: password.into(),
        from: "::ffff:192.0.2.7".parse().unwrap(),
        user_agent: Some("Tests/1\r\n".into()),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Types {
    name: String,
    address: Option<String>,
    password: Option<String>,
    /// The password is this one.
    right: Option<String>,
    #[serde(default)]
    switches: Switches,
    want: String,
    #[serde(default)]
    reason: String,
    asked: Option<usize>,
}

#[tokio::test]
async fn typing_here() {
    for case in cases::<Types>("typing") {
        let name = &case.name;
        let there = TestProvider::start().await;
        there.set(case.switches);
        if let Some(right) = &case.right {
            there.set_password(right);
        }
        let provider = Provider::new(there.settings(BACK)).unwrap();
        let address = case.address.as_deref().unwrap_or(ADA);
        let password = case.password.as_deref().unwrap_or(PASSWORD);
        let result = provider.sign_in_here(typing(address, password)).await;
        // The password goes there once.
        let asked = case.asked.unwrap_or(1);
        assert_eq!(there.asked("/oauth/challenge"), asked, "{name}");
        if asked > 0 {
            let said = there.said("/oauth/challenge");
            let said = ["client_ip", "user_agent", "password"].map(|name| said[name].clone());
            assert_eq!(said, ["192.0.2.7", "Tests/1", password], "{name}");
        }
        if let Ok(Typed::Browser {
            address: page,
            trip,
        }) = &result
        {
            assert_eq!(case.want, "browser", "{name}");
            let own = format!("{}/authorize?", there.address());
            assert!(page.starts_with(&own) && !page.contains("ada"), "{page}");
            let person = provider.finish(trip, &there.visit(page).await).await;
            assert_eq!(person.unwrap().subject, "sub-1", "{name}");
            assert_eq!(there.said("/authorize")["login_hint"], address, "{name}");
            continue;
        }
        says(name, &result, &case.want, &case.reason, None);
        if let Ok(Typed::Person { person, .. }) = result {
            assert!(
                person.subject == "sub-1" && !person.session.is_empty(),
                "{name}"
            );
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Changes {
    name: String,
    session: Option<String>,
    current: Option<String>,
    new: Option<String>,
    #[serde(default)]
    switches: Switches,
    want: String,
    #[serde(default)]
    there: String,
    tell: Option<String>,
    #[serde(default)]
    reason: String,
    asked: Option<usize>,
}

async fn signs_in(provider: &Provider, password: &str) -> Result<Person, Refusal> {
    match provider.sign_in_here(typing(ADA, password)).await? {
        Typed::Person { person, .. } => Ok(person),
        Typed::Browser { address, .. } => panic!("they have to go to {address}"),
    }
}

#[tokio::test]
async fn passwords() {
    const ANOTHER: &str = "another good password";
    for case in cases::<Changes>("passwords") {
        let name = &case.name;
        let there = TestProvider::start().await;
        let provider = Provider::new(there.settings(BACK)).unwrap();
        let person = signs_in(&provider, PASSWORD).await.unwrap();
        signs_in(&provider, PASSWORD).await.unwrap();
        there.set(case.switches);
        // The description is kept: another one needs another program.
        let provider = Provider::new(there.settings(BACK)).unwrap();
        let change = Change {
            session: case.session.unwrap_or(person.session),
            current: case.current.as_deref().unwrap_or(PASSWORD).into(),
            new: case.new.as_deref().unwrap_or(ANOTHER).into(),
            from: "192.0.2.7".parse().unwrap(),
        };
        let fill = |text: &str| text.replace("{issuer}", there.address());
        let result = provider.change_password(change).await;
        says(
            name,
            &result,
            &case.want,
            &fill(&case.reason),
            case.tell.as_deref(),
        );
        let done = result == Ok(Changed::Done);
        if let Ok(result) = result {
            let want = match case.there.as_str() {
                "" => Changed::Done,
                there => Changed::There(fill(there)),
            };
            assert_eq!(result, want, "{name}");
        }
        let asked = case.asked.unwrap_or(1);
        assert_eq!(there.asked("/oauth/password"), asked, "{name}");
        there.set(Switches::default());
        let then = signs_in(&provider, ANOTHER).await;
        assert_eq!(then.is_ok(), done, "{name}: {then:?}");
        // Either the other session has ended, or no new one has begun.
        assert_eq!(there.sessions("sub-1").len(), 2, "{name}");
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Moves {
    name: String,
    wish: String,
    #[serde(default)]
    hint: String,
    subject: Option<String>,
    #[serde(default)]
    moving: Moved,
    #[serde(default)]
    switches: Switches,
    asks: Option<BTreeMap<String, String>>,
    want: String,
    #[serde(default)]
    reason: String,
    purpose: Option<Purpose>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Moved {
    email: Option<String>,
    name: Option<String>,
    hash: Option<String>,
    administrative: bool,
}

#[tokio::test]
async fn moves() {
    for case in cases::<Moves>("moves") {
        let name = &case.name;
        let there = TestProvider::start().await;
        there.set(case.switches);
        let provider = Provider::new(there.settings(BACK)).unwrap();
        let wish = match case.wish.as_str() {
            "sign_in" => Wish::SignIn,
            "sign_up" => Wish::SignUp,
            "again" => Wish::Again,
            "move" => Wish::Move(Moving {
                email: case.moving.email,
                name: case.moving.name,
                hash: case.moving.hash.map(Into::into),
                administrative: case.moving.administrative,
            }),
            "separate" => Wish::Separate {
                subject: case.subject.unwrap_or("sub-1".into()),
            },
            other => panic!("{other}"),
        };
        let result = match provider.begin(wish.hint(case.hint)).await {
            Err(refusal) => Err(refusal),
            Ok((address, trip)) => {
                // As it comes out of the program's store.
                let trip = serde_json::to_string(&trip).unwrap();
                let trip: Trip = serde_json::from_str(&trip).unwrap();
                let result = provider.finish(&trip, &there.visit(&address).await).await;
                if let Some(asks) = case.asks {
                    let mut said = there
                        .said("/authorize")
                        .into_iter()
                        .collect::<BTreeMap<_, _>>();
                    let own = ["prompt", "login_hint", "idp_purpose"];
                    said.retain(|name, _| {
                        own.contains(&name.as_str()) || name.starts_with("move_")
                    });
                    assert_eq!(said, asks, "{name}");
                }
                // The browser carries nothing of an account.
                if trip.purpose.is_some() {
                    let address = url::Url::parse(&address).unwrap();
                    let names = address.query_pairs().map(|(name, _)| name.into_owned());
                    let names: Vec<_> = names.collect();
                    assert_eq!(names, ["client_id", "request_uri"], "{name}");
                }
                result
            }
        };
        says(name, &result, &case.want, &case.reason, None);
        let purpose = result.ok().and_then(|person| person.purpose);
        assert_eq!(purpose, case.purpose, "{name}");
    }
}

/// Somebody who hears the password and hangs up does not hear it again.
#[tokio::test]
async fn a_password_goes_there_once() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = format!("http://{}", listener.local_addr().unwrap());
    let about = serde_json::json!({
        "issuer": at, "authorization_endpoint": format!("{at}/a"),
        "token_endpoint": format!("{at}/t"), "jwks_uri": format!("{at}/k"),
        "authorization_challenge_endpoint": format!("{at}/oauth/challenge"),
    });
    let about = about.to_string();
    let heard = std::sync::Arc::new(std::sync::Mutex::new(0));
    let ears = heard.clone();
    let server = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut seen = String::new();
            // One connection for both questions, as a real one would keep it.
            loop {
                let mut part = [0; 4096];
                let Ok(size @ 1..) = stream.read(&mut part).await else {
                    break;
                };
                seen += &String::from_utf8_lossy(&part[..size]);
                if seen.contains("password=geheim") {
                    *ears.lock().unwrap() += 1;
                    break;
                }
                if seen.starts_with("GET") && seen.ends_with("\r\n\r\n") {
                    let head =
                        format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", about.len());
                    stream.write_all((head + &about).as_bytes()).await.unwrap();
                    seen.clear();
                }
            }
        }
    });
    let provider = Provider::new(Settings {
        issuer: at,
        client_id: "a".into(),
        client_secret: "b".into(),
        redirect: BACK.into(),
    });
    let result = provider
        .unwrap()
        .sign_in_here(typing("ada", "geheim"))
        .await;
    let refusal = result.unwrap_err();
    assert_eq!(refusal.kind, Kind::Unavailable);
    assert!(!refusal.reason.contains("geheim"), "{refusal}");
    assert_eq!(*heard.lock().unwrap(), 1);
    server.abort();
}
