//! The cases of `cases/guard.json`, which the Go module passes as well, and
//! what a guard does over time.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use idp_kit::SignedIn;
use idp_kit::guard::{Account, Guard, Key, Log, Manifest, Mode, Now, Store, StoreError, Thing};
use idp_kit::rights::Factor;
use idp_kit::testing::{Switches, TestProvider};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(rename = "about")]
    _about: String,
    manifest: Value,
    manifests: Vec<Change>,
    bundle: Value,
    questions: Vec<Question>,
    #[serde(rename = "answers_about")]
    _answers_about: String,
    answers: Vec<Answer>,
    manifest_answers: Vec<ManifestAnswer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    says: String,
    at: String,
    to: Value,
    wrong: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Question {
    says: String,
    mode: String,
    id: Option<String>,
    sub: Option<String>,
    #[serde(default)]
    roles: Vec<String>,
    #[serde(default)]
    also: Vec<String>,
    key: Option<Value>,
    chosen: Option<String>,
    choices: Option<Vec<String>>,
    action: String,
    #[serde(default)]
    thing: Vec<String>,
    #[serde(default)]
    now: Circumstances,
    #[serde(default)]
    heard: i64,
    log: String,
    person: Option<String>,
    json: Option<Value>,
    logs: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Circumstances {
    from: Option<std::net::IpAddr>,
    signed_in: Option<i64>,
    with: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    says: String,
    switches: Switches,
    log: String,
    taken: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestAnswer {
    says: String,
    switches: Switches,
    log: String,
    again: bool,
}

fn cases() -> File {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../cases/guard.json");
    let text = std::fs::read_to_string(path).unwrap();
    serde_json::from_str(&text).unwrap()
}

/// Keeps what is logged.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<String>>>);

impl Lines {
    fn log(&self) -> Log {
        let lines = self.0.clone();
        Arc::new(move |line| lines.lock().unwrap().push(line.text))
    }

    fn with(&self, start: &str) -> Vec<String> {
        let lines = self.0.lock().unwrap();
        let all = lines.iter().filter(|l| l.starts_with(start));
        all.cloned().collect()
    }

    async fn wait_for(&self, start: &str) {
        let what = || format!("{start:?} is not in {:?}", self.0.lock().unwrap());
        until(what, || !self.with(start).is_empty()).await;
    }
}

async fn until(what: impl Fn() -> String, met: impl Fn() -> bool) {
    let start = Instant::now();
    while !met() {
        assert!(start.elapsed() < Duration::from_secs(20), "{}", what());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A store in memory.
#[derive(Clone, Default)]
struct Row {
    text: Arc<Mutex<Option<String>>>,
    broken: Arc<Mutex<bool>>,
}

impl Row {
    fn of(heard: i64, bundle: &Value) -> Row {
        let row = Row::default();
        let text = json!({ "heard": clock() - heard, "bundle": bundle });
        *row.text.lock().unwrap() = Some(text.to_string());
        row
    }

    fn text(&self) -> Option<String> {
        self.text.lock().unwrap().clone()
    }

    fn breaks(&self, broken: bool) {
        *self.broken.lock().unwrap() = broken;
    }

    fn check(&self) -> Result<(), StoreError> {
        let broken = *self.broken.lock().unwrap();
        if broken {
            Err("no room".into())
        } else {
            Ok(())
        }
    }
}

impl Store for Row {
    async fn load(&self) -> Result<Option<String>, StoreError> {
        self.check()?;
        Ok(self.text())
    }

    async fn save(&self, text: &str) -> Result<(), StoreError> {
        self.check()?;
        *self.text.lock().unwrap() = Some(text.to_owned());
        Ok(())
    }
}

fn clock() -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    now.as_secs().try_into().unwrap()
}

/// May they write pages, by what idp gave?
fn writes(guard: &Guard, sub: &str) -> bool {
    let account = Account {
        id: sub,
        sub: Some(sub),
        ..Account::default()
    };
    let thing = [Thing::new("notebook", "42")];
    let decision = guard.check(&account, "page.edit", &thing, &Now::default());
    decision.is_yes()
}

#[test]
fn manifests() {
    let file = cases();
    for case in file.manifests {
        let mut manifest = file.manifest.clone();
        let (parent, name) = case.at.rsplit_once('/').unwrap();
        let parent = manifest.pointer_mut(parent).unwrap();
        let parent = parent.as_object_mut().unwrap();
        match case.to {
            Value::Null => assert!(parent.remove(name).is_some()),
            to => drop(parent.insert(name.to_owned(), to)),
        }
        let read = Manifest::read(&manifest.to_string());
        match (read.map_err(|e| e.to_string()), case.wrong) {
            (Ok(_), None) => {}
            (Err(e), Some(wrong)) if wrong.is_empty() || wrong == e => {}
            (got, want) => panic!("{}: {got:?}, want {want:?}", case.says),
        }
    }
}

#[test]
fn a_test_for_programs() {
    let manifest = Manifest::read(&cases().manifest.to_string()).unwrap();
    let all = [
        "notebook.read",
        "page.edit",
        "notebook.delete",
        "everything.export",
        "people.manage",
    ];
    manifest.is_asked_for(&all).unwrap();
    let e = manifest.is_asked_for(&[&all[1..], &["page.print"]].concat());
    assert_eq!(
        e.unwrap_err().to_string(),
        "page.print is asked for and not in the manifest; notebook.read is in the manifest and nobody asks for it"
    );
}

#[tokio::test]
async fn questions() {
    let file = cases();
    let manifest = file.manifest.to_string();
    let there = TestProvider::start().await;
    let away = Switches {
        silent: true,
        ..Switches::default()
    };
    there.set(away);
    for q in file.questions {
        let lines = Lines::default();
        let settings = there.guard(q.mode.parse().unwrap(), lines.log());
        let row = Row::of(q.heard, &file.bundle);
        let guard = Guard::start(&manifest, settings, row).await.unwrap();
        let roles: Vec<&str> = q.roles.iter().map(String::as_str).collect();
        let also: Vec<&str> = q.also.iter().map(String::as_str).collect();
        let made_for: Vec<&str> = match &q.key {
            Some(Value::Array(all)) => all.iter().map(|a| a.as_str().unwrap()).collect(),
            _ => vec![],
        };
        let account = Account {
            id: q.id.as_deref().unwrap_or("7"),
            sub: q.sub.as_deref(),
            roles: &roles,
            also: &also,
            key: q.key.as_ref().map(|key| match key {
                Value::Array(_) => Key::Only(&made_for),
                all => {
                    assert_eq!(all, "all");
                    Key::All
                }
            }),
            chosen: q.chosen.as_deref(),
        };
        if let Some(choices) = &q.choices {
            let roles = guard.roles(&account);
            let names: Vec<&str> = roles.iter().map(|r| r.name.as_str()).collect();
            assert_eq!(names, *choices, "{}", q.says);
            assert!(roles.iter().all(|r| !r.title.is_empty()), "{}", q.says);
        }
        let thing = q.thing.iter().map(|t| t.split_once(':').unwrap());
        let thing: Vec<Thing> = thing.map(|(kind, id)| Thing::new(kind, id)).collect();
        let now = Now {
            from: q.now.from,
            signed_in: q.now.signed_in,
            with: q.now.with.as_deref().map(|with| match with {
                "password" => Factor::Password,
                "second_factor" => Factor::SecondFactor,
                "passkey" => Factor::Passkey,
                other => panic!("{other}"),
            }),
            ..Now::default()
        };
        // Twice, and it is logged once.
        let _ = guard.check(&account, &q.action, &thing, &now);
        let decision = guard.check(&account, &q.action, &thing, &now);
        assert_eq!(decision.for_log(), q.log, "{}", q.says);
        assert_eq!(decision.is_yes(), q.person.is_none(), "{}", q.says);
        let refusal = decision.for_person();
        let person = refusal.as_ref().map(ToString::to_string);
        assert_eq!(person, q.person, "{}", q.says);
        if let Some(json) = q.json {
            assert_eq!(serde_json::to_value(refusal).unwrap(), json, "{}", q.says);
        }
        assert_eq!(lines.with(""), Vec::from_iter(q.logs), "{}", q.says);
    }
}

/// Bob is an editor. Then something goes wrong, and Bob is let in no more.
async fn one_answer(manifest: String, case: Answer) {
    let (there, lines, row) = (
        TestProvider::start().await,
        Lines::default(),
        Row::default(),
    );
    there.give("bob", &["editor"]);
    let settings = there.guard(Mode::Idp, lines.log());
    let guard = Guard::start(&manifest, settings, row.clone())
        .await
        .unwrap();
    lines.wait_for("rights 1.2 are here").await;
    assert!(writes(&guard, "bob"));
    let kept = row.text().unwrap();
    assert!(kept.contains("bob"));

    there.set(case.switches);
    there.take("bob");
    lines.wait_for(&case.log).await;
    assert_eq!(writes(&guard, "bob"), !case.taken, "{}", case.says);
    let standing = guard.standing();
    assert_eq!(standing.trouble.is_none(), case.taken, "{}", case.says);
    // Nothing counts as fresh, and what was kept is still there.
    assert_eq!(row.text().unwrap() == kept, !case.taken, "{}", case.says);

    if !case.taken {
        there.set(Switches::default());
        lines.wait_for("rights 1.3 are here").await;
        lines.wait_for("idp answers about rights").await;
        assert!(!writes(&guard, "bob") && guard.standing().trouble.is_none());
    }
}

async fn one_manifest_answer(manifest: String, case: ManifestAnswer) {
    let (there, lines) = (TestProvider::start().await, Lines::default());
    there.set(case.switches);
    let settings = there.guard(Mode::Compare, lines.log());
    let _guard = Guard::start(&manifest, settings, Row::default()).await;
    lines.wait_for("manifest: ").await;
    assert_eq!(lines.with("manifest: "), [case.log], "{}", case.says);
    let what = || format!("{}: it is not asked again", case.says);
    until(what, || there.asked("/permissions/bundle") > 1).await;
    if case.again {
        there.set(Switches::default());
        lines.wait_for("manifest: version 12 counts").await;
    } else {
        assert_eq!(there.asked("/permissions/manifest"), 1, "{}", case.says);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn answers() {
    let file = cases();
    let mut all = tokio::task::JoinSet::new();
    for case in file.answers {
        all.spawn(one_answer(file.manifest.to_string(), case));
    }
    for case in file.manifest_answers {
        all.spawn(one_manifest_answer(file.manifest.to_string(), case));
    }
    while let Some(done) = all.join_next().await {
        done.unwrap();
    }
}

#[tokio::test]
async fn what_it_tells_idp() {
    let (there, lines) = (TestProvider::start().await, Lines::default());
    let manifest = cases().manifest;
    let settings = there.guard(Mode::Compare, lines.log());
    let text = manifest.to_string();
    let guard = Guard::start(&text, settings, Row::default()).await.unwrap();
    lines.wait_for("rights 1.1 are here").await;
    let sent = there.said("/permissions/manifest");
    let sent: Value = serde_json::from_str(&sent["manifest"]).unwrap();
    assert_eq!(sent, manifest);
    let asked = || there.said("/permissions/bundle");
    until(|| format!("{:?}", asked()), || asked().contains_key("have")).await;
    let form = asked();
    let told = ["have", "wait", "mode", "reads"].map(|name| form[name].as_str());
    assert_eq!(told, ["1.1", "25", "compare", "1"]);
    // Only what it does: an address was never passed.
    let bob = Account {
        sub: Some("bob"),
        ..Account::default()
    };
    let _ = guard.check(&bob, "page.edit", &[], &Now::default());
    assert_eq!(asked().get("where"), None);
    let now = SignedIn::default().now("192.0.2.7".parse().ok());
    let _ = guard.check(&bob, "page.edit", &[], &now);

    // It is told while it waits, and not at the next question.
    let start = Instant::now();
    there.give("bob", &["editor"]);
    lines.wait_for("rights 1.2 are here").await;
    assert!(start.elapsed() < Duration::from_secs(1));

    // Once it is gone, nobody asks any more.
    until(|| "it does not ask".into(), || asked()["have"] == "1.2").await;
    assert_eq!(asked()["where"], "known");
    drop(guard);
    let before = there.asked("/permissions/bundle");
    there.give("bob", &[]);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(there.asked("/permissions/bundle"), before);
}

#[tokio::test]
async fn a_restart_without_idp() {
    let file = cases();
    let manifest = file.manifest.to_string();
    let (there, lines) = (TestProvider::start().await, Lines::default());
    let row = Row::default();
    there.give("bob", &["editor"]);
    let start = |lines: &Lines, row: &Row| {
        let settings = there.guard(Mode::Idp, lines.log());
        Guard::start(&manifest, settings, row.clone())
    };
    let first = start(&lines, &row).await.unwrap();
    lines.wait_for("rights 1.2 are here").await;
    drop(first);

    let silent = Switches {
        silent: true,
        ..Switches::default()
    };
    there.set(silent);
    let again = start(&lines, &row).await.unwrap();
    assert!(writes(&again, "bob"));
    assert_eq!(again.standing().at.unwrap().to_string(), "1.2");
    assert!(again.standing().heard.unwrap() < 60);
    assert!(again.bundle().unwrap().rights.people.contains_key("bob"));

    // What is no use is not used, and nothing kept is no yes.
    for (text, says) in [
        ("words", "the kept rights are no use: "),
        (
            r#"{"heard": 0, "bundle": {"format": 2}}"#,
            "the kept rights are no use: ",
        ),
    ] {
        let (lines, row) = (Lines::default(), Row::default());
        *row.text.lock().unwrap() = Some(text.into());
        let guard = start(&lines, &row).await.unwrap();
        assert_eq!(lines.with(says).len(), 1);
        assert!(!writes(&guard, "bob") && guard.standing().at.is_none());
    }
    let mut other = file.bundle.clone();
    other["program"] = json!("other");
    let lines = Lines::default();
    let guard = start(&lines, &Row::of(0, &other)).await.unwrap();
    assert!(!writes(&guard, "bob"));
    lines
        .wait_for("the kept rights are no use: they are for")
        .await;

    // A store that cannot be read may hold newer rights than idp sends.
    let row = Row::default();
    row.breaks(true);
    let e = start(&lines, &row).await.unwrap_err();
    assert_eq!(e.to_string(), "the store: no room");
}

#[tokio::test]
async fn a_store_without_room() {
    let (there, lines, row) = (
        TestProvider::start().await,
        Lines::default(),
        Row::default(),
    );
    there.give("bob", &["editor"]);
    let settings = there.guard(Mode::Idp, lines.log());
    let manifest = cases().manifest.to_string();
    let guard = Guard::start(&manifest, settings, row.clone())
        .await
        .unwrap();
    lines.wait_for("rights 1.2 are here").await;
    row.breaks(true);
    there.take("bob");
    lines
        .wait_for("no news about rights: rights cannot be kept: no room")
        .await;
    assert!(writes(&guard, "bob"));
    row.breaks(false);
    lines.wait_for("rights 1.3 are here").await;
    assert!(!writes(&guard, "bob"));
}

#[tokio::test]
async fn settings() {
    let there = TestProvider::start().await;
    let manifest = cases().manifest.to_string();
    let log = || Lines::default().log();
    let good = there.guard(Mode::Idp, log());
    let printed = format!("{good:?}");
    assert!(
        !printed.contains(idp_kit::testing::CLIENT_SECRET),
        "{printed}"
    );

    let mut public = good.clone();
    public.address = "http://id.example".into();
    let mut nameless = good.clone();
    nameless.client_id = String::new();
    let mut ca = good.clone();
    ca.ca = Some("words".into());
    for (settings, says) in [
        (public, "address"),
        (nameless, "client id"),
        (ca, "ca: no certificate in PEM"),
    ] {
        let e = Guard::start(&manifest, settings, Row::default()).await;
        let e = e.unwrap_err().to_string();
        assert!(e.starts_with(says), "{e}");
    }
    assert!("both".parse::<Mode>().is_err());

    // Without idp there is nobody to ask.
    let guard = Guard::own(&manifest, log()).unwrap();
    assert_eq!(guard.manifest().title("page.edit"), Some("Write pages"));
    let mut own = good;
    own.mode = Mode::Own;
    let _own = Guard::start(&manifest, own, Row::default()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(there.asked("/permissions/manifest"), 0);
}
