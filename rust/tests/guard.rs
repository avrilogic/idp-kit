//! The cases of `cases/guard.json`, which the Go module passes as well, and
//! what a guard does over time.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use idp_kit::SignedIn;
use idp_kit::guard::{
    Account, Guard, Key, KeyRefused, Log, Machine, Manifest, Mode, Now, Resource, Store,
    StoreError, Thing, challenge,
};
use idp_kit::rights::Factor;
use idp_kit::testing::{MachineKey, Switches, TestProvider};
use serde::Deserialize;
use serde_json::{Value, json};

#[path = "guard/programs.rs"]
mod programs;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(rename = "about")]
    _about: String,
    manifest: Value,
    manifests: Vec<Change>,
    bundle: Value,
    #[serde(rename = "keys_about")]
    _keys_about: String,
    keys: Value,
    #[serde(rename = "machines_about")]
    _machines_about: String,
    machines: Vec<Comes>,
    resources: Vec<Described>,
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
struct Comes {
    says: String,
    mode: String,
    authorization: String,
    #[serde(default)]
    heard: i64,
    #[serde(default)]
    switches: Switches,
    #[serde(default)]
    asks: bool,
    key: Option<String>,
    by: Option<String>,
    status: Option<u16>,
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Described {
    says: String,
    resource: String,
    issuer: String,
    path: Option<String>,
    json: Option<Value>,
    nothing: Option<String>,
    refused: Option<String>,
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
    machine: Option<String>,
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
    /// The header of the 403 to a machine.
    challenge: Option<String>,
    logs: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Circumstances {
    from: Option<std::net::IpAddr>,
    signed_in: Option<i64>,
    with: Option<String>,
}

impl Circumstances {
    fn read(&self) -> Now {
        Now {
            from: self.from,
            signed_in: self.signed_in,
            with: self.with.as_deref().map(|with| match with {
                "password" => Factor::Password,
                "second_factor" => Factor::SecondFactor,
                "passkey" => Factor::Passkey,
                other => panic!("{other}"),
            }),
            ..Now::default()
        }
    }
}

fn things(all: &[String]) -> Vec<Thing> {
    let all = all.iter().map(|t| t.split_once(':').unwrap());
    all.map(|(kind, id)| Thing::new(kind, id)).collect()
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

impl File {
    /// The bundle in format 2.
    fn with_keys(&self) -> Value {
        let mut all = self.bundle.clone();
        (all["format"], all["keys"]) = (json!(2), self.keys.clone());
        all
    }

    fn machine(&self, id: &str) -> Machine {
        let key = &self.keys[id];
        let text = |v: &Value| v.as_str().unwrap().to_owned();
        let actions = key["actions"].as_array().unwrap().iter();
        Machine {
            id: id.to_owned(),
            sub: text(&key["sub"]),
            name: text(&key["name"]),
            agent: key["agent"] == true,
            actions: actions.map(text).collect(),
        }
    }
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
    for q in &file.questions {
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
        let machine = q.machine.as_ref().map(|id| file.machine(id));
        let account = Account {
            machine: machine.as_ref(),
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
        let (thing, now) = (things(&q.thing), q.now.read());
        // Twice, and it is logged once.
        let _ = guard.check(&account, &q.action, &thing, &now);
        let decision = guard.check(&account, &q.action, &thing, &now);
        assert_eq!(decision.for_log(), q.log, "{}", q.says);
        assert_eq!(decision.is_yes(), q.person.is_none(), "{}", q.says);
        let refusal = decision.for_person();
        let person = refusal.as_ref().map(ToString::to_string);
        assert_eq!(person, q.person, "{}", q.says);
        if let Some(json) = &q.json {
            assert_eq!(serde_json::to_value(refusal).unwrap(), *json, "{}", q.says);
        }
        assert_eq!(decision.challenge(None), q.challenge, "{}", q.says);
        assert_eq!(lines.with(""), Vec::from_iter(q.logs.clone()), "{}", q.says);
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
    assert_eq!(told, ["1.1", "25", "compare", "2"]);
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

async fn one_machine(file: &File, case: &Comes) {
    let (there, lines) = (TestProvider::start().await, Lines::default());
    let mut switches = case.switches.clone();
    switches.rights = file.with_keys().as_object().unwrap().clone();
    // Then nobody hears idp any later.
    switches.silent = !case.asks;
    there.set(switches);
    let settings = there.guard(case.mode.parse().unwrap(), lines.log());
    let row = Row::of(case.heard, &file.with_keys());
    let manifest = file.manifest.to_string();
    let guard = Guard::start(&manifest, settings, row).await.unwrap();
    let is = guard.machine(Some(&case.authorization)).await;
    let want = match (&case.key, case.status) {
        (Some(id), _) => Ok(Some(file.machine(id))),
        (None, Some(status)) => Err(KeyRefused {
            reason: case.reason.clone().unwrap(),
            away: status == 503,
        }),
        (None, None) => Ok(None),
    };
    assert_eq!(is, want, "{}", case.says);
    if let Ok(Some(machine)) = &is {
        assert_eq!(Some(machine.by("Jean")), case.by, "{}", case.says);
    }
    if let Err(refused) = &is {
        assert_eq!(Some(refused.status()), case.status, "{}", case.says);
    }
    if let Some((_, secret)) = case.authorization.split_once("f701_") {
        let said = format!("{is:?} {guard:?} {:?}", lines.with(""));
        assert!(!said.contains(secret), "{said}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn machines() {
    let file = Arc::new(cases());
    let mut all = tokio::task::JoinSet::new();
    for i in 0..file.machines.len() {
        let file = file.clone();
        all.spawn(async move { one_machine(&file, &file.machines[i]).await });
    }
    while let Some(done) = all.join_next().await {
        done.unwrap();
    }
}

#[test]
fn resources() {
    let refused = KeyRefused {
        reason: String::new(),
        away: false,
    };
    for case in cases().resources {
        let resource = match Resource::new(&case.resource, &case.issuer) {
            Ok(resource) => resource,
            Err(e) => {
                assert_eq!(Some(e.to_string()), case.wrong, "{}", case.says);
                continue;
            }
        };
        assert_eq!(case.wrong, None, "{}", case.says);
        let json: Value = serde_json::from_str(resource.json()).unwrap();
        assert_eq!(Some(json), case.json, "{}", case.says);
        assert_eq!(Some(resource.path()), case.path.as_deref());
        assert_eq!(Some(challenge(None, Some(&resource))), case.nothing);
        let how = challenge(Some(&refused), Some(&resource));
        assert_eq!(Some(how), case.refused);
    }
    assert_eq!(challenge(None, None), "Bearer");
    let how = challenge(Some(&refused), None);
    assert_eq!(how, r#"Bearer error="invalid_token""#);
}

fn claude() -> MachineKey {
    MachineKey {
        sub: "ada".into(),
        name: "claude".into(),
        agent: true,
        actions: vec!["page.edit".into()],
        until: None,
    }
}

/// A guard that has heard idp.
async fn running(row: &Row) -> (TestProvider, Guard, Lines) {
    let (there, lines) = (TestProvider::start().await, Lines::default());
    there.give("ada", &["admin"]);
    let settings = there.guard(Mode::Idp, lines.log());
    let manifest = cases().manifest.to_string();
    let guard = Guard::start(&manifest, settings, row.clone()).await;
    lines.wait_for("rights 1.2 are here").await;
    (there, guard.unwrap(), lines)
}

async fn comes(guard: &Guard, text: &str) -> Result<Machine, KeyRefused> {
    let is = guard.machine(Some(&format!("Bearer {text}"))).await;
    is.map(|machine| machine.expect("a key"))
}

async fn good(guard: &Guard, text: &str) -> bool {
    comes(guard, text).await.is_ok()
}

async fn becomes(guard: &Guard, text: &str, want: bool) {
    let start = Instant::now();
    while good(guard, text).await != want {
        assert!(start.elapsed() < Duration::from_secs(20), "it does not");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn edits(guard: &Guard, machine: &Machine) -> bool {
    let account = Account {
        id: "7",
        machine: Some(machine),
        ..Account::default()
    };
    let thing = [Thing::new("notebook", "42")];
    let decision = guard.check(&account, "page.edit", &thing, &Now::default());
    decision.is_yes()
}

fn down() -> Switches {
    Switches {
        down: true,
        ..Switches::default()
    }
}

#[tokio::test]
async fn a_key_lives() {
    let row = Row::default();
    let (there, guard, lines) = running(&row).await;

    // It works the moment it was made.
    let start = Instant::now();
    let text = there.make_key(claude());
    let machine = comes(&guard, &text).await.unwrap();
    assert!(start.elapsed() < Duration::from_secs(3));
    assert!(edits(&guard, &machine));

    // Another secret, and both are good for a while.
    let hour = Duration::from_secs(60 * 60);
    let next = there.new_secret(&text, hour);
    assert!(good(&guard, &next).await && good(&guard, &text).await);
    there.later(2 * hour);
    assert!(good(&guard, &next).await && !good(&guard, &text).await);

    // After a restart without idp it is still known, for a day, like the rights.
    there.set(down());
    let settings = there.guard(Mode::Idp, lines.log());
    let (manifest, kept) = (cases().manifest.to_string(), Row::default());
    *kept.text.lock().unwrap() = row.text();
    let again = Guard::start(&manifest, settings, kept).await.unwrap();
    assert!(good(&again, &next).await && edits(&again, &machine));
    there.later(25 * hour);
    assert!(comes(&again, &next).await.unwrap_err().away);
    assert!(!edits(&again, &machine));
    there.set(Switches::default());
    becomes(&guard, &next, true).await;

    there.end_key(&next);
    becomes(&guard, &next, false).await;
    let said = format!("{:?} {:?}", lines.with(""), row.text());
    assert!(!said.contains(&text[38..]) && !said.contains(&next[38..]));
}

/// Whoever tries keys out does not make the program ask more than once a second,
/// and what is no key at all not even that.
#[tokio::test]
async fn idp_is_asked_once_for_all() {
    let (there, guard, _) = running(&Row::default()).await;
    let asked = || there.asked("/permissions/bundle");
    let text = there.make_key(claude());
    assert!(good(&guard, &text).await);
    there.end_key(&text);
    becomes(&guard, &text, false).await;

    let (before, start) = (asked(), Instant::now());
    for _ in 0..20 {
        let wrong = format!("{}aaaa{}", &text[..40], &text[44..]);
        assert!(!good(&guard, &wrong).await);
    }
    assert!(start.elapsed() < Duration::from_millis(500) && asked() - before <= 1);

    let (before, start) = (asked(), Instant::now());
    let guard = Arc::new(guard);
    for _ in 0..3 {
        let mut all = tokio::task::JoinSet::new();
        for _ in 0..20 {
            let (guard, text) = (guard.clone(), text.clone());
            all.spawn(async move { good(&guard, &text).await });
        }
        assert!(all.join_all().await.iter().all(|good| !good));
    }
    // Each of the three is one question, and so is the one that waits between two.
    let (took, asked) = (start.elapsed(), asked() - before);
    let seconds = Duration::from_millis(1500)..Duration::from_secs(5);
    assert!(
        seconds.contains(&took) && asked <= 7,
        "{took:?}, asked {asked} times"
    );
}

#[tokio::test]
async fn idp_hears_what_is_used() {
    let (there, guard, lines) = running(&Row::default()).await;
    let (one, two) = (there.make_key(claude()), there.make_key(claude()));
    assert!(good(&guard, &one).await && good(&guard, &one).await);
    let what = || format!("used: {:?}", there.used());
    let told = |text: &str| there.used().iter().any(|id| *id == text[5..37]);
    there.give("bob", &[]); // the question under way ends, and the next one says it
    until(what, || told(&one)).await;

    // Idp is away when it would be told.
    there.set(down());
    assert!(good(&guard, &two).await);
    lines.wait_for("no news about rights: idp says 502").await;
    assert!(good(&guard, &two).await);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(!told(&two), "{}", what());
    there.set(Switches::default());
    until(what, || told(&two)).await;
}

/// An idp from before knows no keys, and all the rest goes on. When it is a newer
/// one, its keys come, though the rights are the same.
#[tokio::test]
async fn an_idp_that_knows_no_keys() {
    let (there, lines, row) = (
        TestProvider::start().await,
        Lines::default(),
        Row::default(),
    );
    there.set(Switches {
        format_1: true,
        ..Switches::default()
    });
    there.give("ada", &["admin"]);
    let text = there.make_key(claude());
    let manifest = cases().manifest.to_string();
    let start = || Guard::start(&manifest, there.guard(Mode::Idp, lines.log()), row.clone());
    let guard = start().await.unwrap();
    lines.wait_for("rights 1.3 are here").await;
    assert!(writes(&guard, "ada") && !good(&guard, &text).await);
    assert!(!row.text().unwrap().contains("keys"));
    drop(guard);
    there.set(Switches::default());
    let guard = start().await.unwrap();
    assert!(writes(&guard, "ada"));
    let keys = || guard.bundle().unwrap().issued.len();
    until(|| "no keys come".into(), || keys() == 1).await;
}

/// A program with MCP, as docu/use.md says it.
mod notes {
    use axum::Router;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode, header};
    use axum::response::{IntoResponse, Response};
    use axum::routing::{get, post};

    use super::*;

    pub struct Notes {
        pub guard: Guard,
        pub mcp: Resource,
    }

    async fn metadata(State(notes): State<Arc<Notes>>) -> impl IntoResponse {
        let json = [(header::CONTENT_TYPE, "application/json")];
        (json, notes.mcp.json().to_owned())
    }

    async fn mcp(State(notes): State<Arc<Notes>>, headers: HeaderMap) -> Response {
        let brought = headers.get(header::AUTHORIZATION);
        let brought = brought.and_then(|value| value.to_str().ok());
        let refused = match notes.guard.machine(brought).await {
            Ok(Some(machine)) => return write(&notes, &machine),
            Ok(None) => None,
            Err(refused) => Some(refused),
        };
        let status = refused.as_ref().map_or(401, KeyRefused::status);
        let how = (status == 401).then(|| challenge(refused.as_ref(), Some(&notes.mcp)));
        answer(status, how, String::new())
    }

    fn write(notes: &Notes, machine: &Machine) -> Response {
        let account = Account {
            id: "7", // by machine.sub
            machine: Some(machine),
            ..Account::default()
        };
        let thing = [Thing::new("notebook", "42")];
        let guard = &notes.guard;
        let decision = guard.check(&account, "page.edit", &thing, &Now::default());
        match decision.for_person() {
            Some(no) => answer(403, decision.challenge(Some(&notes.mcp)), no.to_string()),
            None => answer(200, None, format!("written by {}", machine.by("Ada"))),
        }
    }

    fn answer(status: u16, how: Option<String>, body: String) -> Response {
        let mut answer = (StatusCode::from_u16(status).unwrap(), body).into_response();
        if let Some(how) = how {
            let how = how.parse().unwrap();
            answer.headers_mut().insert(header::WWW_AUTHENTICATE, how);
        }
        answer
    }

    pub fn app(notes: Notes) -> Router {
        Router::new()
            .route(notes.mcp.path(), get(metadata))
            .route("/mcp", post(mcp))
            .with_state(Arc::new(notes))
    }
}

#[tokio::test]
async fn a_program_with_mcp() {
    let (there, guard, _) = running(&Row::default()).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}/mcp", listener.local_addr().unwrap());
    let mcp = Resource::new(&address, there.address()).unwrap();
    let app = notes::app(notes::Notes { guard, mcp });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let http = reqwest::Client::new();
    let call = async |token: &str| {
        let mut request = http.post(&address);
        if !token.is_empty() {
            request = request.header("Authorization", format!("Bearer {token}"));
        }
        let answer = request.send().await.unwrap();
        let how = answer.headers().get("www-authenticate");
        let how = how.map_or("", |how| how.to_str().unwrap()).to_owned();
        let status = answer.status().as_u16();
        (status, how, answer.text().await.unwrap())
    };
    let read = async |address: &str| {
        let answer = http.get(address).send().await.unwrap();
        serde_json::from_str::<Value>(&answer.text().await.unwrap()).unwrap()
    };

    // An app finds idp by itself, and its owner says yes there.
    let (status, how, _) = call("").await;
    assert_eq!(status, 401);
    let at = how.strip_prefix("Bearer resource_metadata=\"").unwrap();
    let (at, _) = at.split_once('"').unwrap();
    let servers = read(at).await["authorization_servers"].clone();
    let issuer = servers[0].as_str().unwrap();
    let well_known = "/.well-known/oauth-authorization-server/agents";
    let about = read(&issuer.replace("/agents", well_known)).await;
    assert_eq!(about["issuer"], issuer);
    let (access, refresh) = there.connect(claude());
    let (status, _, body) = call(&access).await;
    assert_eq!((status, &*body), (200, "written by Ada (agent: claude)"));
    let (status, how, _) = call(&refresh).await;
    let start = r#"Bearer error="invalid_token", resource_metadata=""#;
    assert!(status == 401 && how.starts_with(start), "{how}");
    let reads = MachineKey {
        actions: vec!["notebook.read".into()],
        ..claude()
    };
    let (status, how, body) = call(&there.make_key(reads)).await;
    assert!(status == 403 && body.contains("(page.edit)"), "{body}");
    let more = r#"Bearer error="insufficient_scope", resource_metadata=""#;
    assert_eq!(how, format!(r#"{more}{at}", scope="change""#));
}
