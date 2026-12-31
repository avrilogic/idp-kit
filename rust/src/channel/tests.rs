use std::collections::BTreeSet;
use std::fmt::Debug;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use connectrpc::{
    ConnectError, ErrorCode, InboundStream, RequestContext, Response, ServiceResult, ServiceStream,
};
use futures::{StreamExt, stream};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::{mpsc, watch};
use tokio::time::{sleep, timeout};

use super::keeper::{Keeper, Times, USUAL};
use super::*;
use crate::web::{self, Login};
use crate::{Line, Secret};

/// Says what it has heard, and answers as it is told.
#[derive(Clone, Default)]
struct FieldNotes {
    ways: Ways,
    devices: Option<Devices>,
    says: String,
    heard: Arc<Mutex<String>>,
}

impl FieldNotes {
    fn hear(&self, what: String) -> Result<Ways, No> {
        *self.heard.lock().unwrap() = what;
        match self.says.as_str() {
            "" => Ok(self.ways.clone()),
            "no account" => Err(No::Account),
            "not allowed" => Err(No::Allowed("this guards your notebook".into())),
            "panic" => panic!("no notebook"),
            other => Err(std::io::Error::other(other).into()),
        }
    }
}

fn low(word: impl Debug) -> &'static str {
    match format!("{word:?}").as_str() {
        "AtOnce" => "at_once",
        "Daily" => "daily",
        "Never" => "never",
        "Quiet" => "quiet",
        "All" => "all",
        _ => "own",
    }
}

impl Notifications for FieldNotes {
    async fn ways(&self, who: &Person) -> Result<Ways, No> {
        if self.says == "slow" {
            sleep(Duration::from_secs(60)).await;
        }
        let language = who.language.as_deref().unwrap_or_default();
        self.hear(format!("ways of {} in {language}", who.account))
    }

    async fn choose_preset(&self, who: &Person, preset: Preset) -> Result<Ways, No> {
        let language = who.language.as_deref().unwrap_or_default();
        self.hear(format!("{} for {} in {language}", low(preset), who.account))
    }

    async fn choose(&self, who: &Person, kind: &str, on: bool, mail: Mail) -> Result<Ways, No> {
        let language = who.language.as_deref().unwrap_or_default();
        let (who, mail) = (&who.account, low(mail));
        self.hear(format!("{kind} for {who} in {language}: {on}, {mail}"))
    }

    async fn devices(&self, _: &Person) -> Result<Option<Devices>, No> {
        Ok(self.devices.clone())
    }

    async fn choose_push(&self, who: &Person, kind: &str, push: bool) -> Result<Ways, No> {
        let language = who.language.as_deref().unwrap_or_default();
        let who = &who.account;
        self.hear(format!("{kind} for {who} in {language}: push {push}"))
    }
}

/// The same without devices, as programs were before there was such a thing.
struct Plain(FieldNotes);

impl Notifications for Plain {
    async fn ways(&self, who: &Person) -> Result<Ways, No> {
        self.0.ways(who).await
    }

    async fn choose_preset(&self, who: &Person, preset: Preset) -> Result<Ways, No> {
        self.0.choose_preset(who, preset).await
    }

    async fn choose(&self, who: &Person, kind: &str, on: bool, mail: Mail) -> Result<Ways, No> {
        self.0.choose(who, kind, on, mail).await
    }
}

#[derive(Deserialize)]
struct Cases {
    program: Has,
    asked: Vec<Case>,
}

#[derive(Deserialize)]
struct Has {
    preset: String,
    ways: Vec<HasWay>,
    always: Vec<String>,
    without_mail: bool,
    page: String,
}

#[derive(Deserialize)]
struct HasWay {
    kind: String,
    name: String,
    text: String,
    heading: String,
    listed: bool,
    mail: String,
    mails: Vec<String>,
}

#[derive(Deserialize)]
struct HasDevices {
    count: u32,
    show: Vec<String>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    devices: Option<HasDevices>,
    question: Value,
    #[serde(default)]
    hears: String,
    #[serde(default)]
    says: String,
    answer: Value,
}

fn has(has: Has) -> Ways {
    let mail = |m: &String| {
        *[Mail::AtOnce, Mail::Daily, Mail::Never]
            .iter()
            .find(|w| low(w) == m)
            .unwrap()
    };
    let preset = [Preset::Quiet, Preset::All, Preset::Own];
    Ways {
        preset: *preset.iter().find(|w| low(w) == has.preset).unwrap(),
        ways: (has.ways.into_iter())
            .map(|w| Way {
                mail: mail(&w.mail),
                mails: w.mails.iter().map(mail).collect(),
                kind: w.kind,
                name: w.name,
                text: w.text,
                heading: w.heading,
                listed: w.listed,
            })
            .collect(),
        always: has.always,
        without_mail: has.without_mail,
        page: has.page,
    }
}

#[tokio::test]
async fn cases() {
    let raw = std::fs::read_to_string("../cases/channel.json").unwrap();
    let cases: Cases = serde_json::from_str(&raw).unwrap();
    let ways = has(cases.program);
    for case in cases.asked {
        let notes = FieldNotes {
            ways: ways.clone(),
            devices: case.devices.map(|d| Devices {
                count: d.count,
                show: d.show,
            }),
            says: case.says,
            ..Default::default()
        };
        let program = match &notes.devices {
            Some(_) => Program::default().notifications(notes.clone()),
            None => Program::default().notifications(Plain(notes.clone())),
        };
        let question = serde_json::from_value(case.question).unwrap();
        let (got, trouble) = program.answer(question).await;
        let want: pb::Answer = serde_json::from_value(case.answer).unwrap();
        assert_eq!(got, want, "{}", case.name);
        assert_eq!(*notes.heard.lock().unwrap(), case.hears, "{}", case.name);
        assert_eq!(trouble.is_some(), notes.says == "broken", "{}", case.name);
    }
    // It has no settings to ask for.
    let (got, _) = Program::default().answer(question(8)).await;
    assert_eq!((got.number, got.what), (8, None));
}

fn question(number: u64) -> pb::Question {
    pb::Question {
        number,
        ask: Some(pb::AskWays::default().into()),
        ..Default::default()
    }
}

/// An idp that a test plays: each channel goes to it.
struct Idp {
    at: String,
    refuse: Arc<Mutex<String>>,
    tokens: Arc<AtomicU32>,
    opened: mpsc::Receiver<Open>,
}

/// A channel, as idp has it. It ends when it is dropped.
struct Open {
    says: mpsc::Sender<Result<pb::OpenResponse, ConnectError>>,
    said: InboundStream<pb::OpenRequest>,
    auth: String,
}

struct Door(mpsc::Sender<Open>);

#[allow(refining_impl_trait)]
impl pb::ChannelService for Door {
    async fn open(
        &self,
        ctx: RequestContext,
        said: InboundStream<pb::OpenRequest>,
    ) -> ServiceResult<ServiceStream<pb::OpenResponse>> {
        let (says, mut all) = mpsc::channel(8);
        let auth = ctx.headers()[AUTHORIZATION].to_str().unwrap().to_owned();
        let _ = self.0.send(Open { says, said, auth }).await;
        Response::stream_ok(stream::poll_fn(move |cx| all.poll_recv(cx)))
    }
}

impl Open {
    async fn says(&self, what: impl Into<pb::open_response::What>) {
        let what = Some(what.into());
        let _ = self
            .says
            .send(Ok(pb::OpenResponse {
                what,
                ..Default::default()
            }))
            .await;
    }

    /// None: the program is gone.
    async fn hears(&mut self) -> Option<pb::open_request::What> {
        let next = timeout(Duration::from_secs(5), self.said.next()).await;
        let next = next.expect("the program says nothing")?.ok()?;
        next.to_owned_message().what
    }

    /// Without the beats.
    async fn answer(&mut self) -> pb::Answer {
        loop {
            match self.hears().await.expect("the program is gone") {
                pb::open_request::What::Answer(answer) => return *answer,
                _ => continue,
            }
        }
    }

    async fn is_left(&mut self) {
        while self.hears().await.is_some() {}
    }
}

impl Idp {
    async fn play() -> Idp {
        let (open, opened) = mpsc::channel(1);
        let refuse = Arc::<Mutex<String>>::default();
        let tokens = Arc::<AtomicU32>::default();
        let token = {
            let (refuse, tokens) = (refuse.clone(), tokens.clone());
            move |_: HeaderMap, form: String| async move {
                let number = tokens.fetch_add(1, Ordering::Relaxed) + 1;
                assert!(form.contains("scope=channel"), "{form}");
                let json = [(CONTENT_TYPE, "application/json")];
                match refuse.lock().unwrap().as_str() {
                    "" => (
                        StatusCode::OK,
                        json,
                        format!(r#"{{"access_token":"t{number}","expires_in":600}}"#),
                    ),
                    why => (
                        StatusCode::BAD_REQUEST,
                        json,
                        format!(r#"{{"error":"{why}"}}"#),
                    ),
                }
            }
        };
        let door = Arc::new(Door(open));
        let service = pb::ChannelServiceExt::register(door, connectrpc::Router::new());
        let app = axum::Router::new()
            .route("/oauth/token", post(token))
            .fallback_service(service.into_axum_service());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        Idp {
            at,
            refuse,
            tokens,
            opened,
        }
    }

    fn way(&self) -> Arc<web::Way> {
        Arc::new(web::Way {
            http: web::client(|c| c).unwrap(),
            public: false,
            at: self.at.clone(),
            id: "notes".into(),
            login: Login::Secret(Secret("s".into())),
            issuer: String::new(),
            lost: None,
            ca: None,
        })
    }

    async fn next(&mut self) -> Open {
        let next = timeout(Duration::from_secs(5), self.opened.recv()).await;
        next.expect("no channel").unwrap()
    }

    fn refuses(&self, why: &str) {
        *self.refuse.lock().unwrap() = why.into();
    }
}

#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<Line>>>);

impl Lines {
    fn log(&self) -> Log {
        let lines = self.0.clone();
        Arc::new(move |line| lines.lock().unwrap().push(line))
    }

    /// Whether somebody should look at the line that begins like this.
    async fn has(&self, text: &str) -> bool {
        for _ in 0..500 {
            let found = (self.0.lock().unwrap().iter())
                .find(|line| line.text.starts_with(text))
                .map(|line| line.trouble);
            match found {
                Some(trouble) => return trouble,
                None => sleep(Duration::from_millis(10)).await,
            }
        }
        panic!(
            "the log does not say {text:?}: {:?}",
            self.0.lock().unwrap()
        );
    }
}

const HURRY: Times = Times {
    beat: Duration::from_millis(20),
    silence: Duration::from_millis(400),
    patience: Duration::from_secs(2),
    answer: Duration::from_millis(100),
    apart: Duration::from_millis(10),
    apart_at_most: Duration::from_millis(20),
    older: Duration::from_millis(50),
};

fn keep(ways: &watch::Sender<Option<Arc<web::Way>>>, notes: FieldNotes, lines: &Lines) -> Channel {
    let program = Program::default().notifications(notes);
    let keeper = Keeper::new(program, lines.log(), HURRY);
    Channel {
        task: tokio::spawn(keeper.run(ways.subscribe())),
    }
}

#[tokio::test]
async fn keeps_a_channel() {
    let mut idp = Idp::play().await;
    let (ways, lines) = (watch::Sender::new(None), Lines::default());
    let mut notes = FieldNotes::default();
    notes.ways.preset = Preset::Own;
    let channel = keep(&ways, notes, &lines);

    // As soon as it is connected, and with a token for this alone.
    ways.send_replace(Some(idp.way()));
    let mut first = idp.next().await;
    assert_eq!(first.auth, "Bearer t1");
    let Some(pb::open_request::What::Hello(hello)) = first.hears().await else {
        panic!("no hello");
    };
    assert_eq!(hello.subjects, [pb::Subject::SUBJECT_NOTIFICATIONS]);
    first.says(pb::Welcome::default()).await;
    assert!(!lines.has("idp can ask this program").await);
    for number in 0..3 {
        first.says(question(number)).await;
    }
    let mut seen = BTreeSet::new();
    for _ in 0..3 {
        let answer = first.answer().await;
        let Some(pb::answer::What::Ways(ways)) = answer.what else {
            panic!("{answer:?}");
        };
        assert_eq!(ways.preset, pb::WaysPreset::WAYS_PRESET_OWN);
        seen.insert(answer.number);
    }
    assert_eq!(seen, BTreeSet::from([0, 1, 2]));

    // The token is over: the next one has another.
    drop(first);
    let mut second = idp.next().await;
    assert_eq!(second.auth, "Bearer t2");
    // It beats, and leaves an idp that says nothing any more.
    second.says(pb::Welcome::default()).await;
    second.hears().await;
    let beat = second.hears().await;
    assert!(matches!(beat, Some(pb::open_request::What::Beat(_))));
    assert!(
        lines
            .has("no channel to idp: it says nothing any more")
            .await
    );
    let mut third = idp.next().await;
    third.says(pb::Welcome::default()).await;

    // Another way, and the end of the program.
    let mut other = Idp::play().await;
    ways.send_replace(Some(other.way()));
    third.is_left().await;
    let mut last = other.next().await;
    drop(channel);
    last.is_left().await;
}

#[tokio::test]
async fn an_idp_without_channels() {
    let mut idp = Idp::play().await;
    idp.refuses("invalid_scope");
    let lines = Lines::default();
    let ways = watch::Sender::new(Some(idp.way()));
    let _channel = keep(&ways, FieldNotes::default(), &lines);
    assert!(!lines.has("no channel to idp: it is older than this").await);
    let before = idp.tokens.load(Ordering::Relaxed);
    sleep(Duration::from_millis(120)).await;
    let more = idp.tokens.load(Ordering::Relaxed) - before;
    assert!(more <= 4, "{more} times");
    // Then it has an update, and after it something else is wrong.
    idp.refuses("");
    let open = idp.next().await;
    let no = ConnectError::new(ErrorCode::ResourceExhausted, "four are enough");
    open.says.send(Err(no)).await.unwrap();
    drop(open);
    assert!(
        lines
            .has("no channel to idp: resource_exhausted: four are enough")
            .await
    );
    idp.refuses("invalid_client");
    assert!(
        lines
            .has("no channel to idp: idp says 400, invalid_client")
            .await
    );
}

#[tokio::test]
async fn with_settings_of_its_own() {
    let mut idp = Idp::play().await;
    let settings = |address: &str, secret: &str| Settings {
        address: address.into(),
        client_id: "notes".into(),
        client_secret: Secret(secret.into()),
        ca: None,
        log: Lines::default().log(),
    };
    let program = Program::default().notifications(FieldNotes::default());
    let _channel = Channel::start(settings(&idp.at, "s"), program.clone()).unwrap();
    // One way for good, so the next channel goes the same.
    drop(idp.next().await);
    assert_eq!(idp.next().await.auth, "Bearer t2");
    for (address, secret) in [
        ("", "s"),
        (&*idp.at, ""),
        ("http://idp.example.org:8861", "s"),
    ] {
        let wrong = settings(address, secret);
        assert!(Channel::start(wrong, program.clone()).is_err(), "{address}");
    }
}

#[tokio::test]
async fn a_program_that_is_slow_or_breaks() {
    for says in ["slow", "panic"] {
        let mut idp = Idp::play().await;
        let lines = Lines::default();
        let ways = watch::Sender::new(Some(idp.way()));
        let notes = FieldNotes {
            says: says.into(),
            ..Default::default()
        };
        let _channel = keep(&ways, notes, &lines);
        let mut open = idp.next().await;
        open.says(question(1)).await;
        let Some(pb::answer::What::Refusal(no)) = open.answer().await.what else {
            panic!("no refusal");
        };
        assert_eq!(no.code, pb::RefusalCode::REFUSAL_CODE_NOT_NOW);
        assert!(lines.has("a question of idp was not answered").await);
    }
}

#[test]
fn both_languages_take_the_same_time() {
    let times = [USUAL.beat, USUAL.silence, USUAL.answer, USUAL.older];
    assert_eq!(times.map(|t| t.as_secs()), [20, 60, 3, 600]);
}
