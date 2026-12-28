//! A program that connects itself. The cases of `cases/pairing.json` are those
//! of the Go module as well.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use idp_kit::guard::{Account, Caller, Guard, Mode, Now, Store, StoreError};
use idp_kit::testing::{CLIENT_ID, CODE, PASSWORD, Switches, TestProvider};
use idp_kit::{
    About, Accounts, Change, Changed, Connection, Idp, KeyStore, Kind, Log, State, Trouble, Typed,
    Typing, Why, Wish,
};
use serde::Deserialize;
use serde_json::Map;
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;

const BACK: &str = "http://localhost/back";
const REGISTER: &str = "/oauth/register";
const MANIFEST: &str = r#"{
    "manifest": 1, "software": "field_notes", "version": 1, "title": "Field Notes",
    "actions": { "page.edit": { "title": "Write pages", "level": "change" } },
    "roles": { "editor": { "title": "Editor", "actions": ["page.edit"] } }
}"#;

/// The store of a program. It remembers what stood there before.
#[derive(Clone, Default)]
struct Memory(Arc<Mutex<Vec<String>>>);

impl Memory {
    fn with(text: &str) -> Memory {
        Memory(Arc::new(Mutex::new(vec![text.to_owned()])))
    }

    fn all(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }

    fn last(&self) -> String {
        self.all().pop().unwrap_or_default()
    }
}

impl KeyStore for Memory {
    async fn load(&self) -> Result<Option<String>, StoreError> {
        Ok(self.all().pop())
    }

    async fn swap(&self, before: Option<&str>, after: &str) -> Result<bool, StoreError> {
        // Two that start at once both look before one of them writes.
        tokio::task::yield_now().await;
        let mut all = self.0.lock().unwrap();
        let same = all.last().map(String::as_str) == before;
        if same {
            all.push(after.to_owned());
        }
        Ok(same)
    }
}

impl Store for Memory {
    async fn load(&self) -> Result<Option<String>, StoreError> {
        Ok(self.all().pop())
    }

    async fn save(&self, text: &str) -> Result<(), StoreError> {
        self.0.lock().unwrap().push(text.to_owned());
        Ok(())
    }
}

fn about() -> About {
    About {
        redirect: BACK.into(),
        after_logout: Some("http://localhost/".into()),
        backchannel_logout: None,
        name: None,
        software: "field_notes".into(),
        version: "1.4.0".into(),
        accounts: vec![Accounts::Link, Accounts::ChangeHere],
    }
}

fn quiet() -> Log {
    Arc::new(|_| {})
}

async fn open(line: Option<&str>, store: &Memory) -> Idp {
    let idp = Idp::open(line, about(), store.clone(), quiet()).await;
    idp.unwrap()
}

/// Waits until it stands like this.
async fn until(idp: &Idp, good: impl Fn(&State) -> bool) -> State {
    for _ in 0..200 {
        if good(&idp.state()) {
            return idp.state();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("it stays {:?}", idp.state());
}

async fn connected(idp: &Idp) {
    until(idp, |s| matches!(s, State::Connected(_))).await;
}

async fn sign_in(there: &TestProvider, idp: &Idp) -> String {
    let provider = idp.provider().expect("a connection");
    let (address, trip) = provider.begin(Wish::SignIn).await.unwrap();
    let query = there.visit(&address).await;
    assert_eq!(
        provider.finish(&trip, &query).await.unwrap().subject,
        "sub-1"
    );
    address
}

/// It signs what it asks for, and trusts no address but idp's own.
#[tokio::test]
async fn passwords_with_a_key() {
    let there = TestProvider::start().await;
    let types = async |idp: &Idp, password: &str| {
        let provider = idp.provider().expect("a connection");
        let typing = Typing {
            address: "ada@example.org".into(),
            password: password.into(),
            from: "192.0.2.7".parse().unwrap(),
            user_agent: None,
        };
        provider.sign_in_here(typing).await
    };
    let idp = open(Some(&there.line()), &Memory::default()).await;
    connected(&idp).await;
    let Ok(Typed::Person { person, .. }) = types(&idp, PASSWORD).await else {
        panic!("nobody has come")
    };
    let change = Change {
        session: person.session,
        current: PASSWORD.into(),
        new: "another good password".into(),
        from: "192.0.2.7".parse().unwrap(),
    };
    let changed = idp.provider().unwrap().change_password(change).await;
    assert_eq!(changed, Ok(Changed::Done));

    // Another program, that is told another address.
    let elsewhere = "https://evil.example/oauth/challenge";
    let name = "authorization_challenge_endpoint";
    there.set(Switches {
        discovery: Map::from_iter([(name.into(), elsewhere.into())]),
        ..Switches::default()
    });
    let idp = open(Some(&there.line()), &Memory::default()).await;
    connected(&idp).await;
    let refusal = types(&idp, "another good password").await.unwrap_err();
    let why = format!("the provider names {elsewhere:?}, which is not for programs");
    assert_eq!((refusal.kind, refusal.reason), (Kind::Unavailable, why));
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    #[serde(default)]
    used: bool,
    /// A line without a pairing key.
    #[serde(default)]
    bare: bool,
    #[serde(default)]
    switches: Switches,
    want: String,
    reason: String,
}

#[tokio::test]
async fn cases() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../cases/pairing.json");
    let all = std::fs::read_to_string(path).unwrap();
    for case in serde_json::from_str::<Vec<Case>>(&all).unwrap() {
        let there = TestProvider::start().await;
        let mut line = there.line();
        if case.bare {
            line.truncate(line.find('#').unwrap() + 1);
        }
        if case.used {
            connected(&open(Some(&line), &Memory::default()).await).await;
        }
        there.set(case.switches);
        let store = Memory::default();
        let idp = open(None, &store).await;
        assert_eq!(idp.state(), State::Off);
        let (want, reason) = match idp.connect(&line).await.unwrap() {
            State::Connected(id) => ("connected", id),
            State::Connecting(why) => ("connecting", why.unwrap()),
            State::Asking { code, .. } => ("asking", code),
            State::Trouble(Trouble { why, reason }) => (why.as_str(), reason),
            other => panic!("{}: {other:?}", case.name),
        };
        assert_eq!(
            (want, &reason),
            (&*case.want, &case.reason),
            "{}",
            case.name
        );
        // Only what may still work is tried again.
        let kept = store.last().contains("\"next\"");
        let goes_on = matches!(want, "connecting" | "asking");
        assert_eq!(kept, goes_on, "{}", case.name);
    }
}

#[tokio::test]
async fn one_line_and_nothing_else() {
    let there = TestProvider::start().await;
    there.give("sub-1", &["editor"]);
    let (line, store) = (there.line(), Memory::default());
    let idp = open(Some(&line), &store).await;
    // The guard is there from the beginning, and works when idp does.
    let guard = Guard::with(&idp, MANIFEST, Mode::Idp, quiet(), Memory::default());
    let guard = guard.await.unwrap();
    connected(&idp).await;

    let said = there.registration().unwrap();
    assert_eq!(said["software_id"], "field_notes");
    assert_eq!(
        said["idp_accounts"],
        serde_json::json!(["link", "change_here"])
    );
    let address = sign_in(&there, &idp).await;
    let address = url::Url::parse(&address).unwrap();
    let names: Vec<_> = address.query_pairs().map(|(n, _)| n.into_owned()).collect();
    assert_eq!(
        names,
        ["client_id", "request_uri"],
        "the browser knows no more"
    );

    let ada = Account {
        id: "7",
        sub: Some("sub-1"),
        ..Account::default()
    };
    let may = || guard.check(&ada, "page.edit", &[], &Now::default());
    for _ in 0..100 {
        if may().for_person().is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(may().for_person().is_none(), "{:?}", guard.standing());

    // Started again, with the line that is used up: what was kept counts, and
    // idp is not asked.
    assert!(!store.last().contains("idpp_"));
    drop(idp);
    let before = there.asked(REGISTER);
    let idp = open(Some(&line), &store).await;
    assert_eq!(idp.state(), State::Connected(CLIENT_ID.into()));
    sign_in(&there, &idp).await;
    assert_eq!(there.asked(REGISTER), before);
    // The same line pasted once more changes nothing.
    let text = store.last();
    let again = idp.connect(&line).await.unwrap();
    assert_eq!((again, store.last()), (idp.state(), text));
}

#[tokio::test]
async fn asking_without_a_pairing_key() {
    let there = TestProvider::start().await;
    there.set(Switches {
        may_ask: true,
        ..Switches::default()
    });
    let mut line = there.line();
    line.truncate(line.find('#').unwrap() + 1);
    let store = Memory::default();
    let idp = open(Some(&line), &store).await;
    let asks = |s: &State| matches!(s, State::Asking { .. });
    let declined = |s: &State| matches!(s, State::Trouble(t) if t.why == Why::Declined);
    let State::Asking { code, link } = until(&idp, asks).await else {
        unreachable!()
    };
    assert_eq!(code, CODE);
    assert!(link.ends_with("/admin/connect?code=WDJB-MJHT"), "{link}");
    assert!(idp.provider().is_none());

    // Started again, or pasted once more: it is the same program that asks.
    let key = || there.registration().unwrap()["jwks"].clone();
    let first = key();
    drop(idp);
    let idp = open(Some(&line), &store).await;
    until(&idp, asks).await;
    assert!(asks(&idp.connect(&line).await.unwrap()));
    assert_eq!(key(), first);

    // After a no it does not ask by itself, not even when it is started again.
    there.decline();
    until(&idp, declined).await;
    drop(idp);
    let before = there.asked(REGISTER);
    let idp = open(Some(&line), &store).await;
    assert!(declined(&idp.state()), "{idp:?}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(there.asked(REGISTER), before);

    // Somebody pastes the line and so begins anew.
    assert!(asks(&idp.connect(&line).await.unwrap()));
    assert_ne!(key(), first);
    there.approve();
    connected(&idp).await;
    sign_in(&there, &idp).await;
    let text = store.last();
    assert!(!text.contains("declined") && !text.contains("\"next\""));
    assert!(line.starts_with(idp.provider().unwrap().issuer()));
}

#[tokio::test]
async fn a_lost_answer_and_every_place_to_stop() {
    let there = TestProvider::start().await;
    there.set(Switches {
        answer_lost: true,
        ..Switches::default()
    });
    let (line, store) = (there.line(), Memory::default());
    let idp = open(Some(&line), &store).await;
    until(&idp, |s| matches!(s, State::Connecting(Some(_)))).await;
    assert!(idp.provider().is_none());
    there.set(Switches::default());
    connected(&idp).await;
    drop(idp);

    // Whatever stood in the store when it was stopped: it goes on from there.
    let all = store.all();
    assert_eq!(all.len(), 2, "the key before anything is sent, and the end");
    for text in all {
        let idp = open(Some(&line), &Memory::with(&text)).await;
        connected(&idp).await;
        sign_in(&there, &idp).await;
    }
}

#[tokio::test]
async fn two_that_start_at_once_are_one_program() {
    let there = TestProvider::start().await;
    let (line, store) = (there.line(), Memory::default());
    let (one, two) = tokio::join!(open(Some(&line), &store), open(Some(&line), &store));
    connected(&one).await;
    connected(&two).await;
    sign_in(&there, &one).await;
    sign_in(&there, &two).await;
}

#[tokio::test]
async fn removed_and_connected_anew() {
    let there = TestProvider::start().await;
    let (line, store) = (there.line(), Memory::default());
    let idp = open(Some(&line), &store).await;
    connected(&idp).await;
    there.forget();
    let begun = idp.provider().unwrap().begin(Wish::SignIn).await;
    assert_eq!(begun.unwrap_err().kind, Kind::Unavailable);
    let state = until(&idp, |s| matches!(s, State::Trouble(_))).await;
    let State::Trouble(trouble) = state else {
        unreachable!()
    };
    assert_eq!(trouble.why, Why::Unknown, "{trouble:?}");
    assert!(idp.provider().is_none());

    // Not by the old line, and not by itself; by a new one, with a new key.
    let State::Trouble(trouble) = idp.connect(&line).await.unwrap() else {
        panic!("the old line works")
    };
    assert_eq!(trouble.why, Why::Refused);
    let key = there.registration().unwrap()["jwks"].clone();
    let new = there.line();
    assert_eq!(
        idp.connect(&new).await.unwrap(),
        State::Connected(CLIENT_ID.into())
    );
    assert_ne!(there.registration().unwrap()["jwks"], key);
    sign_in(&there, &idp).await;

    // A new key in the environment counts as well, an old connection goes on
    // while it does not work.
    let text = store.last();
    let idp = open(Some(&format!("{new}x")), &store).await;
    assert_eq!(idp.state(), State::Connected(CLIENT_ID.into()));
    tokio::time::sleep(Duration::from_millis(300)).await;
    sign_in(&there, &idp).await;
    assert_eq!(store.last(), text);
}

#[tokio::test]
async fn a_copy_is_not_the_original() {
    let there = TestProvider::start().await;
    let store = Memory::default();
    connected(&open(Some(&there.line()), &store).await).await;
    let elsewhere = About {
        redirect: "https://test.example.org/back".into(),
        ..about()
    };
    let copy = Memory::with(&store.last());
    let idp = Idp::open(None, elsewhere.clone(), copy.clone(), quiet());
    let idp = idp.await.unwrap();
    let guard = Guard::with(&idp, MANIFEST, Mode::Idp, quiet(), Memory::default());
    let _guard = guard.await.unwrap();
    assert!(idp.provider().is_none(), "not even at first");
    assert!(idp.proof_for("field-notes").is_err(), "nor does it sign");
    let state = until(&idp, |s| matches!(s, State::Trouble(_))).await;
    let State::Trouble(trouble) = state else {
        unreachable!()
    };
    let reason = "idp knows this program at http://localhost, not at https://test.example.org: \
                  this one is a copy, or it has moved";
    assert_eq!((trouble.why, &*trouble.reason), (Why::Elsewhere, reason));
    assert!(idp.provider().is_none());
    let refused = idp.proof_for("field-notes").unwrap_err().to_string();
    assert_eq!(refused, format!("not connected with idp: {reason}"));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(there.asked("/permissions/manifest"), 0);

    // It has moved, and an administrator says so at idp.
    there.move_program(&[&elsewhere.redirect]);
    let idp = Idp::open(None, elsewhere, copy, quiet()).await.unwrap();
    connected(&idp).await;
}

/// It says to another program who it is, and idp is not asked for it.
#[tokio::test]
async fn a_proof_for_another_program() {
    let there = TestProvider::start().await;
    let store = Memory::default();
    let idp = open(None, &store).await;
    let refused = |idp: &Idp, id: &str| idp.proof_for(id).unwrap_err().to_string();
    let why = "not connected with idp: there is no key that idp knows";
    assert_eq!(refused(&idp, CLIENT_ID), why);
    idp.connect(&there.line()).await.unwrap();
    for id in ["", "field notes", "a/b", "https://evil.example"] {
        assert!(refused(&idp, id).ends_with(": this is no id"), "{id}");
    }

    // The other side is the same kit. idp says what the key of this one is.
    let key = there.registration().unwrap()["jwks"]["keys"][0].clone();
    let known = serde_json::json!({ CLIENT_ID: {
        "name": "Digest", "keys": [key], "roles": [{ "id": "g1", "role": "editor" }]
    } });
    there.set(Switches {
        rights: Map::from_iter([("programs".into(), known)]),
        ..Switches::default()
    });
    let guard = Guard::with(&idp, MANIFEST, Mode::Idp, quiet(), Memory::default());
    let guard = guard.await.unwrap().takes_programs();
    let good = idp.proof_for(CLIENT_ID).unwrap();
    assert!(!format!("{good:?}").contains(good.reveal()));
    let Caller::Program(digest) = guard.caller(Some(good.reveal())).await.unwrap() else {
        panic!("it is nobody")
    };
    let may = guard.check_program(&digest, "page.edit", &[], &Now::default());
    assert!(may.is_yes() && digest.by() == "Digest (program)");

    // idp is away, and each call has a proof of its own.
    there.set(Switches {
        down: true,
        ..Switches::default()
    });
    let next = idp.proof_for(CLIENT_ID).unwrap();
    assert_ne!(next.reveal(), good.reveal());
    assert!(guard.caller(Some(next.reveal())).await.is_ok());
    let other = idp.proof_for("wiki").unwrap();
    let e = guard.caller(Some(other.reveal())).await.unwrap_err();
    assert!(
        e.reason.ends_with("/programs/wiki, not for this program"),
        "{e}"
    );

    // idp does not take it for what the program signs for idp.
    there.set(Switches::default());
    let good = idp.proof_for(CLIENT_ID).unwrap();
    let assertion = good.reveal().trim_start_matches("Bearer ").to_owned();
    let form = [
        ("client_id", CLIENT_ID),
        (
            "client_assertion_type",
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        ),
        ("client_assertion", &assertion),
    ];
    let asked = reqwest::Client::new().post(format!("{}/token", there.address()));
    let asked = asked.header("content-type", "application/x-www-form-urlencoded");
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish();
    assert_eq!(asked.body(body).send().await.unwrap().status(), 401);

    // idp knows it no more, and so nobody is told that it does.
    there.forget();
    let _ = idp.provider().unwrap().begin(Wish::SignIn).await;
    until(&idp, |s| matches!(s, State::Trouble(_))).await;
    assert!(refused(&idp, CLIENT_ID).starts_with("not connected with idp: "));
}

/// Stands in front of the provider and ends TLS, like idp at its internal
/// address. Returns its port and the certificate of its CA.
async fn tls_before(there: &TestProvider, name: &str) -> (u16, String, Vec<u8>) {
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
    let key = KeyPair::generate().unwrap();
    let own = CertificateParams::new([name.to_owned()]).unwrap();
    let own = own.signed_by(&key, &ca).unwrap();
    let key = key.serialize_der().try_into().unwrap();
    let provider = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider();
    let tls = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![own.der().clone()], key)
        .unwrap();
    let tls = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let behind = there.address().trim_start_matches("http://").to_owned();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (tls, behind) = (tls.clone(), behind.clone());
            tokio::spawn(async move {
                let Ok(mut stream) = tls.accept(stream).await else {
                    return;
                };
                let mut there = TcpStream::connect(behind).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut there).await;
            });
        }
    });
    let print = Sha256::digest(ca.der()).to_vec();
    (port, ca.pem(), print)
}

/// T46: whoever is not the idp of the line hears nothing.
#[tokio::test]
async fn the_right_idp_and_no_other() {
    let there = TestProvider::start().await;
    let key = there.line().split_once("key=").unwrap().1.to_owned();
    let line = |port: u16, print: &[u8]| {
        let print = URL_SAFE_NO_PAD.encode(print);
        format!("https://id.test/#at=localhost:{port}&ca={print}&key={key}")
    };
    let (port, pem, print) = tls_before(&there, "localhost").await;
    let (other, other_pem, other_print) = tls_before(&there, "somebody.else").await;
    there.behind("https://id.test", &format!("https://localhost:{port}"));
    let store = Memory::default();
    let idp = open(None, &store).await;
    let tried = |port, print: &[u8]| {
        let line = line(port, print);
        let idp = &idp;
        async move { idp.connect(&line).await.unwrap() }
    };

    there.set_ca(&pem);
    let state = tried(port, &other_print).await;
    let State::Trouble(trouble) = state else {
        panic!("{state:?}")
    };
    assert_eq!(trouble.why, Why::NotIdp, "{trouble:?}");
    there.set_ca(&other_pem);
    // The right CA, and a certificate for another name.
    let state = tried(other, &other_print).await;
    assert!(matches!(state, State::Connecting(Some(_))), "{state:?}");
    // Somebody shows the right certificate and does not have its key.
    let state = tried(port, &other_print).await;
    assert!(matches!(state, State::Connecting(Some(_))), "{state:?}");
    assert_eq!(there.asked(REGISTER), 0);

    // Both of them, as while a CA is changed.
    there.set_ca(&format!("{other_pem}{pem}"));
    let state = tried(port, &print).await;
    assert_eq!(state, State::Connected(CLIENT_ID.into()));
    sign_in(&there, &idp).await;
    assert!(!store.last().contains(other_pem.lines().nth(1).unwrap()));

    // The line for everybody says that idp has another CA now.
    let bare = |line: String| line.split_once("&key").unwrap().0.to_owned();
    let idp = open(Some(&bare(line(other, &other_print))), &store).await;
    until(&idp, |s| matches!(s, State::Connecting(Some(_)))).await;
    assert!(store.last().contains(&format!("localhost:{other}")));
    // And then that it has the first one again.
    let state = idp.connect(&bare(line(port, &print))).await.unwrap();
    assert_eq!(state, State::Connected(CLIENT_ID.into()));
}

/// A program that came to its connection in another way does what every other one
/// does, and keeps nothing.
#[tokio::test]
async fn a_connection_that_is_known() {
    let there = TestProvider::start().await;
    let key = there.line().split_once("key=").unwrap().1.to_owned();
    let (port, pem, print) = tls_before(&there, "localhost").await;
    there.behind("https://id.test", &format!("https://localhost:{port}"));
    there.set_ca(&pem);
    let print = URL_SAFE_NO_PAD.encode(print);
    let line = format!("https://id.test/#at=localhost:{port}&ca={print}&key={key}");
    let first = open(Some(&line), &Memory::default()).await;
    connected(&first).await;
    let good = first.connection().unwrap();
    drop(first);
    let is = (&*good.issuer, &*good.client_id);
    assert_eq!(is, ("https://id.test", CLIENT_ID));
    assert!(!format!("{good:?} {good:#?}").contains(good.key.reveal()));

    let before = there.asked(REGISTER);
    let again = Connection {
        address: format!("{}/", good.address),
        ..good.clone()
    };
    let idp = Idp::known(again, about(), quiet()).await.unwrap();
    assert_eq!(idp.state(), State::Connected(CLIENT_ID.into()));
    assert_eq!(idp.connection().as_ref(), Some(&good));
    assert_eq!(idp.provider().unwrap().host(), "id.test");
    sign_in(&there, &idp).await;
    assert_eq!(there.asked(REGISTER), before);

    type Spoil = fn(&mut Connection);
    let all: [(&str, Spoil); 6] = [
        ("issuer ", |c| c.issuer = "id.test".into()),
        ("address ", |c| c.address = "http://idp.internal".into()),
        ("client id: missing", |c| c.client_id = String::new()),
        ("the program's own key ", |c| c.key = "geheim".into()),
        ("connection: with https", |c| c.ca = None),
        ("connection: with https", |c| {
            c.issuer = "http://localhost".into();
        }),
    ];
    for (wrong, spoil) in all {
        let mut one = good.clone();
        spoil(&mut one);
        let e = Idp::known(one, about(), quiet()).await.unwrap_err();
        assert!(e.to_string().starts_with(wrong), "{wrong}: {e}");
    }
}
