//! The cases of `cases/programs.json`, which the Go module passes as well, and
//! what becomes of a program over time.

use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use idp_kit::guard::{Caller, Program};
use serde_json::Map;

use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Programs {
    #[serde(rename = "about")]
    _about: String,
    /// The one of digest.
    key: Value,
    audience: String,
    programs: Value,
    #[serde(rename = "proofs_about")]
    _proofs_about: String,
    proofs: Vec<Brings>,
    questions: Vec<Asks>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Brings {
    says: String,
    mode: Option<String>,
    takes: Option<bool>,
    text: Option<String>,
    #[serde(default)]
    header: Map<String, Value>,
    #[serde(default)]
    claims: Map<String, Value>,
    #[serde(default)]
    sign: Sign,
    #[serde(default)]
    longer: usize,
    #[serde(default)]
    twice: bool,
    #[serde(default)]
    heard: i64,
    #[serde(default)]
    switches: Switches,
    #[serde(default)]
    asks: bool,
    by: Option<String>,
    status: Option<u16>,
    reason: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "snake_case")]
enum Sign {
    #[default]
    Right,
    Stranger,
    Public,
    Nobody,
    Missing,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Asks {
    says: String,
    mode: Option<String>,
    program: String,
    by: String,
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

fn change(said: &mut Value, changes: &Map<String, Value>) {
    let said = said.as_object_mut().unwrap();
    for (name, change) in changes {
        match change {
            Value::Null => drop(said.remove(name)),
            Value::Object(o) if o.contains_key("in") => {
                let at = clock() + o["in"].as_i64().unwrap();
                said.insert(name.clone(), json!(at));
            }
            other => drop(said.insert(name.clone(), other.clone())),
        }
    }
}

impl Programs {
    fn read() -> Programs {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../cases/programs.json");
        let text = std::fs::read_to_string(path).unwrap();
        serde_json::from_str(&text).unwrap()
    }

    /// The bundle of the guard in format 3.
    fn bundle(&self, file: &File) -> Value {
        let mut all = file.with_keys();
        all["format"] = json!(3);
        all["audience"] = json!(self.audience);
        all["programs"] = self.programs.clone();
        all
    }

    fn sign(&self, case: &Brings) -> String {
        let mut header = json!({ "alg": "ES256", "typ": "idp-program+jwt" });
        change(&mut header, &case.header);
        let mut claims = json!({
            "iss": "digest", "sub": "digest", "aud": self.audience,
            "iat": clock(), "exp": clock() + 60, "jti": "one of many",
        });
        change(&mut claims, &case.claims);
        if case.longer > 0 {
            claims["more"] = json!("x".repeat(case.longer));
        }
        let part = |said: &Value| URL_SAFE_NO_PAD.encode(said.to_string());
        let said = format!("{}.{}", part(&header), part(&claims));
        let number = |name: &str| URL_SAFE_NO_PAD.decode(self.key[name].as_str().unwrap());
        let public = [vec![4], number("x").unwrap(), number("y").unwrap()].concat();
        let way = &ECDSA_P256_SHA256_FIXED_SIGNING;
        let signed = match case.sign {
            Sign::Missing => return said,
            Sign::Nobody => vec![],
            Sign::Public => {
                let key = hmac::Key::new(hmac::HMAC_SHA256, &public);
                hmac::sign(&key, said.as_bytes()).as_ref().to_vec()
            }
            Sign::Right | Sign::Stranger => {
                let own = number("d").unwrap();
                let key = match case.sign {
                    Sign::Right => {
                        EcdsaKeyPair::from_private_key_and_public_key(way, &own, &public)
                    }
                    _ => Ok(EcdsaKeyPair::generate(way).unwrap()),
                };
                let signed = key.unwrap().sign(&SystemRandom::new(), said.as_bytes());
                signed.unwrap().as_ref().to_vec()
            }
        };
        format!("{said}.{}", URL_SAFE_NO_PAD.encode(signed))
    }
}

async fn one_proof(file: &File, programs: &Programs, case: &Brings) {
    let (there, lines) = (TestProvider::start().await, Lines::default());
    let bundle = programs.bundle(file);
    let mut switches = case.switches.clone();
    switches.rights = bundle.as_object().unwrap().clone();
    // Then nobody hears idp any later.
    switches.silent = !case.asks;
    there.set(switches);
    let mode = case.mode.as_deref().unwrap_or("idp").parse().unwrap();
    let settings = there.guard(mode, lines.log());
    let row = Row::of(case.heard, &bundle);
    let manifest = file.manifest.to_string();
    let mut guard = Guard::start(&manifest, settings, row).await.unwrap();
    if case.takes != Some(false) {
        guard = guard.takes_programs();
    }
    let proof = programs.sign(case);
    let text = case.text.as_deref().unwrap_or("Bearer {proof}");
    let text = text.replace("{proof}", &proof);
    let mut is = guard.caller(Some(&text)).await;
    if case.twice {
        assert!(matches!(is, Ok(Caller::Program(_))), "{is:?}");
        is = guard.caller(Some(&text)).await;
    }
    match (&is, &case.by, case.status) {
        (Ok(Caller::Program(program)), Some(by), None) => {
            assert_eq!((&*program.id, &program.by()), ("digest", by));
        }
        (Err(refused), None, Some(status)) => {
            let reason = case.reason.as_ref();
            let is = (refused.status(), Some(&refused.reason));
            assert_eq!(is, (status, reason), "{}", case.says);
        }
        (Ok(Caller::Nobody), None, None) => {}
        _ => panic!("{}: {is:?}", case.says),
    }
    // Whoever knows no programs takes none for a key or a person.
    assert_eq!(guard.machine(Some(&text)).await, Ok(None), "{}", case.says);
    if let Some((_, signed)) = proof.rsplit_once('.').filter(|(_, s)| s.len() > 9) {
        let said = format!("{is:?} {guard:?} {:?}", lines.with(""));
        assert!(!said.contains(signed), "{said}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn proofs() {
    let all = Arc::new((cases(), Programs::read()));
    let mut running = tokio::task::JoinSet::new();
    for i in 0..all.1.proofs.len() {
        let all = all.clone();
        running.spawn(async move { one_proof(&all.0, &all.1, &all.1.proofs[i]).await });
    }
    while let Some(done) = running.join_next().await {
        done.unwrap();
    }
}

#[tokio::test]
async fn what_programs_may_do() {
    let (file, programs) = (cases(), Programs::read());
    let there = TestProvider::start().await;
    there.set(Switches {
        silent: true,
        ..Switches::default()
    });
    for q in &programs.questions {
        let lines = Lines::default();
        let mode = q.mode.as_deref().unwrap_or("idp").parse().unwrap();
        let settings = there.guard(mode, lines.log());
        let row = Row::of(q.heard, &programs.bundle(&file));
        let guard = Guard::start(&file.manifest.to_string(), settings, row).await;
        let guard = guard.unwrap().takes_programs();
        let all = guard.programs();
        let program = all.iter().find(|p| p.id == q.program).unwrap();
        assert_eq!(program.by(), q.by, "{}", q.says);
        // Twice, and it is logged once.
        let ask = || guard.check_program(program, &q.action, &things(&q.thing), &q.now.read());
        let _ = ask();
        let decision = ask();
        assert_eq!(decision.for_log(), q.log, "{}", q.says);
        assert_eq!(decision.is_yes(), q.person.is_none(), "{}", q.says);
        let refusal = decision.for_person();
        let person = refusal.as_ref().map(ToString::to_string);
        assert_eq!(person, q.person, "{}", q.says);
        if let Some(json) = &q.json {
            assert_eq!(serde_json::to_value(refusal).unwrap(), *json, "{}", q.says);
        }
        assert_eq!(decision.challenge(None), None, "{}", q.says);
        assert_eq!(lines.with(""), Vec::from_iter(q.logs.clone()), "{}", q.says);
    }
}

async fn comes_in(guard: &Guard, text: &str) -> Result<Program, KeyRefused> {
    match guard.caller(Some(text)).await? {
        Caller::Program(program) => Ok(program),
        other => panic!("{other:?}"),
    }
}

fn does(guard: &Guard, program: &Program, action: &str) -> bool {
    let thing = [Thing::new("notebook", "42")];
    let decision = guard.check_program(program, action, &thing, &Now::default());
    decision.is_yes()
}

#[tokio::test]
async fn a_program_lives() {
    let (there, guard, _) = running(&Row::default()).await;
    let guard = guard.takes_programs();
    let ends = |start: Instant| assert!(start.elapsed() < Duration::from_secs(3));

    // It comes in the moment it was given a role.
    there.give_program("digest", &["reader"]);
    let start = Instant::now();
    let digest = comes_in(&guard, &there.proof("digest")).await.unwrap();
    ends(start);
    assert_eq!((&*digest.id, &*digest.name), ("digest", "digest"));
    assert!(does(&guard, &digest, "notebook.read") && !does(&guard, &digest, "page.edit"));
    let once = there.proof("digest");
    assert!(comes_in(&guard, &once).await.is_ok());
    assert!(comes_in(&guard, &once).await.is_err());

    // A key goes its own way, and so does whoever brings nothing.
    let key = format!("Bearer {}", there.make_key(claude()));
    let is = guard.caller(Some(&key)).await;
    assert!(matches!(is, Ok(Caller::Machine(m)) if m.name == "claude"));
    assert_eq!(guard.caller(None).await, Ok(Caller::Nobody));

    // Connected anew: with the new key at once, and no more with the old one.
    let old = there.proof("digest");
    there.connect_program_anew("digest");
    let start = Instant::now();
    assert!(comes_in(&guard, &there.proof("digest")).await.is_ok());
    ends(start);
    assert!(comes_in(&guard, &old).await.is_err());

    // Another role, and then none.
    let begun = there.proof("digest");
    there.give_program("digest", &["editor"]);
    let what = || "its new role does not come".into();
    until(what, || does(&guard, &digest, "page.edit")).await;
    there.take_program("digest");
    let what = || "it goes on".into();
    until(what, || !does(&guard, &digest, "notebook.read")).await;
    assert!(comes_in(&guard, &begun).await.is_err() && guard.programs().is_empty());

    let what = || format!("came: {:?}", there.programs_used());
    let told = || there.programs_used().iter().any(|id| id == "digest");
    until(what, told).await;
}

/// Whoever lets no programs in does not make idp offer them, and an idp from
/// before knows none. When it is a newer one they come, though the rights are the
/// same.
#[tokio::test]
async fn only_who_takes_them_in_hears_of_programs() {
    let row = Row::default();
    let (there, guard, lines) = running(&row).await;
    let said = |name: &str| {
        let said = there.said("/permissions/bundle").remove(name);
        said.unwrap_or_default()
    };
    there.give_program("digest", &["reader"]);
    lines.wait_for("rights 1.3 are here").await;
    until(|| "it does not ask".into(), || said("have") == "1.3").await;
    assert_eq!(said("reads"), "2");
    assert!(!row.text().unwrap().contains("digest") && guard.programs().is_empty());
    assert!(comes_in(&guard, &there.proof("digest")).await.is_err());

    let without = json!({ "format": 2, "programs": null, "audience": null });
    there.set(Switches {
        rights: without.as_object().unwrap().clone(),
        ..Switches::default()
    });
    let guard = guard.takes_programs();
    until(|| "it does not say so".into(), || said("reads") == "3").await;
    assert!(comes_in(&guard, &there.proof("digest")).await.is_err());
    assert!(writes(&guard, "ada") && guard.programs().is_empty());

    // It goes away, and a newer one comes back.
    there.set(down());
    lines.wait_for("no news about rights: idp says 502").await;
    there.set(Switches::default());
    let come = || guard.programs().len() == 1;
    until(|| "no programs come".into(), come).await;
    assert_eq!(guard.standing().at.unwrap().to_string(), "1.3");
    assert!(comes_in(&guard, &there.proof("digest")).await.is_ok());
}
