//! The questions of `cases/rights.json`, which the Go module answers as well.

mod asked;

use asked::{Asked, File, read};
use idp_kit::rights::{Answer, Bundle, Reason, Which, Who};

#[test]
fn cases() {
    let File { bundle, now, cases } = read("rights");
    let rights = Bundle::read(bundle.get().as_bytes()).unwrap().rights;
    let mut wrong = vec![];
    for case in &cases {
        let got = case.ask(&rights, now).to_string();
        if got != case.is {
            wrong.push(format!("{}: {got}, want {}", case.says, case.is));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// `who` and `which` say what `check` says, by counting.
#[test]
fn the_other_questions_agree() {
    let File { bundle, now, cases } = read("rights");
    let rights = Bundle::read(bundle.get().as_bytes()).unwrap().rights;
    for case in &cases {
        let asked = Asked::new(case, now);
        let keys: Vec<&str> = asked.keys.iter().map(String::as_str).collect();
        let who = asked.who(&keys);
        let answer = rights.check(&who, &case.action, &asked.thing, &asked.now);
        if answer != Answer::No(Reason::Mistake) {
            let which = match rights.which(&who, &case.action, &asked.now) {
                Ok(Which::All) => true,
                Ok(Which::These(these)) => asked.thing.iter().any(|t| these.contains(t)),
                Err(_) => false,
            };
            assert_eq!(which, answer.is_yes(), "which: {}", case.says);
        }
        // Somebody in person who has it now is among those who can have it.
        let may = rights.who(&case.action, &asked.thing, asked.now.time);
        let person = rights.check(
            &Who::person(&case.who),
            &case.action,
            &asked.thing,
            &asked.now,
        );
        if matches!(person, Answer::Yes(_) | Answer::Needs { .. }) {
            assert!(may.contains(&case.who.as_str()), "who: {}", case.says);
        }
        if matches!(person, Answer::No(Reason::Missing | Reason::NotLetIn)) {
            assert!(!may.contains(&case.who.as_str()), "who: {}", case.says);
        }
    }
}

/// What this kit does not know is refused, not left out.
#[test]
fn strange_bundles() {
    let text = read("rights").bundle.get().to_owned();
    let changed = |from: &str, to: &str| {
        assert!(text.contains(from), "{from}");
        Bundle::read(text.replacen(from, to, 1).as_bytes())
    };
    assert!(changed("\"format\": 1", "\"format\": 1").is_ok());
    for (from, to) in [
        ("\"format\": 1", "\"format\": 2"),
        ("\"format\": 1", "\"format\": 1, \"news\": 1"),
        ("\"level\": \"read\"", "\"level\": \"look\""),
        ("\"proof\": \"again\"", "\"proof\": \"blood\""),
        ("\"person_only\"", "\"person_onyl\""),
        ("\"signed_in_within\"", "\"weather\""),
        ("\"passkey\"", "\"password\""),
        ("\"everybody\"", "\"nobody\""),
        ("192.168.0.0/16", "192.168.0.0/33"),
        ("192.168.0.0/16", "home"),
        ("\"everything\": true", "\"everything\": false"),
        ("\"until\": 1814313600", "\"until\": \"June\""),
        ("\"fresh\"", "\"stale\""),
    ] {
        assert!(changed(from, to).is_err(), "{from} -> {to}");
    }
}
