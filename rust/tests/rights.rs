//! The questions of `cases/rights.json`, which the Go module answers as well.

mod asked;

use asked::{Asked, File, narrowed, read, read_all};
use idp_kit::rights::{Answer, Bundle, Reason, Rights, Step, Which, Who};

#[test]
fn cases() {
    let file = read("rights");
    let (now, cases) = (file.now, &file.cases);
    let (rights, programs) = file.read();
    let mut wrong = vec![];
    for case in cases {
        let got = case.ask(&rights, &programs, now).to_string();
        if got != case.is {
            wrong.push(format!("{}: {got}, want {}", case.says, case.is));
        }
    }
    for c in &file.choices {
        let got = rights.choices(&c.who, c.time.unwrap_or(now.time));
        if got != c.are {
            wrong.push(format!("{}: {got:?}, want {:?}", c.says, c.are));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Whoever chose a role gets the answer of somebody who was given that role
/// wherever they have one that contains it, and nothing else. So a choice never
/// gives more: over all cases by chance, with each role.
#[test]
fn a_choice_is_as_if_it_were_all_they_have() {
    let (mut asked, mut less) = (0, 0);
    for File {
        bundle, now, cases, ..
    } in &read_all("rights-by-chance")
    {
        let rights = Bundle::read(bundle.get().as_bytes()).unwrap().rights;
        for case in cases.iter().filter(|case| case.program.is_none()) {
            let a = Asked::new(case, *now);
            let keys: Vec<&str> = a.keys.iter().map(String::as_str).collect();
            let ask = |rights: &Rights, chosen| {
                let who = Who {
                    chosen,
                    ..a.who(&keys)
                };
                rights.check(&who, &case.action, &a.thing, &a.now)
            };
            let all = ask(&rights, None);
            for role in rights.roles.keys() {
                let only = narrowed(&rights, role);
                let got = ask(&rights, Some(role));
                let want = ask(&only, None);
                asked += 1;
                match got {
                    Answer::No(Reason::OtherRole) => {
                        assert_eq!(want, Answer::No(Reason::Missing), "{}", case.says);
                        let had = !matches!(all, Answer::No(Reason::Missing));
                        assert!(had, "{}", case.says);
                        less += 1;
                    }
                    got => assert_eq!(got, want, "{} as {role}", case.says),
                }
                assert!(!want.is_yes() || all.is_yes(), "{} as {role}", case.says);
            }
        }
    }
    assert!(asked > 1000 && less > 100, "{less} of {asked}");
}

/// `who` and `which` say what `check` says, by counting.
#[test]
fn the_other_questions_agree() {
    let file = read("rights");
    let (rights, programs) = file.read();
    for case in &file.cases {
        let asked = Asked::new(case, file.now);
        let keys: Vec<&str> = asked.keys.iter().map(String::as_str).collect();
        let who = asked.who(&keys);
        let program = case.program(&rights, &programs);
        let answer = case.ask(&rights, &programs, file.now).0;
        if answer != Answer::No(Reason::Mistake) {
            let which = match program {
                Some(program) => program.which(&case.action, &asked.now),
                None => rights.which(&who, &case.action, &asked.now),
            };
            let which = match which {
                Ok(Which::All) => true,
                Ok(Which::These(these)) => asked.thing.iter().any(|t| these.contains(t)),
                Err(_) => false,
            };
            assert_eq!(which, answer.is_yes(), "which: {}", case.says);
        }
        if let Some(program) = program {
            // Whatever gives it the action is named, and nobody says that it is let
            // in or not without looking.
            let mut by = program.grants(&case.action, asked.now.time);
            assert!(!answer.is_yes() || by.next().is_some(), "{}", case.says);
            let mut let_in = None;
            let _ = program.explain(&case.action, &asked.thing, &asked.now, &mut |step| {
                if let Step::LetIn(is) = step {
                    let_in = Some(is);
                }
            });
            let not = answer == Answer::No(Reason::NotLetIn);
            assert_eq!(let_in == Some(false), not, "{}", case.says);
            continue;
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
    let hash = "89e7c0707c533c4234129f9c2c12b0ec09f9d2f76effe92fe4cd8ecaf3d5c5f3";
    let keys = r#""keys": {"k1": {"sub": "ada", "name": "claude", "agent": true, "until": 7, "actions": ["a"], "secrets": [{"hash": "HASH", "until": 8}]}}"#;
    let text = read("rights").bundle.get().to_owned();
    let text = text.replacen("\"keys\": {}", &keys.replace("HASH", hash), 1);
    let changed = |from: &str, to: &str| {
        assert!(text.contains(from), "{from}");
        Bundle::read(text.replacen(from, to, 1).as_bytes())
    };
    let (bundle, programs) = Bundle::with_programs(text.as_bytes()).unwrap();
    let key = &bundle.issued["k1"];
    assert_eq!((bundle.format, &*key.sub, key.agent), (3, "ada", true));
    assert_eq!(
        programs.audience,
        "https://id.example.org/programs/field-notes"
    );
    let digest = &programs.all["digest"];
    assert_eq!((&*digest.name, digest.given.len()), ("Digest", 1));
    assert_eq!((key.until, key.secrets[0].until), (Some(7), Some(8)));
    assert_eq!(key.secrets[0].hash[0], 0x89);
    // What an older idp says.
    let mut older: serde_json::Value = serde_json::from_str(&text).unwrap();
    for (format, without) in [(2, &["audience", "programs"][..]), (1, &["keys"])] {
        let said = older.as_object_mut().unwrap();
        for name in without {
            said.remove(*name);
        }
        said["format"] = format.into();
        let read = Bundle::with_programs(older.to_string().as_bytes());
        let (bundle, programs) = read.unwrap();
        assert_eq!(
            (bundle.format, bundle.issued.len()),
            (format, format as usize - 1)
        );
        assert!(programs.all.is_empty() && programs.audience.is_empty());
    }
    let number = "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4";
    for (from, to) in [
        ("\"format\": 3", "\"format\": 1"),
        ("\"format\": 3", "\"format\": 2"),
        ("\"format\": 3", "\"format\": 4"),
        ("\"keys\": {\"k1\"", "\"kyes\": {\"k1\""),
        ("\"audience\"", "\"audienec\""),
        ("\"programs\"", "\"porgrams\""),
        ("\"name\": \"Digest\",", ""),
        ("\"name\": \"Digest\"", "\"name\": \"Digest\", \"news\": 1"),
        ("\"P-256\"", "\"P-384\""),
        ("\"EC\"", "\"RSA\""),
        ("\"kty\"", "\"kid\": \"k1\", \"kty\""),
        (number, &number[4..]),
        (&number[..4], "AAAA"),
        ("\"sub\": \"ada\", ", ""),
        ("\"name\": \"claude\", ", ""),
        ("\"agent\": true, ", ""),
        ("\"actions\": [\"a\"], ", ""),
        ("\"until\": 7", "\"since\": 7"),
        ("\"until\": 8", "\"since\": 8"),
        (hash, &hash[2..]),
        (&hash[..2], "zz"),
        ("\"format\": 3", "\"format\": 3, \"news\": 1"),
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
