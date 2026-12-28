//! Another program that comes by itself, with something that it signed: who it
//! is, for whom, and when (`specs/016-service-identity/plan.md` in `jean/idp`).

use std::collections::HashMap;
use std::sync::{Arc, PoisonError};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, Validation};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use super::machine::{KeyRefused, Machine, Used, bearer, refused};
use super::{Account, Answer, Ask, Decision, Guard, Inner, Mode, Now, Reason, Thing, age};
use crate::key::{FOR_PROGRAMS, FOR_PROGRAMS_LENGTH};
use crate::rights::Known;
use crate::web::{clean, clock};

/// Clocks differ, in seconds.
const CLOCKS: i64 = 60;
/// Bytes of a proof. Ours have under 500.
const MAX_PROOF: usize = 4096;
/// So often what is over is forgotten, in seconds.
const SWEPT_EVERY: u64 = 60;

/// Who comes with a header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    /// Nobody whom idp knows. The session counts as always, with its protection
    /// against requests from other sites.
    Nobody,
    /// An agent or a script, in place of a person.
    Machine(Machine),
    /// Another program, for itself.
    Program(Program),
}

/// Another program that proved who it is. There is no person behind it, so it has
/// no account here either: **which data it reaches, the program has to say
/// itself.** What it may do with them, [`Guard::check_program`] says.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub struct Program {
    /// Its id at idp. It stays the same.
    pub id: String,
    /// What it is called there.
    pub name: String,
}

impl Program {
    /// Who did it, for the program's own log: `Digest (program)`. Keep `id` beside
    /// it, names change.
    #[must_use]
    pub fn by(&self) -> String {
        format!("{} (program)", clean(&self.name))
    }
}

/// What a program signed for one call. Nobody has looked yet whether it is true.
struct Proof<'a> {
    text: &'a str,
    from: String,
    about: String,
    to: String,
    made: i64,
    ends: i64,
    number: String,
}

fn part(text: &str, at: usize) -> Option<Map<String, Value>> {
    let part = URL_SAFE_NO_PAD.decode(text.split('.').nth(at)?).ok()?;
    serde_json::from_slice(&part).ok()
}

/// Whether a text says that it is such a proof. If not, it is somebody else's.
fn claims(text: &str) -> bool {
    part(text, 0).is_some_and(|header| header.get("typ") == Some(&FOR_PROGRAMS.into()))
}

impl<'a> Proof<'a> {
    fn read(text: &'a str) -> Option<Proof<'a>> {
        // Whoever asks for something that we do not know does not mean us.
        let strange = |header: &Map<_, _>| ["crit", "b64"].iter().any(|n| header.contains_key(*n));
        let shaped = text.len() <= MAX_PROOF && text.split('.').count() == 3;
        if !shaped || part(text, 0).is_none_or(|header| strange(&header)) {
            return None;
        }
        let said = part(text, 1)?;
        let word = |name: &str| {
            let word = said.get(name).and_then(Value::as_str);
            word.filter(|word| !word.is_empty()).map(str::to_owned)
        };
        let second = |name: &str| said.get(name).and_then(Value::as_i64);
        Some(Proof {
            text,
            from: word("iss")?,
            about: word("sub")?,
            to: word("aud")?,
            made: second("iat")?,
            ends: second("exp")?,
            number: word("jti")?,
        })
    }

    fn is_signed_by(&self, known: &Known) -> bool {
        let mut rules = Validation::new(Algorithm::ES256);
        // What it says is looked at here, and always in the same way.
        rules.required_spec_claims.clear();
        (rules.validate_exp, rules.validate_aud) = (false, false);
        known.keys.iter().any(|key| {
            let signed = |key| jsonwebtoken::decode::<Map<String, Value>>(self.text, &key, &rules);
            key.decoding().is_some_and(|key| signed(key).is_ok())
        })
    }

    /// What is wrong with it, though the right one signed it.
    fn wrong(&self, audience: &str, now: i64) -> Option<String> {
        let says = if self.about != self.from {
            format!("says that it is {}", clean(&self.about))
        } else if self.to != audience {
            format!("is for {}, not for this program", clean(&self.to))
        } else if self.made > now + CLOCKS {
            "comes from the future: one of the two clocks is wrong".into()
        } else if self.ends <= now - CLOCKS {
            "is over, or one of the two clocks is wrong".into()
        } else if self.ends > self.made + FOR_PROGRAMS_LENGTH {
            "is good for longer than a minute".into()
        } else {
            return None;
        };
        Some(format!("the proof of program {} {says}", clean(&self.from)))
    }
}

/// The proofs that were used, until they are over in any case.
#[derive(Default)]
pub(super) struct Seen {
    until: HashMap<[u8; 32], i64>,
    swept: i64,
}

impl Seen {
    /// False: it was there before.
    fn first_time(&mut self, proof: &Proof<'_>, now: i64) -> bool {
        if now.abs_diff(self.swept) >= SWEPT_EVERY {
            self.until.retain(|_, until| *until > now);
            self.swept = now;
        }
        let number = format!("{}\n{}", proof.from, proof.number);
        let number = Sha256::digest(number).into();
        let until = proof.ends + CLOCKS;
        self.until.insert(number, until).is_none()
    }
}

impl Guard {
    /// From now on other programs may come as well, each with the roles that it
    /// was given at idp: [`Guard::caller`], [`Guard::check_program`]. idp offers
    /// this program for such roles only once it has heard that.
    ///
    /// It counts with [`Mode::Compare`] as with [`Mode::Idp`]: the program has no
    /// rights of its own for them to compare with. With [`Mode::Own`] none gets in.
    #[must_use]
    pub fn takes_programs(self) -> Guard {
        self.inner.take_programs();
        self
    }

    /// Who comes with this `Authorization` header: [`Guard::machine`] for a program
    /// that takes other programs in as well. Ask it first of all.
    ///
    /// No browser sends such a header by itself, so whoever is known by it needs no
    /// protection against requests from other sites. Give no cookie then.
    ///
    /// It asks idp, for five seconds at most, only if the key or the program is not
    /// known here. That happens once a second at most, for all together.
    ///
    /// # Errors
    ///
    /// The key or the proof is not good. The session does not count then either.
    pub async fn caller(&self, authorization: Option<&str>) -> Result<Caller, KeyRefused> {
        let Some(text) = bearer(authorization).filter(|text| claims(text)) else {
            let machine = self.machine(authorization).await?;
            return Ok(machine.map_or(Caller::Nobody, Caller::Machine));
        };
        if self.inner.mode == Mode::Own {
            let why = "the program's own rights count, and they know no other program";
            return refused(why, false);
        }
        if !self.inner.takes_programs() {
            return refused("this program takes no others in", false);
        }
        let Some(proof) = Proof::read(text) else {
            return refused("a proof that cannot be read", false);
        };
        let (mut is, ask) = self.inner.recognises(&proof);
        if ask {
            if !self.inner.ask_now().await {
                let from = clean(&proof.from);
                let why = format!(
                    "program {from}, or this key of it, is not known here, and idp does not answer"
                );
                return refused(why, true);
            }
            is = self.inner.recognises(&proof).0;
        }
        let program = is?;
        let seen = self.inner.seen.lock();
        let mut seen = seen.unwrap_or_else(PoisonError::into_inner);
        if !seen.first_time(&proof, clock()) {
            let why = format!("the proof of program {} was used before", program.id);
            return refused(why, false);
        }
        drop(seen);
        self.inner.used(Used {
            programs: [program.id.clone()].into(),
            ..Used::default()
        });
        Ok(Caller::Program(program))
    }

    /// May this program do this, to this thing, now? As [`Guard::check`]; of `now`
    /// only `from` counts, the address that the program comes from.
    ///
    /// It says nothing about whose data that are.
    pub fn check_program(
        &self,
        program: &Program,
        action: &str,
        thing: &[Thing],
        now: &Now,
    ) -> Decision {
        let who = Account {
            id: &program.id,
            ..Account::default()
        };
        let ask = Ask {
            who: &who,
            action,
            thing,
            now: self.inner.circumstances(now),
        };
        let decision = Decision {
            program: true,
            ..self.inner.for_program(&ask)
        };
        self.inner.say_mistakes(decision)
    }

    /// The other programs that have a role here, for the page on which somebody
    /// says which data each of them reaches.
    #[must_use]
    pub fn programs(&self) -> Vec<Program> {
        let programs = self.inner.held().programs.clone();
        let all = programs.all.iter();
        all.map(|(id, known)| Program::new(id, known)).collect()
    }
}

impl Program {
    fn new(id: &str, known: &Known) -> Program {
        Program {
            id: id.to_owned(),
            name: known.name.clone(),
        }
    }
}

impl Inner {
    /// Looks into the copy. With true, a newer one may say something else.
    fn recognises(&self, proof: &Proof<'_>) -> (Result<Program, KeyRefused>, bool) {
        let (bundle, programs, heard) = {
            let held = self.held();
            (held.bundle.clone(), held.programs.clone(), held.heard)
        };
        let Some(bundle) = bundle else {
            return (refused("no rights of idp are here yet", true), true);
        };
        if !(0..=bundle.rights.fresh.other).contains(&age(heard, self.clock())) {
            return (refused("idp was not heard for too long", true), false);
        }
        let from = clean(&proof.from);
        let Some(known) = programs.all.get(&proof.from) else {
            let why = format!("program {from} is not known here");
            return (refused(why, false), true);
        };
        if !proof.is_signed_by(known) {
            // It may have been connected anew a moment ago.
            let why = format!("this is not signed by program {from}");
            return (refused(why, false), true);
        }
        match proof.wrong(&programs.audience, clock()) {
            Some(why) => (refused(why, false), false),
            None => (Ok(Program::new(&proof.from, known)), false),
        }
    }

    fn for_program(&self, ask: &Ask<'_>) -> Decision {
        let (bundle, programs, heard) = {
            let held = self.held();
            (held.bundle.clone(), Arc::clone(&held.programs), held.heard)
        };
        let Some(bundle) = bundle else {
            return self.decision(ask, Answer::No(Reason::Away), None);
        };
        let given = programs.all.get(ask.who.id).map(|known| &*known.given);
        let now = Now {
            heard: age(heard, ask.now.time),
            ..ask.now
        };
        let program = bundle.rights.for_program(given);
        let answer = program.check(ask.action, ask.thing, &now);
        self.decision(ask, answer, Some(&bundle))
    }
}
