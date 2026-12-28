//! Who comes with a key of idp: an agent, a script.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::PoisonError;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use sha2::{Digest, Sha256};

use super::token::{self, Sort};
use super::{Guard, Inner, Mode, age};
use crate::web::clean;

/// So long a request with a key that is not known here waits for idp.
const WAITS: Duration = Duration::from_secs(5);
/// So many keys idp reads in one question.
const USED_AT_ONCE: usize = 1000;

/// An agent or a script that came with a key of idp, or an app that somebody
/// connected there. It acts for its owner and may do no more than they, and of
/// that only what the key was made for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    /// That of the key. It is no secret.
    pub id: String,
    /// Whose it is, at idp. Who has no account in the program that is connected
    /// with it gets a no.
    pub sub: String,
    /// What the owner calls it.
    pub name: String,
    /// An AI works with it, not a script.
    pub agent: bool,
    /// All that the key was made for.
    pub actions: Vec<String>,
}

impl Machine {
    pub(super) fn kind(&self) -> &'static str {
        if self.agent { "agent" } else { "script" }
    }

    /// Who did it, for the program's own log: `Jean (agent: claude)`. Keep `id`
    /// and `sub` beside it, names change.
    #[must_use]
    pub fn by(&self, person: &str) -> String {
        let (person, name) = (clean(person), clean(&self.name));
        format!("{person} ({}: {name})", self.kind())
    }
}

/// Why a key is not good here. Nothing of its secret is in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRefused {
    /// One line for the program's log.
    pub reason: String,
    /// That cannot be said without idp. The key may be good, whoever sent it must
    /// not throw it away.
    pub away: bool,
}

impl KeyRefused {
    /// The one of the answer: 401, with [`challenge`](super::challenge), or 503.
    #[must_use]
    pub fn status(&self) -> u16 {
        if self.away { 503 } else { 401 }
    }
}

impl fmt::Display for KeyRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for KeyRefused {}

pub(super) fn refused<T>(reason: impl Into<String>, away: bool) -> Result<T, KeyRefused> {
    let reason = reason.into();
    Err(KeyRefused { reason, away })
}

/// The text of a header that brings one.
pub(super) fn bearer(authorization: Option<&str>) -> Option<&str> {
    let (scheme, text) = authorization?.trim().split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| text.trim())
}

/// What was in use, by its ids.
#[derive(Default)]
pub(super) struct Used {
    pub keys: BTreeSet<String>,
    pub programs: BTreeSet<String>,
}

/// The questions to idp for everybody who brings a key that is not known here.
/// Each is one for all who came before it.
#[derive(Default)]
pub(super) struct Rounds {
    wanted: u64,
    begun: u64,
    answered: u64,
    /// The last one was.
    good: bool,
}

impl Guard {
    /// Who comes with this `Authorization` header. Ask it first of all.
    ///
    /// None: there is no key of idp in it, and the session counts as always, with
    /// its protection against requests from other sites. With a [`Machine`] that
    /// is not needed: no browser sends the header by itself. Give no cookie then,
    /// and put it into [`Account::machine`](super::Account::machine).
    ///
    /// It asks idp, for five seconds at most, only if the key is not known here:
    /// it may be a minute old. That happens once a second at most, for all
    /// together.
    ///
    /// # Errors
    ///
    /// The key is not good. The session does not count then either.
    pub async fn machine(
        &self,
        authorization: Option<&str>,
    ) -> Result<Option<Machine>, KeyRefused> {
        let Some(text) = bearer(authorization).filter(|text| token::claims(text)) else {
            return Ok(None);
        };
        let id = match token::read(text) {
            None => {
                return refused(
                    "no key of idp: a letter is wrong, or some are missing",
                    false,
                );
            }
            Some((Sort::Refresh, _)) => {
                return refused("a refresh token is good at idp alone", false);
            }
            Some(_) if self.inner.mode == Mode::Own => {
                let why = "the program's own rights count, and they know no key of idp";
                return refused(why, false);
            }
            Some((Sort::Key | Sort::Access, id)) => id,
        };
        let hash: [u8; 32] = Sha256::digest(text).into();
        let (mut is, ask) = self.inner.knows(id, &hash);
        if ask {
            if !self.inner.ask_now().await {
                let why = format!("key {id} is not known here, and idp does not answer");
                return refused(why, true);
            }
            is = self.inner.knows(id, &hash).0;
        }
        let machine = is?;
        self.inner.used(Used {
            keys: [machine.id.clone()].into(),
            ..Used::default()
        });
        Ok(Some(machine))
    }
}

impl Inner {
    /// Looks into the copy. With true, a newer one may say something else.
    fn knows(&self, id: &str, hash: &[u8; 32]) -> (Result<Machine, KeyRefused>, bool) {
        let (bundle, heard) = {
            let held = self.held();
            (held.bundle.clone(), held.heard)
        };
        let now = self.clock();
        let Some(bundle) = bundle else {
            return (refused("no rights of idp are here yet", true), true);
        };
        if !(0..=bundle.rights.fresh.other).contains(&age(heard, now)) {
            return (refused("idp was not heard for too long", true), false);
        }
        let Some(key) = bundle.issued.get(id) else {
            return (refused(format!("key {id} is not known"), false), true);
        };
        let mut is = None;
        for secret in &key.secrets {
            if verify_slices_are_equal(&secret.hash, hash).is_ok() {
                is = Some(secret);
            }
        }
        let over = |until: Option<i64>| until.is_some_and(|until| now >= until);
        let Some(is) = is else {
            let why = format!("this is not the secret of key {id}");
            return (refused(why, false), true);
        };
        if over(key.until) {
            return (refused(format!("key {id} has ended"), false), false);
        }
        if over(is.until) {
            let why = format!("key {id} has another secret by now");
            return (refused(why, false), false);
        }
        let machine = Machine {
            id: id.to_owned(),
            sub: key.sub.clone(),
            name: key.name.clone(),
            agent: key.agent,
            actions: key.actions.clone(),
        };
        (Ok(machine), false)
    }

    /// Waits until idp was asked once more. False: it did not answer.
    pub(super) async fn ask_now(&self) -> bool {
        if self
            .ways
            .as_ref()
            .is_none_or(|ways| ways.borrow().is_none())
        {
            return false;
        }
        let mut ear = self.rounds.subscribe();
        let mut mine = 0;
        self.rounds.send_modify(|rounds| {
            mine = rounds.begun + 1;
            rounds.wanted = mine;
        });
        let answered = ear.wait_for(|rounds| rounds.answered >= mine);
        let answered = tokio::time::timeout(WAITS, answered).await;
        matches!(answered, Ok(Ok(rounds)) if rounds.good)
    }

    /// Waits until somebody is in a hurry.
    pub(super) async fn hurry(&self) {
        let mut ear = self.rounds.subscribe();
        // It does not end as long as we live.
        let _ = ear.wait_for(|rounds| rounds.wanted > rounds.begun).await;
    }

    pub(super) fn is_in_a_hurry(&self) -> bool {
        let rounds = self.rounds.borrow();
        rounds.wanted > rounds.begun
    }

    /// Whoever comes from now on waits for the next one.
    pub(super) fn round_begins(&self) {
        self.rounds.send_modify(|rounds| rounds.begun += 1);
    }

    pub(super) fn round_ends(&self, good: bool) {
        self.rounds.send_modify(|rounds| {
            (rounds.answered, rounds.good) = (rounds.begun, good);
        });
    }

    /// idp is told that these are in use, with the next question.
    pub(super) fn used(&self, more: Used) {
        let used = self.used.lock();
        let mut used = used.unwrap_or_else(PoisonError::into_inner);
        used.keys.extend(more.keys);
        used.programs.extend(more.programs);
    }

    pub(super) fn take_used(&self) -> Used {
        let used = self.used.lock();
        let mut used = used.unwrap_or_else(PoisonError::into_inner);
        let some = |all: &mut BTreeSet<String>| {
            let some = std::iter::from_fn(|| all.pop_first());
            some.take(USED_AT_ONCE).collect()
        };
        Used {
            keys: some(&mut used.keys),
            programs: some(&mut used.programs),
        }
    }

    /// idp hears it at once, with the next question.
    pub(super) fn take_programs(&self) {
        self.takes_programs.store(true, Ordering::Relaxed);
        self.rounds
            .send_modify(|rounds| rounds.wanted = rounds.begun + 1);
    }

    pub(super) fn takes_programs(&self) -> bool {
        self.takes_programs.load(Ordering::Relaxed)
    }
}
