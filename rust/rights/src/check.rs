//! The one place that decides.

use std::collections::BTreeSet;

use crate::{
    Action, Answer, By, Condition, Factor, Grant, Key, Level, Needed, Now, Proof, Reason, Rights,
    Rule, Thing, What, Which, Who, Whom,
};

/// So long a sign-in is "lately".
const LATELY: i64 = 15 * 60;

/// Two clocks are never quite the same. Somebody who has just signed in at idp
/// may have done so a moment from now by the clock of the program.
const CLOCKS: i64 = 60;

/// One step on the way to the answer, for the page that explains it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step<'a> {
    /// The rights are fresh enough for this action, or not.
    Fresh(bool),
    /// The action exists, or not.
    Known(bool),
    /// It was asked for in the way that the manifest says, or not.
    Asked(bool),
    /// They may use the program, or not.
    LetIn(bool),
    /// It may be done by whoever asks in this way: in person, or by a key.
    InPerson(bool),
    /// The key was made for it, or not.
    InKey(bool),
    /// By this they have it. None: no role of theirs contains it.
    Has(Option<By>),
    /// This rule concerns them, and these of its conditions are met, in its
    /// order. One is enough.
    Rule(&'a Rule, Vec<bool>),
    /// The action asks for this proof, and it is there or not.
    Proof(Proof, bool),
}

/// Goes through what somebody was given that contains an action.
#[derive(Debug)]
pub struct Grants<'a> {
    rights: &'a Rights,
    action: &'a str,
    time: i64,
    chosen: Option<&'a str>,
    given: std::slice::Iter<'a, Grant>,
    everyone: std::collections::btree_set::Iter<'a, String>,
}

impl<'a> Iterator for Grants<'a> {
    type Item = (By, Option<&'a Thing>);

    fn next(&mut self) -> Option<Self::Item> {
        let contains = |role: &str| {
            let role = self.rights.roles.get(role);
            role.is_some_and(|actions| actions.contains(self.action))
        };
        // With a choice, a grant counts as far as that role lies in it.
        let gives = |role: &str| match self.chosen {
            None => contains(role),
            Some(chosen) => contains(chosen) && self.rights.lies_in(chosen, role),
        };
        for g in self.given.by_ref() {
            if g.holds(self.time) && gives(&g.role) {
                return Some((By::Grant(g.id.clone()), g.on.as_ref()));
            }
        }
        for role in self.everyone.by_ref() {
            if contains(role) {
                return Some((By::Everyone(role.clone()), None));
            }
        }
        None
    }
}

impl Rights {
    /// May they do this, to this thing, now?
    ///
    /// `thing` is what it is done to, and then what that lies in, nearest
    /// first; empty: the whole program.
    #[must_use]
    pub fn check(&self, who: &Who<'_>, action: &str, thing: &[Thing], now: &Now) -> Answer {
        self.explain(who, action, thing, now, &mut |_| ())
    }

    /// The same, and tells every step. The last one decided.
    pub fn explain<'a>(
        &'a self,
        who: &Who<'_>,
        action: &'a str,
        thing: &[Thing],
        now: &Now,
        tell: &mut dyn FnMut(Step<'a>),
    ) -> Answer {
        if let Err(reason) = self.before(who, action, now, Some(thing), tell) {
            return Answer::No(reason);
        }
        let fits = |on: Option<&Thing>| on.is_none_or(|on| thing.contains(on));
        let has = |chosen| {
            let mut all = self.given(who.sub, chosen, action, now.time);
            all.find_map(|(by, on)| fits(on).then_some(by))
        };
        let by = has(who.chosen);
        tell(Step::Has(by.clone()));
        let Some(by) = by else {
            let other = who.chosen.is_some() && has(None).is_some();
            return Answer::No(if other {
                Reason::OtherRole
            } else {
                Reason::Missing
            });
        };
        self.after(who, action, now, tell)
            .unwrap_or(Answer::Yes(by))
    }

    /// For which things may they do this now? To filter a list: a thing is
    /// allowed if it, or one that it lies in, is among them.
    ///
    /// # Errors
    ///
    /// The answer, if it is the same for every thing and no yes.
    pub fn which(&self, who: &Who<'_>, action: &str, now: &Now) -> Result<Which, Answer> {
        self.before(who, action, now, None, &mut |_| ())
            .map_err(Answer::No)?;
        let whole = self.actions.get(action).is_some_and(|a| a.on.is_empty());
        let mut these = BTreeSet::new();
        let mut all = false;
        for (_, on) in self.given(who.sub, who.chosen, action, now.time) {
            match on {
                None => all = true,
                Some(_) if whole => {}
                Some(thing) => {
                    these.insert(thing.clone());
                }
            }
        }
        if !all && these.is_empty() {
            let mut every = self.grants(who.sub, action, now.time);
            let other = every.any(|(_, on)| on.is_none() || !whole);
            return Err(Answer::No(if who.chosen.is_some() && other {
                Reason::OtherRole
            } else {
                Reason::Missing
            }));
        }
        match self.after(who, action, now, &mut |_| ()) {
            Some(answer) => Err(answer),
            None if all => Ok(Which::All),
            None => Ok(Which::These(these)),
        }
    }

    /// Who may do this to this thing, in person and as far as it depends on
    /// them alone: a rule that they can satisfy does not take them out.
    #[must_use]
    pub fn who(&self, action: &str, thing: &[Thing], time: i64) -> Vec<&str> {
        let now = Now {
            time,
            ..Now::default()
        };
        let may = |sub: &str| match self.check(&Who::person(sub), action, thing, &now) {
            Answer::Yes(_) | Answer::Needs { .. } => true,
            Answer::No(Reason::Rule(_)) => {
                let concerns = |r: &&Rule| self.concerns(r, &Who::person(sub), action);
                let mut rules = self.rules.iter().filter(concerns);
                rules.all(|r| !r.unless.is_empty())
            }
            Answer::No(_) => false,
        };
        let people = self.people.keys().map(String::as_str);
        people.filter(|sub| may(sub)).collect()
    }

    /// Everything that gives somebody this action, and for which thing. What was
    /// given to them comes first.
    #[must_use]
    pub fn grants<'a>(&'a self, sub: &str, action: &'a str, time: i64) -> Grants<'a> {
        self.given(sub, None, action, time)
    }

    /// Of which roles somebody can choose one to use alone, the widest first:
    /// their own, and those that lie in one of them. What everyone has counts with
    /// each of them, and is no choice for whoever has nothing else.
    #[must_use]
    pub fn choices(&self, sub: &str, time: i64) -> Vec<&str> {
        let given = self.people.get(sub).into_iter().flatten();
        let given = given.filter(|g| g.holds(time)).map(|g| g.role.as_str());
        self.choices_of(&given.collect::<Vec<_>>())
    }

    /// The same for somebody who has these roles.
    #[must_use]
    pub fn choices_of(&self, given: &[&str]) -> Vec<&str> {
        let roles = self.roles.iter();
        let mut all: Vec<_> = roles
            // An empty one lies in every other: that is no choice.
            .filter(|(name, actions)| {
                let own = given.contains(&name.as_str());
                own || !actions.is_empty() && given.iter().any(|role| self.lies_in(name, role))
            })
            .collect();
        all.sort_by_key(|(_, actions)| std::cmp::Reverse(actions.len()));
        all.into_iter().map(|(name, _)| name.as_str()).collect()
    }

    /// Whether this role contains nothing that the other does not.
    fn lies_in(&self, role: &str, other: &str) -> bool {
        match (self.roles.get(role), self.roles.get(other)) {
            (Some(role), Some(other)) => role.is_subset(other),
            _ => false,
        }
    }

    fn given<'a>(
        &'a self,
        sub: &str,
        chosen: Option<&'a str>,
        action: &'a str,
        time: i64,
    ) -> Grants<'a> {
        let given = self.people.get(sub);
        // Whoever is not let in has not even what everyone has.
        static NOBODY: BTreeSet<String> = BTreeSet::new();
        Grants {
            rights: self,
            action,
            time,
            chosen,
            given: given.map(Vec::as_slice).unwrap_or_default().iter(),
            everyone: given.map_or(&NOBODY, |_| &self.everyone).iter(),
        }
    }

    /// What has to be in order before anybody looks for a role.
    fn before<'a>(
        &'a self,
        who: &Who<'_>,
        action: &str,
        now: &Now,
        thing: Option<&[Thing]>,
        tell: &mut dyn FnMut(Step<'a>),
    ) -> Result<(), Reason> {
        let mut step = |ok: bool, step: fn(bool) -> Step<'a>, reason: Reason| {
            tell(step(ok));
            if ok { Ok(()) } else { Err(reason) }
        };
        let known = self.actions.get(action);
        let limit = match known.map(|a| a.level) {
            Some(Level::Manage) => self.fresh.manage.min(self.fresh.other),
            _ => self.fresh.other,
        };
        // A clock that was set back makes the rights old, not new.
        step((0..=limit).contains(&now.heard), Step::Fresh, Reason::Away)?;
        step(known.is_some(), Step::Known, Reason::Unknown)?;
        let Some(known) = known else {
            return Err(Reason::Unknown);
        };
        if let Some(thing) = thing {
            step(self.well_asked(known, thing), Step::Asked, Reason::Mistake)?;
        }
        let let_in = self.people.contains_key(who.sub);
        step(let_in, Step::LetIn, Reason::NotLetIn)?;
        if known.person_only {
            step(who.key.is_none(), Step::InPerson, Reason::PersonOnly)?;
        }
        if let Some(Key::Only(list)) = who.key {
            step(list.contains(&action), Step::InKey, Reason::Key)?;
        }
        Ok(())
    }

    /// What can still stand in the way of somebody who has the role.
    fn after<'a>(
        &'a self,
        who: &Who<'_>,
        action: &str,
        now: &Now,
        tell: &mut dyn FnMut(Step<'a>),
    ) -> Option<Answer> {
        // Whatever the program says about the owner, a key proves nothing.
        let now = match who.key {
            None => *now,
            Some(_) => Now {
                signed_in: None,
                with: None,
                ..*now
            },
        };
        let mut needs: Option<(Needed, Option<&str>)> = None;
        let mut need = |needed, rule| {
            if needs.is_none_or(|(most, _)| most < needed) {
                needs = Some((needed, rule));
            }
        };
        let mut no = None;
        for rule in &self.rules {
            if !self.concerns(rule, who, action) {
                continue;
            }
            let met: Vec<bool> = rule.unless.iter().map(|c| c.is_met(&now)).collect();
            let satisfied = met.contains(&true);
            tell(Step::Rule(rule, met));
            if satisfied {
                continue;
            }
            // The easiest that would do.
            let easiest = rule.unless.iter().filter_map(Condition::proof).min();
            match easiest {
                Some(needed) if who.key.is_none() => need(needed, Some(&rule.id)),
                _ => {
                    no = no.or(Some(Reason::Rule(rule.id.clone())));
                }
            }
        }
        if let Some(no) = no {
            return Some(Answer::No(no));
        }
        if let Some(proof) = self.actions.get(action).and_then(|a| a.proof) {
            let needed = match proof {
                Proof::Again => Needed::Again,
                Proof::SecondFactor => Needed::SecondFactor,
            };
            let met = needed.is_met(&now);
            tell(Step::Proof(proof, met));
            if !met && who.key.is_some() {
                return Some(Answer::No(Reason::Proof));
            }
            if !met {
                need(needed, None);
            }
        }
        needs.map(|(factor, rule)| Answer::Needs {
            factor,
            rule: rule.map(str::to_owned),
        })
    }

    fn concerns(&self, rule: &Rule, who: &Who<'_>, action: &str) -> bool {
        let whom = match &rule.who {
            Whom::Everybody => true,
            Whom::People(people) => people.contains(who.sub),
            Whom::Keys => who.key.is_some(),
        };
        whom && match &rule.what {
            What::Everything => true,
            What::Actions(actions) => actions.contains(action),
            What::From(level) => self.actions.get(action).is_none_or(|a| a.level >= *level),
        }
    }

    /// Asked for the whole program, or for a thing of the right kind that says
    /// what it lies in, up to the top.
    fn well_asked(&self, action: &Action, thing: &[Thing]) -> bool {
        let Some(first) = thing.first() else {
            return action.on.is_empty();
        };
        action.on.contains(&first.kind)
            && thing.iter().enumerate().all(|(i, t)| {
                let Some(lies_in) = self.things.get(&t.kind) else {
                    return false;
                };
                !t.id.is_empty()
                    && match thing.get(i + 1) {
                        Some(next) => lies_in.contains(&next.kind),
                        None => lies_in.is_empty(),
                    }
            })
    }
}

impl Grant {
    fn holds(&self, time: i64) -> bool {
        self.until.is_none_or(|end| time < end)
    }
}

impl Needed {
    /// Whether somebody has signed in like this, and lately.
    #[must_use]
    pub fn is_met(self, now: &Now) -> bool {
        let enough = match self {
            Needed::Again => true,
            Needed::SecondFactor => Condition::With(Factor::SecondFactor).is_met(now),
            Needed::Passkey => Condition::With(Factor::Passkey).is_met(now),
        };
        enough && Condition::Within(LATELY).is_met(now)
    }
}

impl Condition {
    fn is_met(&self, now: &Now) -> bool {
        match self {
            Condition::Network(ranges) => now
                .from
                .is_some_and(|a| ranges.iter().any(|range| range.contains(a))),
            Condition::With(factor) => now.with.is_some_and(|with| with >= *factor),
            Condition::Within(seconds) => now
                .signed_in
                .is_some_and(|ago| ago >= -CLOCKS && ago <= *seconds),
        }
    }

    /// How somebody could satisfy it by signing in once more.
    fn proof(&self) -> Option<Needed> {
        match self {
            Condition::Network(_) => None,
            Condition::Within(_) | Condition::With(Factor::Password) => Some(Needed::Again),
            Condition::With(Factor::SecondFactor) => Some(Needed::SecondFactor),
            Condition::With(Factor::Passkey) => Some(Needed::Passkey),
        }
    }
}
