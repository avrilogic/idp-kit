//! Lets people set in idp what this program tells them, and how. The program
//! keeps its settings, its rules and its own page: idp asks for them when
//! somebody looks, over a channel that the program opens and keeps open. So it
//! needs no address that idp could reach. Needs the feature `channel`.
//!
//! ```no_run
//! # use idp_kit::{Idp, Log};
//! # use idp_kit::channel::{Channel, No, Mail, Notifications, Person, Preset, Program, Ways};
//! # struct Settings;
//! # impl Notifications for Settings {
//! #     async fn ways(&self, _: &Person) -> Result<Ways, No> { Err(No::Account) }
//! #     async fn choose_preset(&self, _: &Person, _: Preset) -> Result<Ways, No> { Err(No::Account) }
//! #     async fn choose(&self, _: &Person, _: &str, _: bool, _: Mail) -> Result<Ways, No> { Err(No::Account) }
//! # }
//! # fn example(idp: &Idp, log: Log) {
//! // Beside the guard and the watch, over the same connection, as long as it
//! // lives.
//! let channel = Channel::keep(idp, Program::default().notifications(Settings), log);
//! # }
//! ```
//!
//! An idp that is older than channels says so, and is asked again later.
//! Without a channel everything else goes on: idp shows that the settings are at
//! the program only, or that it is not reached.

mod keeper;
#[cfg(test)]
mod tests;

use std::error::Error;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tokio::task::JoinHandle;

use crate::web::{self, clean};
use crate::{Idp, Log, Secret, Wrong};
use keeper::{Keeper, USUAL};

// Lints are for what is written by hand.
#[allow(clippy::all, dead_code, missing_docs, unused_imports)]
mod generated {
    connectrpc::include_generated!();
}
use generated::idp::v1 as pb;

/// How the program reaches idp, if it is not connected by [`Idp`].
#[derive(Clone)]
pub struct Settings {
    /// idp's **internal** address, `https://idp.internal:8861`. The public one
    /// does not answer.
    pub address: String,
    /// The program's name at idp, as for signing in.
    pub client_id: String,
    /// Its password there.
    pub client_secret: Secret,
    /// The certificate of idp's own CA, as PEM. Then no other is believed.
    /// None: those of the system.
    pub ca: Option<String>,
    /// Where lines for the log go.
    pub log: Log,
}

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Settings({} at {})", self.client_id, self.address)
    }
}

/// What a program can be asked. What is not named is not asked for.
#[derive(Clone, Default)]
pub struct Program {
    notifications: Option<Arc<dyn Asked>>,
}

impl Program {
    /// It says how its notifications go, and lets people change that.
    #[must_use]
    pub fn notifications(mut self, settings: impl Notifications) -> Program {
        self.notifications = Some(Arc::new(settings));
        self
    }
}

impl fmt::Debug for Program {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let asked = self.notifications.is_some();
        write!(f, "Program(notifications: {asked})")
    }
}

/// The settings of what a program tells people. Each call has three seconds,
/// since somebody is looking at a page, and several may run at the same time.
pub trait Notifications: Send + Sync + 'static {
    /// How they go for this person.
    fn ways(&self, who: &Person) -> impl Future<Output = Result<Ways, No>> + Send;

    /// Changes all kinds at once, and says how they go then.
    fn choose_preset(
        &self,
        who: &Person,
        preset: Preset,
    ) -> impl Future<Output = Result<Ways, No>> + Send;

    /// Changes one kind, and says how they go then. The rules are the same as on
    /// the program's own page: what guards an account stays as it is.
    fn choose(
        &self,
        who: &Person,
        kind: &str,
        listed: bool,
        mail: Mail,
    ) -> impl Future<Output = Result<Ways, No>> + Send;

    /// What the phones and browsers of this person show by themselves. idp asks for
    /// it with each answer. None: the program has nothing like that.
    fn devices(&self, _who: &Person) -> impl Future<Output = Result<Option<Devices>, No>> + Send {
        async { Ok(None) }
    }

    /// Changes whether the devices show one kind, and says how all go then.
    fn choose_push(
        &self,
        _who: &Person,
        _kind: &str,
        _push: bool,
    ) -> impl Future<Output = Result<Ways, No>> + Send {
        async { Err(No::Allowed(NO_DEVICES.into())) }
    }
}

const NO_DEVICES: &str = "this program shows nothing on devices";

/// Why there is no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum No {
    /// Nobody in the program belongs to this account.
    Account,
    /// The rules of the program are against it. The text is shown to the person,
    /// one line in their language if the program speaks it.
    Allowed(String),
    /// Something is broken: the program counts as not reached for this question,
    /// and the log says why. Every error becomes this one with `?`.
    Now(String),
}

impl<E: Error> From<E> for No {
    fn from(e: E) -> No {
        No::Now(e.to_string())
    }
}

/// Whom idp asks about.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Person {
    /// Their [`Person::subject`](crate::Person::subject).
    pub account: String,
    /// What they read, such as `de` or `pt-BR`, if they said it.
    pub language: Option<String>,
}

/// When a mail comes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mail {
    /// As soon as something happens.
    AtOnce,
    /// One mail with everything since the last one.
    Daily,
    /// Not by mail.
    Never,
}

/// A choice for all kinds at once. The same three in every program.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Preset {
    /// At once only what cannot wait.
    #[default]
    Quiet,
    /// All of them by mail, at once.
    All,
    /// What somebody has chosen for each kind.
    Own,
}

/// What a program tells somebody, in words that they understand. idp shows plain
/// text, one line each, and cuts what is too long.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ways {
    /// What is chosen.
    pub preset: Preset,
    /// The kinds that leave a choice and that this person can hear of.
    pub ways: Vec<Way>,
    /// What comes in any case, in words.
    pub always: Vec<String>,
    /// The program sends no mails, since it has no mail server.
    pub without_mail: bool,
    /// The program's own page for all this, as a path: `/settings`.
    pub page: String,
}

/// How one kind goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Way {
    /// Its name in the program, for [`Notifications::choose`].
    pub kind: String,
    /// For the page.
    pub name: String,
    /// A sentence below the name.
    pub text: String,
    /// Kinds with the same one stand together.
    pub heading: String,
    /// It is in the list in the program.
    pub listed: bool,
    /// How it goes now.
    pub mail: Mail,
    /// What there is to choose from.
    pub mails: Vec<Mail>,
}

/// The phones and browsers that show news by themselves, also when no page is
/// open.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Devices {
    /// So many this person has signed up in the program.
    pub count: u32,
    /// The kinds that they show, each as in [`Way::kind`].
    pub show: Vec<String>,
}

/// Keeps a channel to idp open. It ends when this is dropped.
pub struct Channel {
    task: JoinHandle<()>,
}

impl Channel {
    /// Opens a channel to idp, and the next one whenever it ends. It returns at
    /// once. A program that is not connected yet opens one as soon as it is.
    ///
    /// Several copies of a program may each keep one: idp asks the newest.
    pub fn keep(idp: &Idp, program: Program, log: Log) -> Channel {
        Channel::by(idp.ways(), program, log)
    }

    /// The same for a program whose settings somebody carried to it.
    ///
    /// # Errors
    ///
    /// Settings that cannot work.
    pub fn start(settings: Settings, program: Program) -> Result<Channel, Wrong> {
        let Settings {
            address,
            client_id,
            client_secret,
            ca,
            log,
        } = settings;
        // The channel does not ask who idp is.
        let issuer = String::new();
        let ways = web::fixed(&address, client_id, client_secret, ca.as_deref(), issuer)?;
        Ok(Channel::by(ways, program, log))
    }

    fn by(ways: web::Ways, program: Program, log: Log) -> Channel {
        let keeper = Keeper::new(program, log, USUAL);
        Channel {
            task: tokio::spawn(keeper.run(ways)),
        }
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl fmt::Debug for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Channel")
    }
}

/// What idp asks, in the kit's words.
#[derive(Debug)]
enum Ask {
    Ways,
    Preset(Preset),
    Way(String, bool, Mail),
    Push(String, bool),
}

type Answered<'a> = Pin<Box<dyn Future<Output = Result<(Ways, Option<Devices>), No>> + Send + 'a>>;

/// [`Notifications`], whichever they are.
trait Asked: Send + Sync {
    fn ask<'a>(&'a self, who: &'a Person, ask: Ask) -> Answered<'a>;
}

impl<N: Notifications> Asked for N {
    fn ask<'a>(&'a self, who: &'a Person, ask: Ask) -> Answered<'a> {
        Box::pin(async move {
            let ways = match ask {
                Ask::Ways => self.ways(who).await,
                Ask::Preset(preset) => self.choose_preset(who, preset).await,
                Ask::Way(kind, listed, mail) => self.choose(who, &kind, listed, mail).await,
                Ask::Push(kind, push) => self.choose_push(who, &kind, push).await,
            };
            Ok((ways?, self.devices(who).await?))
        })
    }
}

/// None: idp is newer.
fn read_mail(mail: Option<pb::MailWay>) -> Option<Mail> {
    match mail? {
        pb::MailWay::MAIL_WAY_AT_ONCE => Some(Mail::AtOnce),
        pb::MailWay::MAIL_WAY_DAILY => Some(Mail::Daily),
        pb::MailWay::MAIL_WAY_NEVER => Some(Mail::Never),
        pb::MailWay::MAIL_WAY_UNSPECIFIED => None,
    }
}

fn read_ask(ask: Option<pb::question::Ask>) -> Option<Ask> {
    match ask? {
        pb::question::Ask::Ways(_) => Some(Ask::Ways),
        pb::question::Ask::Preset(p) => match p.preset.as_known()? {
            pb::WaysPreset::WAYS_PRESET_QUIET => Some(Ask::Preset(Preset::Quiet)),
            pb::WaysPreset::WAYS_PRESET_ALL => Some(Ask::Preset(Preset::All)),
            pb::WaysPreset::WAYS_PRESET_OWN => Some(Ask::Preset(Preset::Own)),
            pb::WaysPreset::WAYS_PRESET_UNSPECIFIED => None,
        },
        pb::question::Ask::Way(w) => {
            let mail = read_mail(w.mail.as_known())?;
            Some(Ask::Way(w.kind, w.listed, mail))
        }
        pb::question::Ask::Push(p) => Some(Ask::Push(p.kind, p.push)),
    }
}

fn write_mail(mail: Mail) -> pb::MailWay {
    match mail {
        Mail::AtOnce => pb::MailWay::MAIL_WAY_AT_ONCE,
        Mail::Daily => pb::MailWay::MAIL_WAY_DAILY,
        Mail::Never => pb::MailWay::MAIL_WAY_NEVER,
    }
}

fn write_ways(ways: Ways, devices: Option<&Devices>) -> pb::ProgramWays {
    let preset = match ways.preset {
        Preset::Quiet => pb::WaysPreset::WAYS_PRESET_QUIET,
        Preset::All => pb::WaysPreset::WAYS_PRESET_ALL,
        Preset::Own => pb::WaysPreset::WAYS_PRESET_OWN,
    };
    let write = |way: Way| pb::ProgramWay {
        push: devices.is_some_and(|d| d.show.contains(&way.kind)),
        kind: way.kind,
        name: way.name,
        text: way.text,
        heading: way.heading,
        listed: way.listed,
        mail: write_mail(way.mail).into(),
        mails: way
            .mails
            .into_iter()
            .map(|m| write_mail(m).into())
            .collect(),
        ..Default::default()
    };
    pb::ProgramWays {
        preset: preset.into(),
        ways: ways.ways.into_iter().map(write).collect(),
        always: ways.always,
        without_mail: ways.without_mail,
        page: ways.page,
        with_push: devices.is_some(),
        devices: devices.map_or(0, |d| d.count),
        ..Default::default()
    }
}

fn refusal(code: pb::RefusalCode, text: String) -> pb::answer::What {
    let refusal = pb::Refusal {
        code: code.into(),
        text,
        ..Default::default()
    };
    refusal.into()
}

impl Program {
    fn subjects(&self) -> Vec<pb::Subject> {
        let notifications = self.notifications.as_ref();
        let named = notifications.map(|_| pb::Subject::SUBJECT_NOTIFICATIONS);
        named.into_iter().collect()
    }

    /// Asks the program. An answer without words means that it does not know the
    /// question: idp is newer. The second is for the log.
    async fn answer(&self, q: pb::Question) -> (pb::Answer, Option<String>) {
        let (number, mut trouble) = (q.number, None);
        let said = match (&self.notifications, read_ask(q.ask)) {
            (Some(notifications), Some(ask)) => {
                let language = clean(&q.language);
                let who = Person {
                    account: q.account,
                    language: Some(language).filter(|l| !l.is_empty()),
                };
                Some(notifications.ask(&who, ask).await)
            }
            _ => None,
        };
        let what = said.map(|said| match said {
            Ok((ways, devices)) => write_ways(ways, devices.as_ref()).into(),
            Err(No::Account) => refusal(pb::RefusalCode::REFUSAL_CODE_NO_ACCOUNT, String::new()),
            Err(No::Allowed(text)) => refusal(pb::RefusalCode::REFUSAL_CODE_NOT_ALLOWED, text),
            Err(No::Now(why)) => {
                trouble = Some(why);
                refusal(pb::RefusalCode::REFUSAL_CODE_NOT_NOW, String::new())
            }
        });
        let answer = pb::Answer {
            number,
            what,
            ..Default::default()
        };
        (answer, trouble)
    }
}
