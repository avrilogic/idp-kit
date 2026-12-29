//! Opens a channel, answers over it, and opens the next one.

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use connectrpc::client::{BidiSendHalf, CallOptions, ClientBody, ClientConfig, ClientTransport};
use connectrpc::{ConnectError, ErrorCode};
use rand::RngExt;
use reqwest::StatusCode;
use serde::Deserialize;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout, timeout_at};

use super::{Program, pb, refusal};
use crate::web::{PATIENCE, Way, Ways, line, refused};
use crate::{Line, Log, Secret};

const SCOPE: &str = "channel";
const MAX_ANSWER: usize = 1 << 20;
/// Bytes of one message of idp.
const MAX_MESSAGE: usize = 256 << 10;
/// Longer than any channel: it ends with its token.
const LONG: Duration = Duration::from_secs(24 * 60 * 60);

/// How long things take. Tests are in a hurry.
#[derive(Clone, Copy)]
pub(super) struct Times {
    /// So often each side says that it is there.
    pub beat: Duration,
    /// So long nobody has to hear anything before the channel counts as dead.
    pub silence: Duration,
    /// For the token, and until idp welcomes the program.
    pub patience: Duration,
    /// So long idp waits for an answer.
    pub answer: Duration,
    /// Between two tries, after the first failure and after many.
    pub apart: Duration,
    pub apart_at_most: Duration,
    /// Until an idp without channels is asked again.
    pub older: Duration,
}

pub(super) const USUAL: Times = Times {
    beat: Duration::from_secs(20),
    silence: Duration::from_secs(60),
    patience: PATIENCE,
    answer: Duration::from_secs(3),
    apart: Duration::from_secs(1),
    apart_at_most: Duration::from_secs(30),
    older: Duration::from_secs(10 * 60),
};

/// Why there is no channel any more, unless idp has ended it.
#[derive(Debug, PartialEq)]
enum Stop {
    Older,
    Silent,
    Other(String),
}

impl Stop {
    fn words(&self) -> &str {
        match self {
            Stop::Older => "it is older than this and cannot ask programs yet",
            Stop::Silent => "it says nothing any more",
            Stop::Other(why) => why,
        }
    }
}

impl From<ConnectError> for Stop {
    fn from(e: ConnectError) -> Stop {
        if e.code == ErrorCode::Unimplemented {
            return Stop::Older;
        }
        let text = e.message.as_deref().unwrap_or_default();
        Stop::Other(format!("{}: {text}", e.code.as_str()))
    }
}

pub(super) struct Keeper {
    program: Program,
    log: Log,
    times: Times,
    /// What the log heard last. None: nothing yet.
    trouble: Mutex<Option<String>>,
}

impl Keeper {
    pub fn new(program: Program, log: Log, times: Times) -> Keeper {
        Keeper {
            program,
            log,
            times,
            trouble: Mutex::default(),
        }
    }

    pub async fn run(self, mut ways: Ways) {
        let mut failed = 0;
        loop {
            // Not connected: nobody is asked until that changes.
            let way = match ways.wait_for(Option::is_some).await {
                Ok(way) => way.clone(),
                Err(_) => return,
            };
            let Some(way) = way else { return };
            let another = async {
                if ways.changed().await.is_err() {
                    std::future::pending().await // this one stays
                }
            };
            tokio::select! {
                () = self.turn(&way, &mut failed) => {}
                () = another => failed = 0,
            }
        }
    }

    /// One channel, and the pause after it.
    async fn turn(&self, way: &Way, failed: &mut u32) {
        let (began, mut welcome) = (Instant::now(), false);
        match self.once(way, &mut welcome).await {
            // The token is over; the next one at once.
            Ok(()) if began.elapsed() >= self.times.apart => *failed = 0,
            Err(Stop::Older) => {
                *failed = 0;
                self.troubled(false, Some(&Stop::Older));
                sleep(self.times.older).await;
            }
            other => {
                let short = Stop::Other("it ends each channel at once".into());
                *failed = if welcome { 1 } else { *failed + 1 };
                self.troubled(true, Some(&other.err().unwrap_or(short)));
                self.pause(*failed).await;
            }
        }
    }

    /// Tells the log when something else is wrong than before, not each time.
    /// None: nothing is.
    fn troubled(&self, trouble: bool, why: Option<&Stop>) {
        let now = why.map_or(String::new(), |why| line(why.words(), 200));
        let text = match now.as_str() {
            "" => "idp can ask this program".to_owned(),
            now => format!("no channel to idp: {now}"),
        };
        let mut before = self.trouble.lock().unwrap_or_else(PoisonError::into_inner);
        if before.as_ref() != Some(&now) {
            *before = Some(now);
            (self.log)(Line { trouble, text });
        }
    }

    /// 1 s, 2 s, 4 s … 30 s, and only half of that by chance: many programs
    /// would come back at the same moment.
    async fn pause(&self, failed: u32) {
        let most = self.times.apart * 2u32.saturating_pow(failed.min(6) - 1);
        let most = most.min(self.times.apart_at_most);
        let pause = most.mul_f64(rand::rng().random_range(0.5..1.0));
        sleep(pause).await;
    }

    /// A token for one channel. It ends with the token, so none is kept.
    async fn proof(&self, way: &Way) -> Result<Secret, Stop> {
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct Said {
            access_token: String,
            error: String,
        }
        let pairs = [("grant_type", "client_credentials"), ("scope", SCOPE)];
        let request = way.post(&format!("{}/oauth/token", way.at), &pairs, true);
        let request = request.map_err(Stop::Other)?;
        let answer = timeout(self.times.patience, way.call(request, MAX_ANSWER)).await;
        let answer = answer.map_err(|_| Stop::Silent)?.map_err(Stop::Other)?;
        let said: Said = serde_json::from_slice(&answer.body).unwrap_or_default();
        if said.error == "invalid_scope" {
            return Err(Stop::Older);
        }
        if answer.status != StatusCode::OK {
            return Err(Stop::Other(refused(&answer)));
        }
        if said.access_token.is_empty() {
            return Err(Stop::Other("idp gives no token".into()));
        }
        Ok(Secret(said.access_token))
    }

    /// Opens a channel and answers until it ends. `Ok`: idp has ended it, as it
    /// does when the token is over.
    async fn once(&self, way: &Way, welcome: &mut bool) -> Result<(), Stop> {
        let token = self.proof(way).await?;
        let own = way.line(LONG).map_err(|e| Stop::Other(e.0))?;
        let at = (way.at.parse()).map_err(|_| Stop::Other("no address".into()))?;
        let config = ClientConfig::new(at).with_default_max_message_size(MAX_MESSAGE);
        let options = CallOptions::default()
            .try_with_header("authorization", format!("Bearer {}", token.0))
            .map_err(|_| Stop::Other("idp gives no token".into()))?;
        let client = pb::ChannelServiceClient::new(Over(own), config);
        let (mut say, mut hear) = client.open_with_options(options).await?.into_split();

        let silence = self.times.silence;
        let subjects = self.program.subjects().into_iter();
        let hello = pb::Hello {
            subjects: subjects.map(Into::into).collect(),
            ..Default::default()
        };
        send(&mut say, silence, hello.into()).await?;

        let mut until = Instant::now() + self.times.patience;
        let mut answers = JoinSet::new();
        let mut beat = tokio::time::interval(self.times.beat);
        beat.reset();
        loop {
            tokio::select! {
                said = timeout_at(until, hear.message()) => {
                    let Some(said) = said.map_err(|_| Stop::Silent)?? else {
                        return Ok(());
                    };
                    until = Instant::now() + silence;
                    match said.to_owned_message().what {
                        Some(pb::open_response::What::Welcome(_)) => {
                            *welcome = true;
                            self.troubled(false, None);
                        }
                        Some(pb::open_response::What::Question(q)) => {
                            answers.spawn(answer(self.program.clone(), self.log.clone(), *q, self.times.answer));
                        }
                        Some(pb::open_response::What::Beat(_)) | None => {}
                    }
                }
                Some(Ok(answer)) = answers.join_next() => send(&mut say, silence, answer.into()).await?,
                _ = beat.tick() => send(&mut say, silence, pb::Beat::default().into()).await?,
            }
        }
    }
}

async fn send(
    say: &mut BidiSendHalf<pb::OpenRequest>,
    silence: Duration,
    what: pb::open_request::What,
) -> Result<(), Stop> {
    let message = pb::OpenRequest {
        what: Some(what),
        ..Default::default()
    };
    match timeout(silence, say.send(message)).await {
        Err(_) => Err(Stop::Silent),
        // If it is over there, only listening says why.
        Ok(Err(_) | Ok(())) => Ok(()),
    }
}

/// Asks the program, which may take too long or panic.
async fn answer(program: Program, log: Log, q: pb::Question, patience: Duration) -> pb::Answer {
    let number = q.number;
    let mut asked = tokio::spawn(async move { program.answer(q).await });
    let (said, trouble) = match timeout(patience, &mut asked).await {
        Ok(Ok((said, trouble))) => (Some(said), trouble),
        Ok(Err(_)) => (None, Some("the program panics".into())),
        Err(_) => {
            asked.abort();
            (None, Some("the program takes too long".into()))
        }
    };
    if let Some(why) = trouble {
        let text = format!("a question of idp was not answered: {}", line(&why, 100));
        log(Line {
            trouble: true,
            text,
        });
    }
    said.unwrap_or_else(|| pb::Answer {
        number,
        what: Some(refusal(
            pb::RefusalCode::REFUSAL_CODE_NOT_NOW,
            String::new(),
        )),
        ..Default::default()
    })
}

/// The kit's own way of asking, for Connect: the same certificates, and nothing
/// else to set up.
#[derive(Clone)]
struct Over(reqwest::Client);

impl ClientTransport for Over {
    type ResponseBody = reqwest::Body;
    type Error = reqwest::Error;

    fn send(
        &self,
        request: http::Request<ClientBody>,
    ) -> std::pin::Pin<
        Box<dyn Future<Output = Result<http::Response<reqwest::Body>, reqwest::Error>> + Send>,
    > {
        let client = self.0.clone();
        Box::pin(async move {
            let request = request.map(reqwest::Body::wrap).try_into()?;
            Ok(client.execute(request).await?.into())
        })
    }
}
