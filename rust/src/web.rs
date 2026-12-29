//! How the kit talks to the provider.

#[cfg(feature = "testing")]
use std::collections::BTreeMap;
use std::sync::Arc;
#[cfg(feature = "testing")]
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::header::{self, HeaderMap};
use reqwest::{Certificate, Client, ClientBuilder, RequestBuilder, StatusCode};
use serde_json::Value;
use tokio::sync::{Notify, watch};
use url::{Url, form_urlencoded};

use crate::key::OwnKey;
use crate::public::{INSIDE, open};
use crate::{Secret, Wrong};

const JWT_BEARER: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// For one answer.
pub(crate) const PATIENCE: Duration = Duration::from_secs(10);
/// Two seconds for each of two addresses: the time is shared among those of a
/// name. idp's internal one has two while there are two instances, and one that
/// is silent must not take all the time that the other needs.
const CONNECT: Duration = Duration::from_secs(4);

/// By the clock on the wall, in seconds since 1970.
pub(crate) fn clock() -> i64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |d| d.as_secs().try_into().unwrap_or(i64::MAX))
}

/// How much more time has passed for whoever asks idp at an address, in seconds:
/// tests let hours pass.
#[cfg(feature = "testing")]
pub(crate) static LATER: Mutex<BTreeMap<String, i64>> = Mutex::new(BTreeMap::new());

/// The clock by which whatever idp said on this way grows old.
pub(crate) fn clock_on(ways: &Ways) -> i64 {
    #[cfg(feature = "testing")]
    if let Some(way) = &*ways.borrow()
        && let Some(more) = (LATER.lock().ok()).and_then(|later| later.get(&way.at).copied())
    {
        return clock() + more;
    }
    let _ = ways;
    clock()
}

/// A foreign text as one short line.
pub(crate) fn clean(s: &str) -> String {
    line(s, 100)
}

/// The same, of at most so many characters.
pub(crate) fn line(s: &str, most: usize) -> String {
    let line: String = s.chars().filter(|c| !c.is_control()).collect();
    line.trim().chars().take(most).collect()
}

/// https, or http on this machine: a code and the secret travel over it.
pub(crate) fn safe(url: &Url) -> bool {
    let here = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    url.scheme() == "https" || (url.scheme() == "http" && here)
}

/// Whether an address from the settings can be used.
pub(crate) fn fits(name: &str, address: &str) -> Result<(), Wrong> {
    let wrong = |why: &str| Err(Wrong(format!("{name} {address:?}: {why}")));
    match Url::parse(address) {
        Err(e) => wrong(&e.to_string()),
        Ok(u) if !safe(&u) => wrong("needs https (http only on this machine)"),
        Ok(u)
            if u.query().is_some()
                || u.fragment().is_some()
                || !u.username().is_empty()
                || u.password().is_some() =>
        {
            wrong("without a query, a fragment or a login")
        }
        Ok(_) => Ok(()),
    }
}

/// Whether the service says who it is.
pub(crate) fn named(id: &str, secret: &Secret) -> Result<(), Wrong> {
    if id.is_empty() {
        return Err(Wrong("client id: missing".into()));
    }
    if secret.0.is_empty() {
        return Err(Wrong("client secret: missing".into()));
    }
    Ok(())
}

pub(crate) fn client(more: impl FnOnce(ClientBuilder) -> ClientBuilder) -> Result<Client, Wrong> {
    let client = Client::builder()
        .user_agent(concat!("idp-kit/", env!("CARGO_PKG_VERSION")))
        .timeout(PATIENCE)
        .connect_timeout(CONNECT)
        // One would carry the secret somewhere else.
        .redirect(reqwest::redirect::Policy::none())
        // What was typed goes there once.
        .retry(reqwest::retry::never());
    let client = more(client).build();
    client.map_err(|e| Wrong(format!("no HTTP client: {}", chain(&e))))
}

/// The certificates of a CA. No others are believed then.
pub(crate) fn authority(pem: &str) -> Result<Vec<Certificate>, Wrong> {
    match Certificate::from_pem_bundle(pem.as_bytes()) {
        Ok(all) if !all.is_empty() => Ok(all),
        _ => Err(Wrong("ca: no certificate in PEM".into())),
    }
}

/// How a program proves that it is itself.
pub(crate) enum Login {
    /// A password that somebody carried there.
    Secret(Secret),
    /// A key of its own. What it signs counts for the issuer alone.
    Key(Arc<OwnKey>),
}

/// The way of one program to its provider: a connection, an address, a name
/// and a proof.
pub(crate) struct Way {
    pub http: Client,
    /// A stranger has named the provider: only what is public is asked.
    pub public: bool,
    /// Without a slash at its end.
    pub at: String,
    pub id: String,
    pub login: Login,
    /// What the provider calls itself. The guard does not ask for it.
    pub issuer: String,
    /// Rings when the provider does not know the program.
    pub lost: Option<Arc<Notify>>,
    /// The certificates that alone are believed. None: those of the system.
    #[cfg_attr(not(feature = "channel"), expect(dead_code))]
    pub ca: Option<Vec<Certificate>>,
}

impl Way {
    /// Whether it leads to idp's internal address, where a program that signs
    /// asks for everything.
    pub fn signs(&self) -> bool {
        matches!(self.login, Login::Key(_))
    }

    /// Whether an address that the provider names can be used on this way.
    pub fn fits(&self, address: &str) -> bool {
        let fits = |url: &Url| if self.public { open(url) } else { safe(url) };
        Url::parse(address).is_ok_and(|url| fits(&url))
    }

    /// Whether a program may ask for itself at this address, which the provider
    /// named: with a key only on the way that it trusts.
    pub fn own(&self, address: &str) -> bool {
        let rest = address.strip_prefix(&self.at);
        self.fits(address) && (!self.signs() || rest.is_some_and(|rest| rest.starts_with('/')))
    }

    /// A connection of its own that two can talk on at once, for so long: that
    /// needs HTTP/2, also without TLS on this machine.
    #[cfg(feature = "channel")]
    pub fn line(&self, long: Duration) -> Result<Client, Wrong> {
        client(|client| {
            let client = client.http2_prior_knowledge().timeout(long);
            match &self.ca {
                None => client,
                Some(all) => client.tls_certs_only(all.clone()),
            }
        })
    }

    /// A form with the proof of who sends it. `basic`: a secret goes into the
    /// header; RFC 6749, 2.3.1: both parts are encoded like a form first.
    ///
    /// Not async: the serializer is not Send, and across an await it would keep
    /// every server on several threads from using this.
    pub fn post(
        &self,
        address: &str,
        pairs: &[(&str, &str)],
        basic: bool,
    ) -> Result<RequestBuilder, String> {
        let part = |s: &str| form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.extend_pairs(pairs);
        let mut request = self.http.post(address);
        match &self.login {
            Login::Secret(secret) if basic => {
                request = request.basic_auth(part(&self.id), Some(part(&secret.0)));
            }
            Login::Secret(secret) => {
                form.append_pair("client_id", &self.id)
                    .append_pair("client_secret", &secret.0);
            }
            Login::Key(key) => {
                let signed = key.assertion(&self.id, &self.issuer)?;
                form.append_pair("client_id", &self.id)
                    .append_pair("client_assertion_type", JWT_BEARER)
                    .append_pair("client_assertion", &signed);
            }
        }
        Ok(request
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form.finish()))
    }

    /// Sends it and reads the answer, up to so many bytes.
    pub async fn call(&self, request: RequestBuilder, most: usize) -> Result<Answer, String> {
        let (client, request) = request.build_split();
        let request = request.map_err(|e| chain(&e))?;
        // Whoever forgets to look at an address before is stopped here.
        if self.public && !open(request.url()) {
            return Err(format!("{} is {INSIDE}", clean(request.url().as_str())));
        }
        let answer = call(RequestBuilder::from_parts(client, request), most).await?;
        if answer.status == StatusCode::UNAUTHORIZED
            && let Some(lost) = &self.lost
        {
            lost.notify_one();
        }
        Ok(answer)
    }
}

/// The way that a program goes at the moment. None: it is not connected, at
/// least not now.
pub(crate) type Ways = watch::Receiver<Option<Arc<Way>>>;

/// The one way that settings describe, to idp's internal address.
pub(crate) fn fixed(
    address: &str,
    id: String,
    secret: Secret,
    ca: Option<&str>,
    issuer: String,
) -> Result<Ways, Wrong> {
    fits("address", address)?;
    named(&id, &secret)?;
    let ca = ca.map(authority).transpose()?;
    let http = client(|client| match &ca {
        None => client,
        Some(all) => client.tls_certs_only(all.clone()),
    })?;
    let way = Way {
        http,
        public: false,
        at: address.trim_end_matches('/').to_owned(),
        id,
        login: Login::Secret(secret),
        issuer,
        lost: None,
        ca,
    };
    Ok(watch::channel(Some(Arc::new(way))).1)
}

pub(crate) struct Answer {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

/// Sends it and reads the answer, up to so many bytes.
pub(crate) async fn call(request: RequestBuilder, most: usize) -> Result<Answer, String> {
    let request = request.header(header::ACCEPT, "application/json");
    let mut answer = request.send().await.map_err(|e| chain(&e))?;
    let mut body = vec![];
    while let Some(part) = answer.chunk().await.map_err(|e| chain(&e))? {
        body.extend_from_slice(&part);
        if body.len() > most {
            return Err(format!("{}: the answer is too long", answer.url()));
        }
    }
    Ok(Answer {
        status: answer.status(),
        headers: std::mem::take(answer.headers_mut()),
        body,
    })
}

/// idp says no, and why.
pub(crate) fn refused(answer: &Answer) -> String {
    let body: Value = serde_json::from_slice(&answer.body).unwrap_or_default();
    let text = |name: &str| clean(body[name].as_str().unwrap_or_default());
    let mut said = format!("idp says {}", answer.status.as_u16());
    for part in ["error", "error_description"] {
        if !text(part).is_empty() {
            said += &format!(", {}", text(part));
        }
    }
    said
}

/// An error with what caused it: reqwest alone says "error sending request".
fn chain(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut next = e.source();
    while let Some(e) = next {
        text = format!("{text}: {e}");
        next = e.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::time::Instant;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpSocket, TcpStream};

    use super::*;

    /// Two instances of idp, and the first one says nothing: nobody there takes
    /// whoever comes, until there is no room for more.
    #[tokio::test]
    async fn the_next_address() {
        let there = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let there_at = there.local_addr().unwrap();
        let silent = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), there_at.port()));
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind(silent).unwrap();
        let _nobody = socket.listen(1).unwrap();
        let mut waiting = vec![];
        let short = Duration::from_millis(200);
        while let Ok(Ok(one)) = tokio::time::timeout(short, TcpStream::connect(silent)).await {
            waiting.push(one);
        }
        tokio::spawn(async move {
            let (mut stream, _) = there.accept().await.unwrap();
            let _ = stream.read(&mut [0; 1024]).await;
            let answer = b"HTTP/1.1 204 No Content\r\n\r\n";
            stream.write_all(answer).await.unwrap();
        });

        let both = [silent, there_at];
        let http = client(|c| c.no_proxy().resolve_to_addrs("idp.internal", &both)).unwrap();
        let start = Instant::now();
        let request = http.get(format!("http://idp.internal:{}/", there_at.port()));
        let answer = call(request, 100).await;
        let took = start.elapsed();
        assert_eq!(answer.map(|a| a.status), Ok(StatusCode::NO_CONTENT));
        assert!(took < Duration::from_secs(3), "{took:?}");
    }
}
