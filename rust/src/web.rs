//! How the kit talks to the provider.

use std::time::Duration;

use reqwest::header::{self, HeaderMap};
use reqwest::{Client, ClientBuilder, RequestBuilder, StatusCode};
use url::{Url, form_urlencoded};

use crate::{Secret, Wrong};

/// For one answer.
pub(crate) const PATIENCE: Duration = Duration::from_secs(10);

/// A foreign text as one short line.
pub(crate) fn clean(s: &str) -> String {
    let line: String = s.chars().filter(|c| !c.is_control()).collect();
    line.trim().chars().take(100).collect()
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
        // One would carry the secret somewhere else.
        .redirect(reqwest::redirect::Policy::none());
    let client = more(client).build();
    client.map_err(|e| Wrong(format!("no HTTP client: {}", chain(&e))))
}

/// Puts name and secret into the header. RFC 6749, 2.3.1: both parts are
/// encoded like a form first.
pub(crate) fn prove(request: RequestBuilder, id: &str, secret: &Secret) -> RequestBuilder {
    let part = |s: &str| form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    request.basic_auth(part(id), Some(part(&secret.0)))
}

pub(crate) fn form(request: RequestBuilder, form: String) -> RequestBuilder {
    request
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form)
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
