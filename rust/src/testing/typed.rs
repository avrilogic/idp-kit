//! Passwords that were typed in a program.

use std::collections::HashMap;
use std::net::IpAddr;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde_json::{Value, json};

use super::{Common, TestProvider, code, say};
use crate::key::random;

pub(super) const CHALLENGE: &str = "/oauth/challenge";
pub(super) const CHANGE: &str = "/oauth/password";

/// The password of whoever comes, until it is changed. Their address is
/// `ada@example.org`, if the switches say nothing else.
pub const PASSWORD: &str = "correct horse battery staple";

impl TestProvider {
    /// Changes the password.
    pub fn set_password(&self, password: &str) {
        self.shared().password = password.to_owned();
    }
}

fn no(body: &Value) -> Response {
    say(StatusCode::BAD_REQUEST, body)
}

pub(super) async fn challenge(
    State(common): State<Common>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let mut shared = common.lock().expect("nobody panics here");
    let mut form = shared.hears(CHALLENGE, &body);
    let says = shared.switches.challenge_says.clone();
    if let Some(Some(wrong)) = shared.wrong(&headers, &form, says.as_ref()) {
        return wrong;
    }
    let address = form.get("username").cloned().unwrap_or_default();
    let right = shared.claims(&form)["email"] == address.as_str()
        && form.remove("password").as_ref() == Some(&shared.password);
    if !well_asked(&form) {
        return no(&json!({ "error": "invalid_request" }));
    }
    if !right {
        return no(&json!({ "error": "access_denied" }));
    }
    if shared.switches.redirect_to_web {
        form.insert("response_type".into(), "code".into());
        form.insert("login_hint".into(), address);
        let reference = shared.keep(form);
        return no(&json!({
            "error": "redirect_to_web", "request_uri": reference, "expires_in": 90,
        }));
    }
    if shared.switches.code_for_another {
        form.insert("code_challenge".into(), random());
    }
    let code = code(&common, &mut shared, &form);
    say(StatusCode::OK, &json!({ "authorization_code": code }))
}

/// Everything is there that such a request needs, and nothing that needs a
/// browser.
fn well_asked(form: &HashMap<String, String>) -> bool {
    let there = |name: &&str| form.get(*name).is_some_and(|v| !v.is_empty());
    let needs = ["redirect_uri", "scope", "state", "nonce", "code_challenge"];
    let never = [
        "idp_purpose",
        "prompt",
        "max_age",
        "acr_values",
        "request_uri",
    ];
    needs.iter().all(there)
        && !never.iter().any(|name| form.contains_key(*name))
        && form
            .get("code_challenge_method")
            .is_some_and(|m| m == "S256")
        && from_browser(form)
}

fn from_browser(form: &HashMap<String, String>) -> bool {
    let from = form.get("client_ip");
    from.is_some_and(|ip| ip.parse::<IpAddr>().is_ok())
}

pub(super) async fn change(
    State(shared): State<Common>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let mut shared = shared.lock().expect("nobody panics here");
    let form = shared.hears(CHANGE, &body);
    let says = shared.switches.password_says.clone();
    if let Some(Some(wrong)) = shared.wrong(&headers, &form, says.as_ref()) {
        return wrong;
    }
    let text = |name: &str| form.get(name).map(String::as_str).unwrap_or_default();
    if !from_browser(&form) {
        return no(&json!({ "error": "invalid_request" }));
    }
    if !shared.is_signed_in(text("sid")) {
        return no(&json!({ "error": "invalid_grant" }));
    }
    if shared.switches.redirect_to_web {
        let there = format!("{}/account", shared.issuer);
        return no(&json!({ "error": "redirect_to_web", "location": there }));
    }
    if text("current_password") != shared.password {
        return no(&json!({ "error": "access_denied" }));
    }
    if text("new_password").len() < 8 {
        let why = "please take at least 8 characters";
        return no(&json!({ "error": "weak_password", "error_description": why }));
    }
    shared.password = text("new_password").to_owned();
    shared.end_others(text("sid"));
    say(StatusCode::OK, &json!({}))
}
