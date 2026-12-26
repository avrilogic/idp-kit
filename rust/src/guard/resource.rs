//! A program with MCP, as an app finds it.

use serde::Serialize;
use url::Url;

use super::{Decision, KeyRefused};
use crate::Wrong;
use crate::rights::{Answer, Reason};
use crate::web::fits;

const WELL_KNOWN: &str = "/.well-known/oauth-protected-resource";

/// A program with MCP as an app finds it (RFC 9728): the app comes without a key,
/// reads in the 401 where this stands and here where idp is, and its owner
/// connects it there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resource {
    path: String,
    at: String,
    json: String,
}

#[derive(Serialize)]
struct Metadata<'a> {
    resource: &'a str,
    authorization_servers: [String; 1],
    scopes_supported: [&'a str; 2],
    bearer_methods_supported: [&'a str; 1],
}

impl Resource {
    /// Describes the MCP endpoint at this address. By its host idp knows the
    /// program: it is the one of the address for the way back from signing in.
    /// `issuer` is idp's, as in [`Provider::issuer`](crate::Provider::issuer).
    ///
    /// # Errors
    ///
    /// An address that cannot be used.
    pub fn new(address: &str, issuer: &str) -> Result<Resource, Wrong> {
        fits("resource", address)?;
        fits("issuer", issuer)?;
        let url = Url::parse(address).map_err(|e| Wrong(e.to_string()))?;
        let path = match url.path() {
            "/" => WELL_KNOWN.to_owned(),
            path => format!("{WELL_KNOWN}{path}"),
        };
        let metadata = Metadata {
            resource: address,
            authorization_servers: [format!("{}/agents", issuer.trim_end_matches('/'))],
            scopes_supported: ["read", "change"],
            bearer_methods_supported: ["header"],
        };
        Ok(Resource {
            at: format!("{}{path}", url.origin().ascii_serialization()),
            path,
            json: serde_json::to_string(&metadata).map_err(|e| Wrong(e.to_string()))?,
        })
    }

    /// Where [`json`](Resource::json) has to be answered, to everybody.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The answer there, `application/json`.
    #[must_use]
    pub fn json(&self) -> &str {
        &self.json
    }
}

/// The header `WWW-Authenticate` of a 401. `refused` is none if nothing was
/// brought at all, `resource` if the program has no MCP.
#[must_use]
pub fn challenge(refused: Option<&KeyRefused>, resource: Option<&Resource>) -> String {
    let wrong = refused.map(|_| "invalid_token");
    // To begin with; the owner chooses at idp.
    bearer(wrong, resource, resource.map(|_| "read"))
}

impl Decision {
    /// The header `WWW-Authenticate` of the 403 to a [`Machine`](super::Machine)
    /// whose key was not made for it: an app can ask its owner for more. None:
    /// more would not help. `resource` is none if the program has no MCP.
    #[must_use]
    pub fn challenge(&self, resource: Option<&Resource>) -> Option<String> {
        let helps = self.machine && self.answer == Answer::No(Reason::Key);
        helps.then(|| bearer(Some("insufficient_scope"), resource, self.scope))
    }
}

fn bearer(wrong: Option<&str>, resource: Option<&Resource>, scope: Option<&str>) -> String {
    let parts = [
        ("error", wrong),
        ("resource_metadata", resource.map(|r| r.at.as_str())),
        ("scope", scope),
    ];
    let parts = parts.into_iter();
    let parts = parts.filter_map(|(name, says)| says.map(|says| format!(r#"{name}="{says}""#)));
    let parts = parts.collect::<Vec<_>>().join(", ");
    format!("Bearer {parts}").trim_end().to_owned()
}
