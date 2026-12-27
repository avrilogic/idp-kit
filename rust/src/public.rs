//! Providers that strangers name: a program goes to the internet for them, and
//! never to an address inside, whatever a name leads to a moment later.

#[cfg(feature = "testing")]
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(feature = "testing")]
use std::sync::Mutex;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::{Host, Url};

/// What is said about everything else.
pub(crate) const INSIDE: &str = "no public address";

/// The providers for tests that run in this program. They are on this machine,
/// and nothing else on it is let through because of them.
#[cfg(feature = "testing")]
pub(crate) static HERE: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// https, and a name. An address of its own would never come to [`Names`], and
/// no honest provider is called by one.
pub(crate) fn open(url: &Url) -> bool {
    #[cfg(feature = "testing")]
    if (HERE.lock()).is_ok_and(|here| here.contains(&url.origin().ascii_serialization())) {
        return true;
    }
    url.scheme() == "https" && matches!(url.host(), Some(Host::Domain(_)))
}

/// Looks names up for a connection and keeps what is public. Here and not
/// before: a name may say something else each time it is asked.
pub(crate) struct Names;

impl Resolve for Names {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let found = tokio::net::lookup_host((name.as_str(), 0)).await?;
            let public: Vec<SocketAddr> = found.filter(|a| is_public(a.ip())).collect();
            if public.is_empty() {
                return Err(format!("{} leads to {INSIDE}", name.as_str()).into());
            }
            Ok(Box::new(public.into_iter()) as Addrs)
        })
    }
}

/// Whether an address belongs to the internet, and to nobody's own network or
/// computer.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => is_public_v6(ip),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let special = ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || matches!(
            (a, b, c),
            (0, ..) | (100, 64..=127, _) | (192, 0, 0) | (198, 18 | 19, _) | (224.., ..)
        );
    !special
}

/// Only what is given out to networks (2000::/3): so loopback, link-local, own
/// networks and IPv4 in other clothes are out. Of that not Teredo and its
/// neighbours, 6to4, and the addresses for examples.
fn is_public_v6(ip: Ipv6Addr) -> bool {
    let [a, b, ..] = ip.segments();
    let special = matches!(
        (a, b),
        (0x2001, 0..=0x1ff | 0xdb8) | (0x2002, _) | (0x3fff, 0..=0xfff)
    );
    a & 0xe000 == 0x2000 && !special
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Case {
        address: IpAddr,
        public: bool,
    }

    #[test]
    fn whose_addresses() {
        let all = include_str!("../../cases/addresses.json");
        let all: Vec<Case> = serde_json::from_str(all).unwrap();
        for Case { address, public } in all {
            assert_eq!(is_public(address), public, "{address}");
        }
    }
}
