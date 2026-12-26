//! A range of addresses.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// A range of addresses: `192.168.0.0/16`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    address: IpAddr,
    bits: u8,
}

/// The text is no range of addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoNetwork;

impl std::fmt::Display for NoNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("not a range of addresses like 192.168.0.0/16")
    }
}

impl std::error::Error for NoNetwork {}

impl FromStr for Network {
    type Err = NoNetwork;

    fn from_str(s: &str) -> Result<Self, NoNetwork> {
        let (address, bits) = s.split_once('/').ok_or(NoNetwork)?;
        let address: IpAddr = address.parse().map_err(|_| NoNetwork)?;
        // An IPv4 address in the clothes of IPv6 has two lengths to choose
        // from, and one of them is a mistake that lets in the whole world.
        if address.to_canonical() != address {
            return Err(NoNetwork);
        }
        let plain = !bits.is_empty()
            && bits.bytes().all(|b| b.is_ascii_digit())
            && (bits == "0" || !bits.starts_with('0'));
        let bits: u8 = bits.parse().map_err(|_| NoNetwork)?;
        let most = if address.is_ipv4() { 32 } else { 128 };
        if !plain || bits > most {
            return Err(NoNetwork);
        }
        Ok(Network { address, bits })
    }
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.address, self.bits)
    }
}

impl Network {
    /// Whether the address lies in the range. An IPv4 address written as IPv6
    /// is the IPv4 address.
    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.address, address.to_canonical()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                same(a.to_bits().into(), b.to_bits().into(), 32, self.bits)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => same(a.to_bits(), b.to_bits(), 128, self.bits),
            _ => false,
        }
    }

    /// The first address in the range, and the one right after its last; none
    /// after the last there is.
    ///
    /// On the line of all addresses, only at these the answer of a rule can
    /// change. So whoever compares two states of rights has tried every address
    /// with these and one that is not known: idp does, before it lets a rule be
    /// changed.
    #[must_use]
    pub fn edges(&self) -> (IpAddr, Option<IpAddr>) {
        let bits = u32::from(self.bits);
        match self.address {
            IpAddr::V4(a) => {
                let rest = u32::MAX.checked_shr(bits).unwrap_or(0);
                let next = (a.to_bits() | rest).checked_add(1);
                let first = Ipv4Addr::from_bits(a.to_bits() & !rest);
                (first.into(), next.map(|n| Ipv4Addr::from_bits(n).into()))
            }
            IpAddr::V6(a) => {
                let rest = u128::MAX.checked_shr(bits).unwrap_or(0);
                let next = (a.to_bits() | rest).checked_add(1);
                let first = Ipv6Addr::from_bits(a.to_bits() & !rest);
                (first.into(), next.map(|n| Ipv6Addr::from_bits(n).into()))
            }
        }
    }
}

fn same(a: u128, b: u128, width: u8, bits: u8) -> bool {
    bits == 0 || (a ^ b) >> (width - bits) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        for (range, address, inside) in [
            ("192.168.0.0/16", "192.168.10.4", true),
            ("192.168.0.0/16", "192.169.0.1", false),
            ("192.168.0.0/16", "::ffff:192.168.10.4", true),
            ("192.168.0.0/16", "fe80::1", false),
            ("10.1.2.3/32", "10.1.2.3", true),
            ("10.1.2.3/32", "10.1.2.2", false),
            ("0.0.0.0/0", "203.0.113.7", true),
            ("0.0.0.0/0", "2001:db8::1", false),
            ("2001:db8::/32", "2001:db8:1::7", true),
            ("2001:db8::/32", "2001:db9::7", false),
            ("::/0", "203.0.113.7", false),
        ] {
            let network: Network = range.parse().unwrap();
            let address: IpAddr = address.parse().unwrap();
            assert_eq!(network.contains(address), inside, "{address} in {range}");
            assert_eq!(network.to_string(), range);
        }
    }

    #[test]
    fn the_edges_of_a_range() {
        for (range, first, next) in [
            ("192.168.10.4/16", "192.168.0.0", "192.169.0.0"),
            ("10.1.2.3/32", "10.1.2.3", "10.1.2.4"),
            ("0.0.0.0/0", "0.0.0.0", ""),
            ("255.255.255.0/24", "255.255.255.0", ""),
            ("2001:db8::7/32", "2001:db8::", "2001:db9::"),
            ("::1/128", "::1", "::2"),
            ("::/0", "::", ""),
        ] {
            let network: Network = range.parse().unwrap();
            let (a, b) = network.edges();
            assert_eq!(a.to_string(), first, "{range}");
            assert!(network.contains(a));
            assert_eq!(b, next.parse().ok(), "{range}");
            assert!(b.is_none_or(|b| !network.contains(b)));
        }
    }

    #[test]
    fn no_ranges() {
        for text in [
            "",
            "/",
            "home",
            "192.168.0.0",
            "192.168.0.0/33",
            "192.168.0.0/",
            "192.168.0.0/-1",
            "192.168.0.0/+8",
            "192.168.0.0/08",
            "192.168.0/16",
            "::/129",
            "::ffff:192.168.0.0/16",
            " 10.0.0.0/8",
            "10.0.0.0/8 ",
            "10.0.0.0/8/8",
            "010.0.0.0/8",
        ] {
            assert!(text.parse::<Network>().is_err(), "{text:?}");
        }
    }
}
