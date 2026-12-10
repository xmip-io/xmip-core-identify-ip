#![forbid(unsafe_code)]
// A Party's bytes and text are read here: every offset, length and index is
// checked and refused when it does not fit, never wrapped or a panic.
#![warn(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

//! Identify by ip: the peer address is the claim.
//!
//! The commonest allow-list there is, and spoofable on most networks, which
//! is why the mechanism identifies and never authenticates
//! ([`mechanism`]). The transport puts the socket peer on the
//! arrival as [`context::property::PEER_ADDRESS`] — `192.0.2.10:4711`, `[2001:db8::1]:443` or a
//! bare address — and this presents the address without its port, passed.
//!
//! A load balancer or reverse proxy in front of the node makes the socket
//! peer the proxy. The trusted proxies are declared once, in the node's
//! `[proxy]` (ADR-0079), each by its addresses and the one way it tells
//! whom a request is for; the node lends them to its process
//! (`net::front_by`), and the identifier asks how the proxy at a peer
//! tells (`net::tells`). One that writes the PROXY protocol was read by
//! the transport as it accepted, and the peer on the arrival is already
//! the far end. One that writes `Forwarded` (RFC 7239, the `for`
//! parameter) or `X-Forwarded-For` has that header read off the arrival,
//! only where the socket peer is that proxy: walking the chain from the
//! proxy end, the first address that is not a trusted proxy is the client.
//! A forwarded header from an untrusted peer, and the header a trusted
//! proxy does not write, are ignored, because the client can write either
//! and a proxy passes the one it does not write untouched.
//!
//! Only a pushed Stream has a peer. A detected or scheduled arrival presents
//! nothing here however the property reads: nobody connected, and the
//! address on it is a broker's or a server's, not a sender's.
//!
//! Property names this technology defines for the transports:
//! `peer.address`, `http.header.forwarded`, `http.header.x-forwarded-for`.
//! Evidence it writes: `peer.address` (the socket peer, where the claim came
//! through a proxy) and `ip.forwarded-by` (which header said so).

pub mod forwarded;

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use context::property::PEER_ADDRESS;
use identify::{IdentifyError, Presented, StreamArrival, TransportIdentifier};
use net::{Front, Tells};
use xcore::{Arriving, Mechanism};

/// The mechanism this module implements, declared here.
///
/// The peer address: spoofable on most networks and still the commonest
/// allow-list there is.
#[must_use]
pub fn mechanism() -> Mechanism {
    Mechanism::declare(
        env!("CARGO_PKG_NAME"),
        "ip",
        xcore::IdentityClass::SharedSecret,
        xcore::Layer::Transport,
        xcore::Assurance::Identifies,
    )
}

/// Reads the peer address, through a trusted proxy where there is one.
#[derive(Clone, Default)]
pub struct IpIdentifier {
    /// The trusted proxies handed in; `None`, the ones the node lends its
    /// process.
    front: Option<Arc<dyn Front>>,
}

impl fmt::Debug for IpIdentifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let trusting = if self.front.is_some() {
            "the proxies handed in"
        } else {
            "the node's trusted proxies"
        };
        formatter
            .debug_struct("IpIdentifier")
            .field("trusting", &trusting)
            .finish()
    }
}

impl IpIdentifier {
    /// Reads behind the trusted proxies the node declares once and lends
    /// its process (`net::front_by`); behind none until it does, the socket
    /// peer then always the claim.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads behind the trusted proxies `front` declares instead.
    #[must_use]
    pub fn behind(front: Arc<dyn Front>) -> Self {
        Self { front: Some(front) }
    }

    /// How the trusted proxy at `address` tells whom a request is for;
    /// `None` where `address` is no trusted proxy.
    #[must_use]
    pub fn tells(&self, address: IpAddr) -> Option<Tells> {
        match &self.front {
            Some(front) => front.tells(address),
            None => net::tells(address),
        }
    }

    /// Whether this address is one of the trusted proxies.
    #[must_use]
    pub fn trusts(&self, address: IpAddr) -> bool {
        self.tells(address).is_some()
    }
}

impl TransportIdentifier for IpIdentifier {
    fn mechanism(&self) -> Mechanism {
        mechanism()
    }

    fn identify(&self, arrival: &StreamArrival<'_>) -> Result<Option<Presented>, IdentifyError> {
        if arrival.arriving() != Arriving::Pushed {
            return Ok(None);
        }

        let Some(peer) = arrival.property(PEER_ADDRESS) else {
            return Ok(None);
        };
        let peer = net::address::parse(peer)?;

        if let Some(tells) = self.tells(peer)
            && let Some(chain) = forwarded::chain(arrival, tells)?
            && let Some(client) = forwarded::client(&chain, |hop| self.trusts(hop))
        {
            return Ok(Some(
                Presented::passed(self.mechanism(), client.to_string())
                    .with_evidence(PEER_ADDRESS, peer.to_string())
                    .with_evidence("ip.forwarded-by", tells.word()),
            ));
        }

        Ok(Some(Presented::passed(self.mechanism(), peer.to_string())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use net::Network;

    fn facts(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
            .collect()
    }

    /// Trusted proxies as a node declares them: each where it connects
    /// from and how it tells.
    struct Proxies(Vec<(Network, Tells)>);

    impl Front for Proxies {
        fn front(
            &self,
            _stream: &mut std::net::TcpStream,
            peer: std::net::SocketAddr,
        ) -> Result<std::net::SocketAddr, net::NetError> {
            Ok(peer)
        }

        fn tells(&self, address: IpAddr) -> Option<Tells> {
            self.0
                .iter()
                .find(|(proxy, _)| proxy.contains(address))
                .map(|(_, tells)| *tells)
        }
    }

    fn proxies(declared: &[(&str, Tells)]) -> Arc<Proxies> {
        Arc::new(Proxies(
            declared
                .iter()
                .map(|(network, tells)| {
                    (
                        Network::parse(network).expect("the network should parse"),
                        *tells,
                    )
                })
                .collect(),
        ))
    }

    fn behind_proxies() -> IpIdentifier {
        IpIdentifier::behind(proxies(&[
            ("10.0.0.0/8", Tells::Forwarded),
            ("2001:db8::1", Tells::XForwardedFor),
            ("172.16.0.0/12", Tells::ProxyProtocol),
        ]))
    }

    #[test]
    fn a_proxy_telling_by_the_proxy_protocol_has_no_header_read() {
        // The transport read the PROXY protocol as it accepted: the peer on
        // the arrival is the far end, and a header the client wrote is text.
        let facts = facts(&[
            ("peer.address", "172.16.0.9:443"),
            ("http.header.forwarded", "for=192.0.2.1"),
            ("http.header.x-forwarded-for", "192.0.2.1"),
        ]);
        let arrival = StreamArrival::new(Arriving::Pushed, "https://xmip/in", &facts);

        let claim = behind_proxies()
            .identify(&arrival)
            .expect("the arrival should be read")
            .expect("the arrival should carry a claim");

        assert_eq!(claim.value, "172.16.0.9");
        assert!(
            claim.evidence.is_empty(),
            "no header read, nothing to explain"
        );
    }

    #[test]
    fn the_trusted_proxies_are_the_ones_the_node_lends_its_process() {
        let facts = facts(&[
            ("peer.address", "198.18.0.1:443"),
            ("http.header.forwarded", "for=198.51.100.99"),
        ]);
        let arrival = StreamArrival::new(Arriving::Pushed, "https://xmip/in", &facts);
        let identifier = IpIdentifier::new();
        let before = identifier
            .identify(&arrival)
            .expect("the arrival should be read");

        net::front_by(Some(proxies(&[("198.18.0.1", Tells::Forwarded)])));
        let lent = identifier
            .identify(&arrival)
            .expect("the arrival should be read");
        net::front_by(None);

        let claim = |read: Option<Presented>| read.expect("the arrival should carry a claim");
        assert_eq!(claim(before).value, "198.18.0.1");
        assert_eq!(claim(lent).value, "198.51.100.99");
    }

    #[test]
    fn a_header_the_trusted_proxy_does_not_write_is_the_clients_and_ignored() {
        // The attack: the proxy at 2001:db8::1 appends to X-Forwarded-For
        // and passes a Forwarded the client wrote untouched.
        let spoofed = facts(&[
            ("peer.address", "[2001:db8::1]:443"),
            ("http.header.forwarded", "for=192.0.2.1"),
            ("http.header.x-forwarded-for", "198.51.100.17"),
        ]);
        let arrival = StreamArrival::new(Arriving::Pushed, "https://xmip/in", &spoofed);

        let claim = behind_proxies()
            .identify(&arrival)
            .expect("the arrival should be read")
            .expect("the arrival should carry a claim");

        assert_eq!(claim.value, "198.51.100.17");
        assert_eq!(claim.evidence("ip.forwarded-by"), Some("x-forwarded-for"));

        // And the other way round: a proxy that writes Forwarded does not
        // make an X-Forwarded-For the client wrote the claim.
        let spoofed = facts(&[
            ("peer.address", "10.1.2.3:80"),
            ("http.header.forwarded", "for=198.51.100.17"),
            ("http.header.x-forwarded-for", "192.0.2.1"),
        ]);
        let arrival = StreamArrival::new(Arriving::Pushed, "https://xmip/in", &spoofed);

        let claim = behind_proxies()
            .identify(&arrival)
            .expect("the arrival should be read")
            .expect("the arrival should carry a claim");

        assert_eq!(claim.value, "198.51.100.17");
        assert_eq!(claim.evidence("ip.forwarded-by"), Some("forwarded"));

        // Only the header it does not write: the peer itself is the claim.
        let alone = facts(&[
            ("peer.address", "10.1.2.3:80"),
            ("http.header.x-forwarded-for", "192.0.2.1"),
        ]);
        let arrival = StreamArrival::new(Arriving::Pushed, "https://xmip/in", &alone);

        let claim = behind_proxies()
            .identify(&arrival)
            .expect("the arrival should be read")
            .expect("the arrival should carry a claim");

        assert_eq!(claim.value, "10.1.2.3");
    }

    #[test]
    fn the_socket_peer_is_the_claim_without_its_port() {
        let facts = facts(&[("peer.address", "192.0.2.10:4711")]);
        let arrival = StreamArrival::new(Arriving::Pushed, "https://xmip/in", &facts);

        let claim = IpIdentifier::new()
            .identify(&arrival)
            .expect("the arrival should be read")
            .expect("the arrival should carry a claim");

        assert_eq!(claim.value, "192.0.2.10");
        assert_eq!(claim.mechanism.name(), "ip");
        assert!(claim.evidence.is_empty(), "no proxy, nothing to explain");
    }

    #[test]
    fn a_forwarded_header_is_read_only_behind_a_trusted_proxy() {
        let through_proxy = facts(&[
            ("peer.address", "10.1.2.3:80"),
            ("http.header.forwarded", "for=198.51.100.17;proto=https"),
        ]);
        let arrival = StreamArrival::new(Arriving::Pushed, "https://xmip/in", &through_proxy);

        let claim = behind_proxies()
            .identify(&arrival)
            .expect("the arrival should be read")
            .expect("the arrival should carry a claim");

        assert_eq!(claim.value, "198.51.100.17");
        assert_eq!(
            claim.evidence,
            vec![
                ("peer.address".to_string(), "10.1.2.3".to_string()),
                ("ip.forwarded-by".to_string(), "forwarded".to_string()),
            ]
        );

        // The same header from a peer nobody trusts is just text.
        let from_anyone = facts(&[
            ("peer.address", "203.0.113.9:80"),
            ("http.header.forwarded", "for=198.51.100.17"),
        ]);
        let arrival = StreamArrival::new(Arriving::Pushed, "https://xmip/in", &from_anyone);

        let claim = behind_proxies()
            .identify(&arrival)
            .expect("the arrival should be read")
            .expect("the arrival should carry a claim");

        assert_eq!(claim.value, "203.0.113.9");
    }

    #[test]
    fn the_client_is_the_first_untrusted_hop_from_the_proxy_end() {
        // Two proxies of ours appended themselves; the hop before them is the
        // client, and whatever the client itself wrote to the left is ignored.
        let facts = facts(&[
            ("peer.address", "[2001:db8::1]:443"),
            (
                "http.header.x-forwarded-for",
                "1.2.3.4, 198.51.100.17, 10.0.0.5",
            ),
        ]);
        let arrival = StreamArrival::new(Arriving::Pushed, "https://xmip/in", &facts);

        let claim = behind_proxies()
            .identify(&arrival)
            .expect("the arrival should be read")
            .expect("the arrival should carry a claim");

        assert_eq!(claim.value, "198.51.100.17");
        assert_eq!(claim.evidence("ip.forwarded-by"), Some("x-forwarded-for"));
    }

    #[test]
    fn an_arrival_with_no_peer_presents_nothing() {
        let arrival = StreamArrival::new(Arriving::Pushed, "file:///in/x", &[]);

        assert!(
            IpIdentifier::new()
                .identify(&arrival)
                .expect("the arrival should be read")
                .is_none()
        );
    }

    #[test]
    fn a_peer_that_is_not_an_address_is_an_error() {
        let facts = facts(&[("peer.address", "party.example")]);
        let arrival = StreamArrival::new(Arriving::Pushed, "https://xmip/in", &facts);

        let failure = IpIdentifier::new()
            .identify(&arrival)
            .expect_err("a peer that is not an address should be refused");

        assert_eq!(
            failure.to_string(),
            "the peer address \"party.example\" is not an IP address"
        );
    }

    #[test]
    fn a_scheduled_pickup_has_no_peer_to_present() {
        // Xmip was the client; the address on the arrival is the server's.
        let facts = facts(&[("peer.address", "192.0.2.10:21")]);
        let arrival = StreamArrival::new(Arriving::Scheduled, "ftp://party/out", &facts);

        assert!(
            IpIdentifier::new()
                .identify(&arrival)
                .expect("the arrival should be read")
                .is_none()
        );
    }
}
