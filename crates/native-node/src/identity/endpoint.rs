//! Signed public listener records bound to the existing hybrid identity.

use super::*;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

const MAGIC: &[u8; 4] = b"SWE1";
const DOMAIN: &[u8] = b"siworld mesh listener endpoint v1\0";
const HEADER_BYTES: usize = 30;
pub(crate) const RECORD_BYTES: usize = HEADER_BYTES + DESCRIPTOR_BYTES + 64;
const MAX_FUTURE_SECONDS: u64 = 5 * 60;
const MAX_AGE_SECONDS: u64 = 7 * 24 * 60 * 60;

#[derive(Clone)]
pub(crate) struct SignedEndpoint {
    address: SocketAddr,
    timestamp: u64,
    identity: Descriptor,
    signature: [u8; 64],
}

impl SignedEndpoint {
    pub(crate) fn issue(
        identity: &NativeIdentity,
        address: SocketAddr,
        timestamp: u64,
    ) -> Result<Self, Error> {
        let descriptor = identity.descriptor()?;
        let mut record = Self {
            address,
            timestamp,
            identity: descriptor,
            signature: [0; 64],
        };
        record.header()?;
        record.signature = identity.ed25519.sign(&record.message()?).to_bytes();
        Ok(record)
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    pub(crate) fn timestamp(&self) -> u64 {
        self.timestamp
    }

    pub(crate) fn descriptor(&self) -> &Descriptor {
        &self.identity
    }

    pub(crate) fn current_at(&self, now: u64) -> bool {
        Self::timestamp_current(self.timestamp, now)
    }

    fn timestamp_current(timestamp: u64, now: u64) -> bool {
        timestamp != 0
            && timestamp <= now.saturating_add(MAX_FUTURE_SECONDS)
            && now.saturating_sub(timestamp) <= MAX_AGE_SECONDS
    }

    fn header(&self) -> Result<[u8; HEADER_BYTES], Error> {
        let ip = match self.address {
            SocketAddr::V4(v4) => v4.ip().to_ipv6_mapped(),
            SocketAddr::V6(v6)
                if v6.scope_id() == 0
                    && v6.flowinfo() == 0
                    && v6.ip().to_ipv4_mapped().is_none() =>
            {
                *v6.ip()
            }
            _ => return Err(Error::InvalidRecord),
        };
        if self.address.port() == 0 || self.timestamp == 0 {
            return Err(Error::InvalidRecord);
        }
        let mut header = [0; HEADER_BYTES];
        header[..4].copy_from_slice(MAGIC);
        header[4..20].copy_from_slice(&ip.octets());
        header[20..22].copy_from_slice(&self.address.port().to_be_bytes());
        header[22..30].copy_from_slice(&self.timestamp.to_le_bytes());
        Ok(header)
    }

    fn message(&self) -> Result<Vec<u8>, Error> {
        Ok([DOMAIN, &self.header()?, &self.identity.fingerprint()].concat())
    }

    pub(crate) fn encode(&self) -> Result<[u8; RECORD_BYTES], Error> {
        let mut bytes = [0; RECORD_BYTES];
        bytes[..HEADER_BYTES].copy_from_slice(&self.header()?);
        bytes[HEADER_BYTES..HEADER_BYTES + DESCRIPTOR_BYTES]
            .copy_from_slice(&self.identity.encode());
        bytes[HEADER_BYTES + DESCRIPTOR_BYTES..].copy_from_slice(&self.signature);
        Ok(bytes)
    }

    pub(crate) fn decode(bytes: &[u8], binding: &Binding, now: u64) -> Result<Self, Error> {
        if bytes.len() != RECORD_BYTES || &bytes[..4] != MAGIC {
            return Err(Error::InvalidRecord);
        }
        let timestamp =
            u64::from_le_bytes(bytes[22..30].try_into().map_err(|_| Error::InvalidRecord)?);
        let port = u16::from_be_bytes(bytes[20..22].try_into().map_err(|_| Error::InvalidRecord)?);
        if port == 0 || !Self::timestamp_current(timestamp, now) {
            return Err(Error::InvalidRecord);
        }
        let ip =
            Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[4..20]).map_err(|_| Error::InvalidRecord)?);
        let address = SocketAddr::new(ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4), port);
        let record = Self {
            address,
            timestamp,
            identity: Descriptor::decode(
                &bytes[HEADER_BYTES..HEADER_BYTES + DESCRIPTOR_BYTES],
                binding,
            )?,
            signature: bytes[HEADER_BYTES + DESCRIPTOR_BYTES..]
                .try_into()
                .map_err(|_| Error::InvalidRecord)?,
        };
        let key = VerifyingKey::from_bytes(record.identity.ed25519_public())
            .map_err(|_| Error::Signature)?;
        key.verify_strict(
            &record.message()?,
            &EdSignature::from_bytes(&record.signature),
        )
        .map_err(|_| Error::Signature)?;
        Ok(record)
    }
}

/// Peers may not direct ordinary discovery to local, shared, documentation,
/// benchmarking, reserved, multicast, or IPv4 translation destinations.
pub(crate) fn public_endpoint(address: SocketAddr) -> bool {
    if address.port() == 0 {
        return false;
    }
    match address.ip() {
        IpAddr::V4(ip) => !matches!(
            ip.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [198, 18..=19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(ip) => match ip.segments() {
            [0x2001, 0..=0x01ff | 0x0db8, ..] | [0x2002, ..] | [0x3fff, ..] => false,
            [0x2000..=0x3fff, ..] => true,
            _ => false,
        },
    }
}

// A routable-shaped positive case for in-memory tests only.
#[cfg(test)]
pub(crate) fn fixture_public_ipv4() -> std::net::Ipv4Addr {
    let mut octets = [0; 4];
    getrandom::fill(&mut octets).unwrap();
    octets[0] = 11 + octets[0] % 10;
    std::net::Ipv4Addr::from(octets)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000_000;
    const BINDING: Binding = Binding {
        network: [1; 32],
        genesis: [2; 32],
        verifier: [3; 32],
    };

    #[test]
    fn endpoint_records_bind_address_timestamp_identity_and_network() {
        use std::net::{Ipv4Addr, Ipv6Addr};

        let identity = NativeIdentity::from_seeds(BINDING, &[1; 32], &[2; 32]);
        for address in [
            SocketAddr::from((Ipv4Addr::LOCALHOST, 8243)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 8243)),
        ] {
            let record = SignedEndpoint::issue(&identity, address, NOW).unwrap();
            let bytes = record.encode().unwrap();
            let decoded = SignedEndpoint::decode(&bytes, &BINDING, NOW).unwrap();
            assert_eq!(decoded.address(), address);
            assert_eq!(decoded.timestamp(), NOW);
            assert_eq!(
                decoded.descriptor().fingerprint(),
                record.descriptor().fingerprint()
            );
            assert!(decoded.current_at(NOW + MAX_AGE_SECONDS));
            assert!(!decoded.current_at(NOW + MAX_AGE_SECONDS + 1));
            assert!(
                SignedEndpoint::decode(&bytes, &BINDING, NOW - MAX_FUTURE_SECONDS - 1).is_err()
            );
            assert!(
                SignedEndpoint::decode(
                    &bytes,
                    &Binding {
                        genesis: [4; 32],
                        ..BINDING
                    },
                    NOW
                )
                .is_err()
            );
            for offset in [19, 21, 22, HEADER_BYTES + 103, RECORD_BYTES - 1] {
                let mut changed = bytes;
                changed[offset] ^= 1;
                assert!(SignedEndpoint::decode(&changed, &BINDING, NOW).is_err());
            }
        }
    }

    #[test]
    fn public_dial_filter_excludes_internal_and_special_purpose_networks() {
        use std::net::{Ipv4Addr, Ipv6Addr};

        let rejected = [
            SocketAddr::from((Ipv4Addr::LOCALHOST, 80)),
            "10.0.0.1:80".parse().unwrap(),
            "100.64.0.1:80".parse().unwrap(),
            "100.127.255.254:80".parse().unwrap(),
            "169.254.0.1:80".parse().unwrap(),
            "172.16.0.1:80".parse().unwrap(),
            "172.31.255.254:80".parse().unwrap(),
            "192.168.0.1:80".parse().unwrap(),
            "192.0.2.1:80".parse().unwrap(),
            "198.18.0.1:80".parse().unwrap(),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 80)),
            "[::ffff:10.0.0.1]:80".parse().unwrap(),
            "[fe80::1]:80".parse().unwrap(),
            "[2001:db8::1]:80".parse().unwrap(),
        ];
        for address in rejected {
            assert!(!public_endpoint(address));
        }

        let mut octets = [0; 16];
        getrandom::fill(&mut octets).unwrap();
        octets[0] = 0x26;
        assert!(public_endpoint(SocketAddr::from((
            fixture_public_ipv4(),
            8243
        ))));
        assert!(public_endpoint(SocketAddr::from((
            Ipv6Addr::from(octets),
            8243
        ))));
    }
}
