//! Signed, non-executable settings for a genesis-bound mesh network.
//!
//! Verification takes the roster from authenticated local chain state. A
//! transport descriptor or the policy document cannot nominate policy signers.

use crate::{
    eng2::connector::MESH_PROTOCOL_VERSION,
    eng2_governance::{ActiveRoster, SIGNATURE_BYTES},
    identity::{DESCRIPTOR_BYTES, Descriptor, endpoint::public_endpoint},
    p2p::Binding,
    wire::Hash,
};
use libcrux_ml_dsa::ml_dsa_65::{self, MLDSA65Signature, MLDSA65VerificationKey};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
};

pub const MAX_PACKET_BYTES: usize = 96 * 1024;
const DOMAIN: &[u8] = b"siworld mesh network policy v1";
const POLICY_VERSION: u16 = 1;
const MAX_SNAPSHOT_BYTES: usize = 2 * MAX_PACKET_BYTES + 128;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub inbound: u16,
    pub outbound: u8,
    pub send_parallelism: u8,
    pub send_queue_seconds: u8,
    pub stall_seconds: u8,
    pub slow_source_kbit: u16,
    pub slow_source_seconds: u8,
    pub receipt_ceiling_seconds: u16,
    pub list_batch: u8,
    pub list_interval_seconds: u8,
    pub message_rate: u16,
    pub penalty_threshold: u8,
    pub invalid_data_ban_minutes: u16,
    pub rate_violation_ban_minutes: u16,
    pub minimum_protocol: u16,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            inbound: 128,
            outbound: 8,
            send_parallelism: 8,
            send_queue_seconds: 60,
            stall_seconds: 10,
            slow_source_kbit: 256,
            slow_source_seconds: 30,
            receipt_ceiling_seconds: 300,
            list_batch: 250,
            list_interval_seconds: 10,
            message_rate: 64,
            penalty_threshold: 8,
            invalid_data_ban_minutes: 1440,
            rate_violation_ban_minutes: 60,
            minimum_protocol: 1,
        }
    }
}
impl Limits {
    fn in_bounds(&self) -> bool {
        (8..=512).contains(&self.inbound)
            && (4..=16).contains(&self.outbound)
            && (1..=8).contains(&self.send_parallelism)
            && (5..=60).contains(&self.send_queue_seconds)
            && (5..=30).contains(&self.stall_seconds)
            && (64..=1024).contains(&self.slow_source_kbit)
            && (self.stall_seconds..=90).contains(&self.slow_source_seconds)
            && (60..=300).contains(&self.receipt_ceiling_seconds)
            && (16..=250).contains(&self.list_batch)
            && (10..=60).contains(&self.list_interval_seconds)
            && (16..=256).contains(&self.message_rate)
            && (4..=32).contains(&self.penalty_threshold)
            && (60..=1440).contains(&self.invalid_data_ban_minutes)
            && (10..=60).contains(&self.rate_violation_ban_minutes)
            && (1..=MESH_PROTOCOL_VERSION).contains(&self.minimum_protocol)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bootstrap {
    pub address: SocketAddr,
    pub descriptor: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Values {
    pub version: u16,
    pub network: Hash,
    pub genesis: Hash,
    pub roster: Hash,
    pub sequence: u64,
    pub effective_height: u64,
    pub limits: Limits,
    pub bootstrap: Option<Vec<Bootstrap>>,
    pub upgrade_hint: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    pub slot: u8,
    pub bytes: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Packet {
    pub values: Values,
    pub signatures: [Signature; 2],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Encoding,
    Binding,
    Bounds,
    Authorization,
    Bootstrap,
    Replay,
    Storage,
}

#[derive(Clone)]
pub struct Verified {
    packet: Packet,
    bootstraps: Option<Vec<(SocketAddr, Descriptor)>>,
}

fn hex_bytes<const N: usize>(text: &str) -> Result<[u8; N], Error> {
    fn digit(value: u8) -> Result<u8, Error> {
        match value {
            b'0'..=b'9' => Ok(value - b'0'),
            b'a'..=b'f' => Ok(value - b'a' + 10),
            _ => Err(Error::Encoding),
        }
    }
    if text.len() != 2 * N {
        return Err(Error::Encoding);
    }
    let mut bytes = [0u8; N];
    for (byte, hex) in bytes.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        *byte = digit(hex[0])? << 4 | digit(hex[1])?;
    }
    Ok(bytes)
}

impl Values {
    fn signing_bytes(&self) -> Result<Hash, Error> {
        let canonical = serde_json::to_vec(self).map_err(|_| Error::Encoding)?;
        Ok(blake3::derive_key(
            "siworld mesh network policy statement v1",
            &canonical,
        ))
    }
}

// The loopback rotation fixture uses a documentation subnet as its published alias.
#[cfg(test)]
pub(super) fn policy_fixture_alias(address: SocketAddr) -> bool {
    address.port() != 0
        && matches!(address.ip(), std::net::IpAddr::V4(ip) if ip.octets()[..3] == [203, 0, 113])
}

impl Verified {
    pub fn decode(bytes: &[u8], binding: &Binding, current: &ActiveRoster) -> Result<Self, Error> {
        if bytes.len() > MAX_PACKET_BYTES {
            return Err(Error::Bounds);
        }
        let packet: Packet = serde_json::from_slice(bytes).map_err(|_| Error::Encoding)?;
        let values = &packet.values;
        if values.version != POLICY_VERSION
            || values.network != binding.network
            || values.genesis != binding.genesis
            || values.roster != current.digest(binding.network)
        {
            return Err(Error::Binding);
        }
        if values.sequence == 0
            || !values.limits.in_bounds()
            || values.upgrade_hint.len() > 240
            || values.upgrade_hint.chars().any(char::is_control)
            || values
                .bootstrap
                .as_ref()
                .is_some_and(|list| list.is_empty() || list.len() > 6)
        {
            return Err(Error::Bounds);
        }
        let [first, second] = &packet.signatures;
        if first.slot >= second.slot || second.slot >= 3 {
            return Err(Error::Authorization);
        }
        let signing = values.signing_bytes()?;
        for signature in &packet.signatures {
            let key = MLDSA65VerificationKey::new(current.keys()[usize::from(signature.slot)]);
            let signature = MLDSA65Signature::new(hex_bytes::<SIGNATURE_BYTES>(&signature.bytes)?);
            ml_dsa_65::verify(&key, &signing, DOMAIN, &signature)
                .map_err(|_| Error::Authorization)?;
        }
        let bootstraps = values
            .bootstrap
            .as_ref()
            .map(|list| {
                let mut ips = BTreeSet::new();
                let mut ids = BTreeSet::new();
                list.iter()
                    .map(|entry| {
                        let allowed = public_endpoint(entry.address);
                        #[cfg(test)]
                        let allowed = allowed || policy_fixture_alias(entry.address);
                        if !allowed || !ips.insert(entry.address.ip()) {
                            return Err(Error::Bootstrap);
                        }
                        let public = hex_bytes::<DESCRIPTOR_BYTES>(&entry.descriptor)?;
                        let descriptor =
                            Descriptor::decode(&public, binding).map_err(|_| Error::Bootstrap)?;
                        if !ids.insert(descriptor.fingerprint()) {
                            return Err(Error::Bootstrap);
                        }
                        Ok((entry.address, descriptor))
                    })
                    .collect::<Result<Vec<_>, Error>>()
            })
            .transpose()?;
        Ok(Self { packet, bootstraps })
    }

    pub fn sequence(&self) -> u64 {
        self.packet.values.sequence
    }

    pub fn effective_height(&self) -> u64 {
        self.packet.values.effective_height
    }

    pub fn limits(&self) -> &Limits {
        &self.packet.values.limits
    }

    pub fn bootstraps(&self) -> Option<&[(SocketAddr, Descriptor)]> {
        self.bootstraps.as_deref()
    }

    pub fn upgrade_hint(&self) -> &str {
        &self.packet.values.upgrade_hint
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(&self.packet).map_err(|_| Error::Encoding)
    }
}

/// Highest signed sequence wins. A future policy is tracked separately so
/// a notice for a future height does not withdraw the currently active policy.
#[derive(Clone, Default)]
pub struct Schedule {
    active: Option<Verified>,
    pending: Option<Verified>,
}
impl Schedule {
    pub fn active(&self) -> Option<&Verified> {
        self.active.as_ref()
    }

    pub fn latest(&self) -> Option<&Verified> {
        self.pending.as_ref().or(self.active.as_ref())
    }

    pub fn accept(
        &mut self,
        candidate: Verified,
        height: u64,
        reachable: &BTreeSet<(SocketAddr, Hash)>,
    ) -> Result<(), Error> {
        if self
            .latest()
            .is_some_and(|policy| candidate.sequence() <= policy.sequence())
        {
            return Err(Error::Replay);
        }
        if let Some(bootstraps) = candidate.bootstraps()
            && !bootstraps.iter().any(|(address, descriptor)| {
                reachable.contains(&(*address, descriptor.fingerprint()))
            })
        {
            return Err(Error::Bootstrap);
        }
        self.pending = Some(candidate);
        self.advance(height);
        Ok(())
    }

    pub fn advance(&mut self, height: u64) {
        if self
            .pending
            .as_ref()
            .is_some_and(|policy| policy.effective_height() <= height)
        {
            self.active = self.pending.take();
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    active: Option<Packet>,
    pending: Option<Packet>,
}

/// Local policy state is replaced only after the authenticated transition has
/// been written atomically. Verification continues to use the current roster.
pub struct PersistentSchedule {
    path: PathBuf,
    schedule: Schedule,
}

impl PersistentSchedule {
    pub fn open(
        path: &Path,
        binding: &Binding,
        roster: &ActiveRoster,
        height: u64,
    ) -> Result<Self, Error> {
        let schedule = match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Schedule::default(),
            Err(_) => return Err(Error::Storage),
            Ok(_) => {
                let mut file = crate::local::regular_read(path, true, MAX_SNAPSHOT_BYTES)
                    .map_err(|_| Error::Storage)?;
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes).map_err(|_| Error::Storage)?;
                let snapshot: Snapshot =
                    serde_json::from_slice(&bytes).map_err(|_| Error::Encoding)?;
                let decode = |packet: Packet| {
                    let bytes = serde_json::to_vec(&packet).map_err(|_| Error::Encoding)?;
                    Verified::decode(&bytes, binding, roster)
                };
                let active = snapshot.active.map(decode).transpose()?;
                let pending = snapshot.pending.map(decode).transpose()?;
                if let (Some(active), Some(pending)) = (&active, &pending)
                    && active.sequence() >= pending.sequence()
                {
                    return Err(Error::Replay);
                }
                Schedule { active, pending }
            }
        };
        let mut persistent = Self {
            path: path.to_owned(),
            schedule,
        };
        persistent.advance(height)?;
        Ok(persistent)
    }

    pub fn active(&self) -> Option<&Verified> {
        self.schedule.active()
    }

    pub fn latest(&self) -> Option<&Verified> {
        self.schedule.latest()
    }

    pub fn accept(
        &mut self,
        candidate: Verified,
        height: u64,
        reachable: &BTreeSet<(SocketAddr, Hash)>,
    ) -> Result<(), Error> {
        let mut next = self.schedule.clone();
        next.accept(candidate, height, reachable)?;
        self.persist(next)
    }

    pub fn advance(&mut self, height: u64) -> Result<(), Error> {
        if self
            .schedule
            .pending
            .as_ref()
            .is_some_and(|policy| policy.effective_height() <= height)
        {
            let mut next = self.schedule.clone();
            next.advance(height);
            self.persist(next)?;
        }
        Ok(())
    }

    fn persist(&mut self, next: Schedule) -> Result<(), Error> {
        let snapshot = Snapshot {
            active: next.active.as_ref().map(|policy| policy.packet.clone()),
            pending: next.pending.as_ref().map(|policy| policy.packet.clone()),
        };
        let bytes = serde_json::to_vec(&snapshot).map_err(|_| Error::Encoding)?;
        crate::service::atomic_bytes(&self.path, &bytes).map_err(|_| Error::Storage)?;
        self.schedule = next;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn fixture() -> (Binding, ActiveRoster, Values) {
        let fixture = crate::eng2::snapshot::tests::bootstrap();
        let roster = fixture.governance.active_roster().clone();
        let binding = Binding {
            network: fixture.chain.config.network,
            genesis: [29; 32],
            verifier: [37; 32],
        };
        let values = Values {
            version: POLICY_VERSION,
            network: binding.network,
            genesis: binding.genesis,
            roster: roster.digest(binding.network),
            sequence: 1,
            effective_height: 10,
            limits: Limits::default(),
            bootstrap: None,
            upgrade_hint: String::new(),
        };
        (binding, roster, values)
    }

    pub(crate) fn sign(values: Values, slots: [u8; 2]) -> Packet {
        let message = values.signing_bytes().unwrap();
        let signatures = slots.map(|slot| {
            let key = ml_dsa_65::generate_key_pair([3 + slot; 32]).signing_key;
            let signed = ml_dsa_65::sign(&key, &message, DOMAIN, [27; 32]).unwrap();
            Signature {
                slot,
                bytes: crate::local::hex(signed.as_ref()),
            }
        });
        Packet { values, signatures }
    }

    #[test]
    fn mesh_policy_rejects_invalid_values_and_insufficient_or_wrong_signatures() {
        let (binding, roster, values) = fixture();
        let encode = |packet| serde_json::to_vec(&packet).unwrap();
        let decode = |bytes: Vec<u8>| Verified::decode(&bytes, &binding, &roster);
        let valid = sign(values.clone(), [0, 1]);
        assert!(decode(encode(valid.clone())).is_ok());
        assert!(matches!(
            decode(encode(sign(values.clone(), [0, 0]))),
            Err(Error::Authorization)
        ));
        let mut altered = valid.clone();
        altered.values.upgrade_hint = "different text".into();
        assert!(matches!(decode(encode(altered)), Err(Error::Authorization)));
        let mut invalid = values;
        invalid.limits.inbound = 513;
        assert!(matches!(
            decode(encode(sign(invalid, [0, 1]))),
            Err(Error::Bounds)
        ));
        let mut unknown = serde_json::to_value(&valid).unwrap();
        unknown["values"]["difficulty"] = 42.into();
        assert!(matches!(
            decode(serde_json::to_vec(&unknown).unwrap()),
            Err(Error::Encoding)
        ));
        let different = Binding {
            genesis: [0; 32],
            ..binding
        };
        assert!(matches!(
            Verified::decode(&encode(valid), &different, &roster),
            Err(Error::Binding)
        ));
    }

    #[test]
    fn mesh_policy_persistence_retains_active_and_pending_across_restart() {
        let (binding, roster, base) = fixture();
        let path = std::env::temp_dir().join(format!(
            "siworld-network-policy-{}.json",
            crate::local::hex(&rand::random::<[u8; 16]>()),
        ));
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _cleanup = Cleanup(path.clone());
        let candidate = |sequence, effective_height, inbound| {
            let mut values = base.clone();
            values.sequence = sequence;
            values.effective_height = effective_height;
            values.limits.inbound = inbound;
            let encoded = serde_json::to_vec(&sign(values, [0, 1])).unwrap();
            Verified::decode(&encoded, &binding, &roster).unwrap()
        };
        let mut initial = PersistentSchedule::open(&path, &binding, &roster, 10).unwrap();
        let seeds = BTreeSet::new();
        initial.accept(candidate(1, 10, 128), 10, &seeds).unwrap();
        initial.accept(candidate(2, 20, 64), 10, &seeds).unwrap();

        let mut reopened = PersistentSchedule::open(&path, &binding, &roster, 11).unwrap();
        assert_eq!(reopened.latest().unwrap().sequence(), 2);
        assert_eq!(reopened.active().unwrap().limits().inbound, 128);
        assert_eq!(
            reopened.accept(candidate(1, 11, 192), 11, &seeds),
            Err(Error::Replay)
        );
        reopened.advance(20).unwrap();
        let mut reopened = PersistentSchedule::open(&path, &binding, &roster, 19).unwrap();
        assert_eq!(reopened.active().unwrap().limits().inbound, 64);

        reopened.path = path.join("unwritable");
        assert_eq!(
            reopened.accept(candidate(3, 20, 128), 20, &seeds),
            Err(Error::Storage)
        );
        assert_eq!(reopened.active().unwrap().sequence(), 2);
    }

    #[test]
    fn mesh_policy_keeps_the_active_limit_until_a_new_sequence_reaches_its_height() {
        let (binding, roster, base) = fixture();
        let candidate = |sequence, effective_height, inbound| {
            let mut values = base.clone();
            values.sequence = sequence;
            values.effective_height = effective_height;
            values.limits.inbound = inbound;
            let encoded = serde_json::to_vec(&sign(values, [0, 2])).unwrap();
            Verified::decode(&encoded, &binding, &roster).unwrap()
        };
        let mut schedule = Schedule::default();
        let bootstrap = BTreeSet::new();
        schedule
            .accept(candidate(1, 10, 128), 10, &bootstrap)
            .unwrap();
        schedule
            .accept(candidate(3, 16, 64), 10, &bootstrap)
            .unwrap();
        assert_eq!(schedule.latest().unwrap().sequence(), 3);
        assert_eq!(schedule.active().unwrap().limits().inbound, 128);
        assert_eq!(
            schedule.accept(candidate(2, 11, 80), 12, &bootstrap),
            Err(Error::Replay)
        );
        schedule.advance(15);
        assert_eq!(schedule.active().unwrap().limits().inbound, 128);
        schedule.advance(16);
        assert_eq!(schedule.active().unwrap().limits().inbound, 64);
        schedule
            .accept(candidate(4, 16, 128), 16, &bootstrap)
            .unwrap();
        assert_eq!(schedule.active().unwrap().limits().inbound, 128);
    }
}
