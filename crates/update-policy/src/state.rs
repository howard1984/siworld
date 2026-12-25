//! Durable update decisions derived from authenticated stable-feed revisions.

use crate::{Artifact, INVALID, MANIFEST_LIMIT, Manifest, SIGNATURE_LIMIT, Trust, Version};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const STATE_LIMIT: u64 = 4 * 1024 * 1024;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    manifest: String,
    signature: String,
}

impl Signed {
    fn from_wire(manifest: &[u8], signature: &[u8]) -> Result<Self, &'static str> {
        if manifest.len() as u64 > MANIFEST_LIMIT || signature.len() as u64 > SIGNATURE_LIMIT {
            return Err(INVALID);
        }
        Ok(Self {
            manifest: std::str::from_utf8(manifest).map_err(|_| INVALID)?.into(),
            signature: std::str::from_utf8(signature).map_err(|_| INVALID)?.into(),
        })
    }

    fn authenticate(&self, trust: &Trust, origin: &str) -> Result<Manifest, &'static str> {
        trust.manifest(self.manifest.as_bytes(), self.signature.as_bytes(), origin)
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    url: String,
    size: u64,
    sha256: String,
}

impl From<&Artifact> for Binding {
    fn from(value: &Artifact) -> Self {
        Self {
            url: value.url().into(),
            size: value.size(),
            sha256: value.sha256().into(),
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    current: Signed,
    mandatory: Vec<Signed>,
    bindings: BTreeMap<String, Binding>,
    highest_verified_height: Option<u64>,
}

type Deadlines = BTreeMap<(&'static str, Version), u64>;

fn bind(record: &mut Record, manifest: &Manifest) -> Result<(), &'static str> {
    for (target, artifact) in manifest.artifacts() {
        let key = format!("{target}:{}", artifact.version());
        let binding = Binding::from(artifact);
        if record
            .bindings
            .get(&key)
            .is_some_and(|prior| *prior != binding)
        {
            return Err(INVALID);
        }
        record.bindings.insert(key, binding);
    }
    Ok(())
}

fn cutoffs(manifest: &Manifest) -> Result<Deadlines, &'static str> {
    let Some(height) = manifest.deadline_height() else {
        return Ok(BTreeMap::new());
    };
    manifest
        .artifacts()
        .map(|(target, artifact)| Ok(((target, Version::parse(artifact.version())?), height)))
        .collect()
}

fn merge_deadlines(deadlines: &mut Deadlines, candidate: Deadlines) -> bool {
    let mut changed = false;
    for (key, height) in candidate {
        if deadlines.get(&key).is_none_or(|prior| *prior > height) {
            deadlines.insert(key, height);
            changed = true;
        }
    }
    changed
}

#[derive(Clone, Default)]
pub struct PolicyHistory {
    latest: Option<(Record, Manifest)>,
    deadlines: Deadlines,
    highest_verified_height: Option<u64>,
}

impl PolicyHistory {
    /// Reauthenticate the current offer and the retained mandatory policy records.
    pub fn decode(bytes: &[u8], trust: &Trust, origin: &str) -> Result<Self, &'static str> {
        if bytes.len() as u64 > STATE_LIMIT {
            return Err(INVALID);
        }
        let mut record: Record = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
        let current = record.current.authenticate(trust, origin)?;
        let mut deadlines = BTreeMap::new();
        let mut authenticated = Vec::new();
        let mut prior_revision = 0;
        for signed in &record.mandatory {
            let mandatory = signed.authenticate(trust, origin)?;
            if mandatory.revision() <= prior_revision || !current.follows(&mandatory) {
                return Err(INVALID);
            }
            prior_revision = mandatory.revision();
            if !merge_deadlines(&mut deadlines, cutoffs(&mandatory)?) {
                return Err(INVALID);
            }
            authenticated.push(mandatory);
        }
        for policy in authenticated.iter().chain(std::iter::once(&current)) {
            let old_count = record.bindings.len();
            bind(&mut record, policy)?;
            if record.bindings.len() != old_count {
                return Err(INVALID);
            }
        }
        if merge_deadlines(&mut deadlines, cutoffs(&current)?) {
            return Err(INVALID);
        }
        let highest_verified_height = record.highest_verified_height;
        Ok(Self {
            latest: Some((record, current)),
            deadlines,
            highest_verified_height,
        })
    }

    pub fn encode(&self) -> Result<Option<Vec<u8>>, &'static str> {
        let Some((record, _)) = &self.latest else {
            return Ok(None);
        };
        let bytes = serde_json::to_vec(record).map_err(|_| INVALID)?;
        if bytes.len() as u64 > STATE_LIMIT {
            return Err(INVALID);
        }
        Ok(Some(bytes))
    }

    /// Return a candidate history so storage can be committed before activation.
    pub fn accept(
        &self,
        manifest: &[u8],
        signature: &[u8],
        trust: &Trust,
        origin: &str,
    ) -> Result<Self, &'static str> {
        let incoming = Signed::from_wire(manifest, signature)?;
        let candidate = incoming.authenticate(trust, origin)?;
        let mut record = if let Some((record, latest)) = &self.latest {
            if !candidate.follows(latest) {
                return Err(INVALID);
            }
            if candidate.revision() == latest.revision() {
                return Ok(self.clone());
            }
            record.clone()
        } else {
            Record {
                current: incoming.clone(),
                mandatory: Vec::new(),
                bindings: BTreeMap::new(),
                highest_verified_height: self.highest_verified_height,
            }
        };
        bind(&mut record, &candidate)?;
        let mut deadlines = self.deadlines.clone();
        if merge_deadlines(&mut deadlines, cutoffs(&candidate)?) {
            record.mandatory.push(incoming.clone());
        }
        record.current = incoming;
        let next = Self {
            latest: Some((record, candidate)),
            deadlines,
            highest_verified_height: self.highest_verified_height,
        };
        next.encode()?;
        Ok(next)
    }

    /// The caller must supply a height from the authenticated canonical chain.
    pub fn observe_verified_height(&mut self, height: u64) {
        let height = self
            .highest_verified_height
            .map_or(height, |prior| prior.max(height));
        self.highest_verified_height = Some(height);
        if let Some((record, _)) = &mut self.latest {
            record.highest_verified_height = Some(height);
        }
    }

    pub fn revision(&self) -> Option<u64> {
        self.latest
            .as_ref()
            .map(|(_, manifest)| manifest.revision())
    }

    pub fn required_version(&self, target: &str, running: Version) -> Option<Version> {
        let height = self.highest_verified_height?;
        self.deadlines
            .iter()
            .filter_map(|((policy_target, version), cutoff)| {
                (*policy_target == target && *version > running && height >= *cutoff)
                    .then_some(*version)
            })
            .max()
    }

    pub fn offer(&self, target: &str, running: Version, cohort: u8) -> Option<&Artifact> {
        self.offer_meeting_floor(target, running, cohort, None)
    }

    /// A compatible executable can satisfy a mandatory floor for the installation.
    pub fn offer_meeting_floor(
        &self,
        target: &str,
        running: Version,
        cohort: u8,
        minimum: Option<Version>,
    ) -> Option<&Artifact> {
        if cohort >= 100 {
            return None;
        }
        let (_, manifest) = self.latest.as_ref()?;
        let (_, artifact) = manifest.artifacts().find(|(name, _)| *name == target)?;
        let version = Version::parse(artifact.version()).ok()?;
        if version <= running {
            return None;
        }
        if let Some(required) = minimum
            .into_iter()
            .chain(self.required_version(target, running))
            .max()
        {
            if version < required {
                return None;
            }
        } else if cohort >= manifest.rollout_percent() {
            return None;
        }
        Some(artifact)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGIN: &str = "https://updates.example.invalid";
    const TARGET: &str = "linux-x86_64-baseline";
    const WAVE: (&[u8], &[u8]) = (
        include_bytes!("fixtures/history/wave-50.json"),
        include_bytes!("fixtures/history/wave-50.json.minisig"),
    );
    const MANDATORY: (&[u8], &[u8]) = (
        include_bytes!("fixtures/history/mandatory.json"),
        include_bytes!("fixtures/history/mandatory.json.minisig"),
    );
    const OMISSION: (&[u8], &[u8]) = (
        include_bytes!("fixtures/history/omission.json"),
        include_bytes!("fixtures/history/omission.json.minisig"),
    );

    fn trust() -> Trust {
        Trust::from_minisign(include_bytes!("fixtures/history/update.pub")).unwrap()
    }

    fn accept(history: &PolicyHistory, policy: (&[u8], &[u8])) -> PolicyHistory {
        history
            .accept(policy.0, policy.1, &trust(), ORIGIN)
            .unwrap()
    }

    fn reopen(history: &PolicyHistory) -> PolicyHistory {
        PolicyHistory::decode(&history.encode().unwrap().unwrap(), &trust(), ORIGIN).unwrap()
    }

    #[test]
    fn rollout_withdrawal_cannot_clear_a_mandatory_cutoff() {
        let running = Version::parse("0.1.1").unwrap();
        let required = Version::parse("0.1.2").unwrap();
        let mut history = accept(&PolicyHistory::default(), MANDATORY);
        history.observe_verified_height(119);
        assert!(history.offer(TARGET, running, 99).is_none());
        history = reopen(&accept(&history, OMISSION));
        assert_eq!(history.revision(), Some(5));
        assert!(history.required_version(TARGET, running).is_none());
        history.observe_verified_height(120);
        history = reopen(&history);
        history.observe_verified_height(118);
        assert_eq!(history.required_version(TARGET, running), Some(required));
        assert_eq!(
            history.offer(TARGET, running, 99).unwrap().version(),
            "0.1.2"
        );
        assert!(history.required_version(TARGET, required).is_none());
        assert!(history.offer(TARGET, required, 0).is_none());
    }

    #[test]
    fn exact_replay_is_safe_but_same_revision_conflict_and_rebinding_fail() {
        let history = accept(&PolicyHistory::default(), WAVE);
        assert_eq!(
            accept(&history, WAVE).encode().unwrap(),
            history.encode().unwrap()
        );
        assert!(
            history
                .accept(
                    include_bytes!("fixtures/history/revision-conflict.json"),
                    include_bytes!("fixtures/history/revision-conflict.json.minisig"),
                    &trust(),
                    ORIGIN,
                )
                .is_err()
        );
        let history = reopen(&accept(&accept(&history, MANDATORY), OMISSION));
        assert!(history.accept(WAVE.0, WAVE.1, &trust(), ORIGIN).is_err());
        assert!(
            history
                .accept(
                    include_bytes!("fixtures/history/rebind-after-omission.json"),
                    include_bytes!("fixtures/history/rebind-after-omission.json.minisig"),
                    &trust(),
                    ORIGIN,
                )
                .is_err()
        );
    }

    #[test]
    fn persisted_manifest_and_deadline_proof_are_reauthenticated() {
        let history = accept(&PolicyHistory::default(), MANDATORY);
        let encoded = history.encode().unwrap().unwrap();
        let mut altered: Record = serde_json::from_slice(&encoded).unwrap();
        altered.current.manifest.push(' ');
        assert!(
            PolicyHistory::decode(&serde_json::to_vec(&altered).unwrap(), &trust(), ORIGIN)
                .is_err()
        );
        let mut missing: Record = serde_json::from_slice(&encoded).unwrap();
        missing.mandatory.clear();
        assert!(
            PolicyHistory::decode(&serde_json::to_vec(&missing).unwrap(), &trust(), ORIGIN)
                .is_err()
        );
    }
}
