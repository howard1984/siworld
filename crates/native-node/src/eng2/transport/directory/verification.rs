//! Adapt the shared v3 verifier to the resident's durable directory index.

use std::sync::Arc;

use siworld_directory_wire::{Error, Position, Verifier};

use super::{
    Cursor, EMPTY_PAGE_BYTES, Id, Pull,
    index::{Equivocation, VerifiedPage, VerifiedRecord},
};

const _: () = {
    assert!(super::PAGE_BYTES == siworld_directory_wire::MAX_PAGE_BYTES);
    assert!(super::RECORD_BYTES == siworld_directory_wire::MAX_RECORD_BYTES);
    assert!(super::EVIDENCE_BYTES == siworld_directory_wire::MAX_EVIDENCE_BYTES);
    assert!(super::PAGE_RECORDS as usize == siworld_directory_wire::MAX_PAGE_RECORDS);
    assert!(super::CAPACITY == siworld_directory_wire::CAPACITY);
};

impl From<Position> for Cursor {
    fn from(position: Position) -> Self {
        Self {
            sequence: position.sequence,
            record_id: position.id,
        }
    }
}

pub(crate) fn page(verifier: &Verifier, bytes: &[u8]) -> Result<VerifiedPage, Error> {
    verifier.verify_page(bytes).map(convert_page)
}

fn convert_page(verified: siworld_directory_wire::VerifiedPage<'_>) -> VerifiedPage {
    let records: Vec<_> = verified
        .records
        .into_iter()
        .map(|record| VerifiedRecord {
            cursor: Cursor {
                sequence: record.sequence(),
                record_id: record.id(),
            },
            previous_id: record.previous_id(),
            fingerprint: record.fingerprint(),
            signed: Arc::from(record.bytes()),
        })
        .collect();
    let signed_bytes = EMPTY_PAGE_BYTES
        + records
            .iter()
            .map(|record: &VerifiedRecord| 4 + record.signed.len())
            .sum::<usize>();
    VerifiedPage {
        head: verified.head.into(),
        after: verified.after.into(),
        records,
        signed_bytes,
    }
}

fn position(cursor: Cursor) -> Position {
    Position {
        sequence: cursor.sequence,
        id: cursor.record_id,
    }
}

pub(crate) struct CheckedPull<'a> {
    pub(super) request: Pull,
    pub(super) bytes: &'a [u8],
    pub(super) page: Result<VerifiedPage, Error>,
    pub(super) announcement: (&'a [u8; EMPTY_PAGE_BYTES], VerifiedPage),
}

impl<'a> CheckedPull<'a> {
    pub(crate) fn through(&self) -> Option<Cursor> {
        let page = self.page.as_ref().ok()?;
        Some(
            page.records
                .last()
                .map_or(page.after, |record| record.cursor),
        )
    }

    pub(crate) fn verify(
        verifier: &Verifier,
        request: Pull,
        bytes: &'a [u8],
        announcement: &'a [u8; EMPTY_PAGE_BYTES],
    ) -> Result<Self, Error> {
        let Pull::Page { head, after, limit } = request else {
            return Err(Error::Sequence);
        };
        let announced = page(verifier, announcement)?;
        if announced.head != head || announced.after != head || !announced.records.is_empty() {
            return Err(Error::Sequence);
        }
        Ok(Self {
            request,
            bytes,
            page: verifier
                .verify_requested_page(bytes, position(head), position(after), limit)
                .map(convert_page),
            announcement: (announcement, announced),
        })
    }
}

pub(crate) fn evidence(verifier: &Verifier, bytes: &[u8]) -> Result<(u64, [Id; 2]), Error> {
    let [first, second] = verifier.verify_evidence(bytes)?;
    Ok((
        first.sequence(),
        [first.fingerprint(), second.fingerprint()],
    ))
}

pub(crate) fn from_overlap(verifier: &Verifier, conflict: &Equivocation) -> Option<Vec<u8>> {
    let first = verifier.verify_record(&conflict.first).ok()?;
    let second = verifier.verify_record(&conflict.second).ok()?;
    siworld_directory_wire::equivocation(&first, &second)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use siworld_recipient_directory::Chain;

    fn vector() -> (Verifier, serde_json::Value) {
        let vector: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../directory-wire/tests/fixtures/version-3.json"
        )))
        .unwrap();
        let chain = Chain::parse(
            vector["network"].as_str().unwrap(),
            vector["genesis"].as_str().unwrap(),
        )
        .unwrap();
        let anchor = crate::eng2_operations::public_bytes(&vector["anchor"], 32).unwrap();
        let verifier = Verifier::new(chain, anchor.try_into().unwrap()).unwrap();
        (verifier, vector)
    }

    #[test]
    fn sealed_v3_vector_preserves_record_and_evidence_bytes() {
        let (verifier, vector) = vector();
        let bytes =
            |key: &str, width| crate::eng2_operations::public_bytes(&vector[key], width).unwrap();
        let mut original = bytes("page", 2_644);
        let verified = page(&verifier, &original).unwrap();
        let record = &verified.records[0];
        assert_eq!(verified.after, Position::EMPTY.into());
        assert_eq!(record.cursor, verified.head);
        assert_eq!(record.cursor.record_id.as_slice(), bytes("record_id", 32));
        assert_eq!(
            record.signed.as_ref(),
            bytes("record", super::super::RECORD_BYTES)
        );
        assert_eq!(record.fingerprint.as_slice(), bytes("fingerprint", 32));

        let proof = bytes("evidence", super::super::EVIDENCE_BYTES);
        let (sequence, fingerprints) = evidence(&verifier, &proof).unwrap();
        assert_eq!(sequence, record.cursor.sequence);
        let [first, second] = verifier.verify_evidence(&proof).unwrap();
        let conflict = Equivocation {
            first: Arc::from(first.bytes()),
            second: Arc::from(second.bytes()),
            sequence,
            fingerprints,
        };
        assert_eq!(from_overlap(&verifier, &conflict), Some(proof));

        *original.last_mut().unwrap() ^= 1;
        assert!(matches!(
            page(&verifier, &original),
            Err(Error::ServerSignature)
        ));
    }

    #[test]
    fn signed_page_and_quarantine_survive_replica_reopen() {
        use super::super::{EMPTY_PAGE_BYTES, Pull, lookup::Reply, replica::Replica};

        let (verifier, vector) = vector();
        let bytes =
            |key: &str, width| crate::eng2_operations::public_bytes(&vector[key], width).unwrap();
        let original = bytes("page", super::super::PAGE_BYTES);
        let head = verifier.verify_page(&original).unwrap().head;
        // Public, deterministic vector key. Never used by a live directory.
        let key = SigningKey::from_bytes(&[31; 32]);
        let announcement: [u8; EMPTY_PAGE_BYTES] = verifier
            .sign_page(&key, head, head, &[])
            .unwrap()
            .try_into()
            .unwrap();
        let path =
            std::env::temp_dir().join(format!("directory-v3-verifier-test-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        struct Scratch(std::path::PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let scratch = Scratch(path);
        let path = scratch.0.join("directory.redb");
        let binding = [8; 32];
        let mut replica = Replica::open_signed(&path, binding, &verifier).unwrap();
        assert_eq!(
            replica.begin_cold_signed(&announcement, &verifier),
            Ok(head.into())
        );
        let pull = Pull::Page {
            head: head.into(),
            after: Position::EMPTY.into(),
            limit: 128,
        };
        let mut forged = original.clone();
        *forged.last_mut().unwrap() ^= 1;
        assert!(
            replica
                .apply_signed(
                    CheckedPull::verify(&verifier, pull, &forged, &announcement).unwrap(),
                    Some([1; 32]),
                    &verifier
                )
                .is_err()
        );
        assert_eq!(replica.cursor(), Position::EMPTY.into());
        replica
            .apply_signed(
                CheckedPull::verify(&verifier, pull, &original, &announcement).unwrap(),
                Some([1; 32]),
                &verifier,
            )
            .unwrap();
        let fingerprint = bytes("fingerprint", 32).try_into().unwrap();
        assert_eq!(replica.lookup(&fingerprint), Ok(Reply::Syncing));
        drop(replica);

        let mut replica = Replica::open_signed(&path, binding, &verifier).unwrap();
        replica.publish_cold().unwrap();
        for peer in [[1; 32], [1; 32], [2; 32]] {
            replica
                .apply_signed(
                    CheckedPull::verify(&verifier, pull, &original, &announcement).unwrap(),
                    Some(peer),
                    &verifier,
                )
                .unwrap();
        }
        assert!(matches!(
            replica.lookup(&fingerprint),
            Ok(Reply::Found {
                distinct_peers: 2,
                ..
            })
        ));
        let proof = bytes("evidence", super::super::EVIDENCE_BYTES);
        assert_eq!(replica.accept_signed_evidence(&proof, &verifier), Ok(true));
        assert_eq!(replica.accept_signed_evidence(&proof, &verifier), Ok(false));
        drop(replica);

        let replica = Replica::open_signed(&path, binding, &verifier).unwrap();
        assert_eq!(replica.lookup(&fingerprint), Ok(Reply::Quarantined));
    }
}
