//! Encrypted local contact and annotation records. The desktop must keep
//! the committed head in a separate, machine-local rollback anchor.

use std::{collections::BTreeMap, io};

use chacha20poly1305::{
    Tag, XChaCha20Poly1305, XNonce,
    aead::{AeadInOut, KeyInit},
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    address, hex_array,
    recipient::{Descriptor, Network, ShortAddress},
    vault::Material,
};

const MAGIC: &[u8; 8] = b"SWMETA01";
const HEADER: usize = 8 + 8 + 24;
const TAG: usize = 16;
const MAX_PLAINTEXT: usize = 256 * 1024;
const MAX_ENTRIES: usize = 512;

pub mod backup;
pub mod storage;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    Limit,
    Integrity,
    Random,
}

/// The caller obtains this head from its independent rollback anchor, never
/// from the file being decrypted. A new head is committed only after fsync.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Head {
    pub generation: u64,
    pub digest: [u8; 32],
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Book {
    pub contacts: BTreeMap<String, Contact>,
    pub receiving: BTreeMap<String, String>,
    pub annotations: BTreeMap<String, Annotation>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub requests: BTreeMap<String, PaymentRequest>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentRequest {
    pub receiving: String,
    pub amount_atoms: Option<u64>,
    pub label: String,
    pub message: String,
}

impl Drop for PaymentRequest {
    fn drop(&mut self) {
        self.receiving.zeroize();
        self.amount_atoms.zeroize();
        self.label.zeroize();
        self.message.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contact {
    pub name: String,
    pub recipient: String,
}

impl Drop for Contact {
    fn drop(&mut self) {
        self.name.zeroize();
        self.recipient.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Annotation {
    pub label: String,
    pub note: String,
}

impl Drop for Annotation {
    fn drop(&mut self) {
        self.label.zeroize();
        self.note.zeroize();
    }
}

impl Drop for Book {
    fn drop(&mut self) {
        for (mut id, _) in std::mem::take(&mut self.contacts) {
            id.zeroize();
        }
        for (mut address, mut label) in std::mem::take(&mut self.receiving) {
            address.zeroize();
            label.zeroize();
        }
        for (mut id, _) in std::mem::take(&mut self.annotations) {
            id.zeroize();
        }
        for (mut id, _) in std::mem::take(&mut self.requests) {
            id.zeroize();
        }
    }
}

pub struct Scope<'a> {
    pub material: &'a Material,
    pub genesis: [u8; 32],
    pub recipient_network: Network,
    /// Only addresses covered by the wallet's verified receive/scan path.
    pub receiving: &'a [ShortAddress],
}

struct Plaintext(Zeroizing<Vec<u8>>);

impl io::Write for Plaintext {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_PLAINTEXT - self.0.len() {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Scope<'_> {
    fn validate(&self, book: &Book) -> Result<(), Error> {
        if self.genesis == [0; 32] || self.material.network == [0; 32] {
            return Err(Error::Invalid);
        }
        for len in [
            book.contacts.len(),
            book.receiving.len(),
            book.annotations.len(),
            book.requests.len(),
        ] {
            if len > MAX_ENTRIES {
                return Err(Error::Limit);
            }
        }
        for (id, contact) in &book.contacts {
            if hex_array::<16>(id).is_err()
                || contact.name.trim().is_empty()
                || !text(&contact.name, 128, false)
                || !self.recipient(&contact.recipient)
            {
                return Err(Error::Invalid);
            }
        }
        for (address, label) in &book.receiving {
            if !text(label, 128, false) || !self.owns_receiving(address) {
                return Err(Error::Invalid);
            }
        }
        for (id, annotation) in &book.annotations {
            if hex_array::<32>(id).is_err()
                || !text(&annotation.label, 128, false)
                || !text(&annotation.note, 1024, true)
            {
                return Err(Error::Invalid);
            }
        }
        for (id, request) in &book.requests {
            if hex_array::<16>(id).is_err()
                || !self.owns_receiving(&request.receiving)
                || request.amount_atoms == Some(0)
                || !text(&request.label, 128, false)
                || !text(&request.message, 1024, true)
            {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }

    fn owns_receiving(&self, value: &str) -> bool {
        ShortAddress::parse(value).is_ok_and(|short| {
            short.network == self.recipient_network
                && short.encode() == value
                && self.receiving.contains(&short)
        })
    }

    fn recipient(&self, value: &str) -> bool {
        if let Ok(short) = ShortAddress::parse(value) {
            return short.network == self.recipient_network && short.encode() == value;
        }
        address::resolve(value, self.material.network, None)
            .and_then(|recipient| {
                Descriptor::new_v2(self.recipient_network, self.genesis, &recipient)
                    .map_err(str::to_owned)
            })
            .is_ok()
    }

    fn binding(&self) -> Vec<u8> {
        let mut binding = Vec::with_capacity(69);
        binding.extend(self.material.network);
        binding.extend(self.genesis);
        binding.extend(self.material.account.to_be_bytes());
        binding.push(self.recipient_network as u8);
        binding
    }

    fn key(&self, binding: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut hasher = Zeroizing::new(blake3::Hasher::new_derive_key(
            "siworld wallet private metadata key v1",
        ));
        hasher.update(binding);
        hasher.update(self.material.entropy.as_ref());
        let mut key = Zeroizing::new([0; 32]);
        hasher.finalize_xof().fill(key.as_mut());
        key
    }

    pub fn seal(&self, book: &Book, previous: Option<Head>) -> Result<(Head, Vec<u8>), Error> {
        self.validate(book)?;
        if previous.is_some_and(|head| head.generation == 0) {
            return Err(Error::Invalid);
        }
        let generation = previous
            .map_or(Some(1), |head| head.generation.checked_add(1))
            .ok_or(Error::Limit)?;
        let mut buffer = Plaintext(Zeroizing::new(Vec::with_capacity(MAX_PLAINTEXT)));
        serde_json::to_writer(&mut buffer, book).map_err(|error| {
            if error.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
                Error::Limit
            } else {
                Error::Invalid
            }
        })?;
        let mut plain = buffer.0;
        let mut nonce = [0; 24];
        getrandom::fill(&mut nonce).map_err(|_| Error::Random)?;
        let mut bytes = Vec::with_capacity(HEADER + plain.len() + TAG);
        bytes.extend(MAGIC);
        bytes.extend(generation.to_be_bytes());
        bytes.extend(nonce);
        let mut ad = self.binding();
        let key = self.key(&ad);
        ad.extend(&bytes);
        let cipher = XChaCha20Poly1305::new((&*key).into());
        let tag = cipher
            .encrypt_inout_detached(
                <&XNonce>::try_from(nonce.as_slice()).expect("nonce width"),
                &ad,
                plain.as_mut_slice().into(),
            )
            .map_err(|_| Error::Integrity)?;
        bytes.extend_from_slice(&plain);
        bytes.extend_from_slice(&tag);
        Ok((
            Head {
                generation,
                digest: *blake3::hash(&bytes).as_bytes(),
            },
            bytes,
        ))
    }

    pub fn open(&self, bytes: &[u8], committed: Head) -> Result<Book, Error> {
        if !(HEADER + TAG..=HEADER + MAX_PLAINTEXT + TAG).contains(&bytes.len())
            || committed.generation == 0
            || &bytes[..8] != MAGIC
            || bytes[8..16] != committed.generation.to_be_bytes()
            || blake3::hash(bytes).as_bytes() != &committed.digest
        {
            return Err(Error::Integrity);
        }
        let mut ad = self.binding();
        let key = self.key(&ad);
        ad.extend(&bytes[..HEADER]);
        let cipher = XChaCha20Poly1305::new((&*key).into());
        let (ciphertext, tag) = bytes[HEADER..].split_at(bytes.len() - HEADER - TAG);
        let mut plain = Zeroizing::new(ciphertext.to_vec());
        cipher
            .decrypt_inout_detached(
                <&XNonce>::try_from(&bytes[16..HEADER]).expect("nonce width"),
                &ad,
                plain.as_mut_slice().into(),
                <&Tag>::try_from(tag).expect("tag width"),
            )
            .map_err(|_| Error::Integrity)?;
        let book = serde_json::from_slice(&plain).map_err(|_| Error::Invalid)?;
        self.validate(&book)?;
        Ok(book)
    }
}

fn text(value: &str, bytes: usize, multiline: bool) -> bool {
    value.len() <= bytes
        && value
            .chars()
            .all(|ch| !ch.is_control() || multiline && ch == '\n')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    fn fixture(seed: u8, network: u8) -> Material {
        Material {
            network: [network; 32],
            account: 0,
            entropy: [seed; 32].into(),
        }
    }

    #[test]
    fn encrypted_book_rejects_old_or_uncommitted_versions_and_other_wallets() {
        let material = fixture(1, 2);
        let scope = Scope {
            material: &material,
            genesis: [3; 32],
            recipient_network: Network::Testnet,
            receiving: &[],
        };
        let mut book = Book::default();
        let (initial, old) = scope.seal(&book, None).unwrap();
        book.annotations.insert(
            "aa".repeat(32),
            Annotation {
                label: "private label".into(),
                note: "offline annotation".into(),
            },
        );
        let (head, updated) = scope.seal(&book, Some(initial)).unwrap();
        assert_eq!(head.generation, 2);
        let label = b"private label";
        assert!(!updated.windows(label.len()).any(|window| window == label));
        assert_eq!(scope.open(&updated, head).unwrap().annotations.len(), 1);
        assert!(matches!(scope.open(&old, head), Err(Error::Integrity)));
        assert!(matches!(
            scope.open(&updated, initial),
            Err(Error::Integrity)
        ));
        let (_, uncommitted) = scope.seal(&book, Some(initial)).unwrap();
        assert!(matches!(
            scope.open(&uncommitted, head),
            Err(Error::Integrity)
        ));
        let mut damaged = updated.clone();
        damaged[HEADER] ^= 1;
        let digest = *blake3::hash(&damaged).as_bytes();
        assert!(matches!(
            scope.open(&damaged, Head { digest, ..head }),
            Err(Error::Integrity)
        ));
        for other in [
            Scope {
                genesis: [4; 32],
                ..scope
            },
            Scope {
                material: &fixture(5, 2),
                ..scope
            },
            Scope {
                material: &fixture(1, 7),
                ..scope
            },
        ] {
            assert!(matches!(other.open(&updated, head), Err(Error::Integrity)));
        }
    }

    #[test]
    fn payment_requests_are_sealed_and_can_only_use_owned_addresses() {
        let material = fixture(1, 2);
        let identity = Identity::derive(&material.entropy, material.network, 0).unwrap();
        let short = Descriptor::new_v2(Network::Testnet, [3; 32], identity.address())
            .unwrap()
            .short_address();
        let scope = Scope {
            material: &material,
            genesis: [3; 32],
            recipient_network: Network::Testnet,
            receiving: &[short],
        };
        let id = "ab".repeat(16);
        let mut book = Book::default();
        book.requests.insert(
            id.clone(),
            PaymentRequest {
                receiving: short.encode(),
                amount_atoms: Some(u64::MAX),
                label: "Private invoice".into(),
                message: "Not published".into(),
            },
        );
        let (head, bytes) = scope.seal(&book, None).unwrap();
        assert!(!bytes.windows(13).any(|window| window == b"Not published"));
        let restored = scope.open(&bytes, head).unwrap();
        assert_eq!(restored.requests[&id].amount_atoms, Some(u64::MAX));
        assert_eq!(restored.requests[&id].message, "Not published");
        book.requests.get_mut(&id).unwrap().amount_atoms = Some(0);
        assert!(matches!(scope.seal(&book, None), Err(Error::Invalid)));
        book.requests.get_mut(&id).unwrap().amount_atoms = None;
        assert!(matches!(
            Scope {
                receiving: &[],
                ..scope
            }
            .seal(&book, None),
            Err(Error::Invalid)
        ));
    }

    #[test]
    fn checks_addresses_and_limits_before_sealing() {
        let material = fixture(1, 2);
        let identity = Identity::derive(&material.entropy, material.network, 0).unwrap();
        let short = Descriptor::new_v2(Network::Testnet, [3; 32], identity.address())
            .unwrap()
            .short_address();
        let scope = Scope {
            material: &material,
            genesis: [3; 32],
            recipient_network: Network::Testnet,
            receiving: &[short],
        };
        let id = "bb".repeat(16);
        let mut book = Book::default();
        book.receiving.insert(short.encode(), "Treasury".into());
        book.contacts.insert(
            id.clone(),
            Contact {
                name: "Audit".into(),
                recipient: address::full(material.network, identity.address()).unwrap(),
            },
        );
        assert!(scope.seal(&book, None).is_ok());
        book.contacts.get_mut(&id).unwrap().recipient = short.encode();
        assert!(scope.seal(&book, None).is_ok());
        book.contacts.get_mut(&id).unwrap().recipient = ShortAddress {
            network: Network::Mainnet,
            ..short
        }
        .encode();
        assert!(matches!(scope.seal(&book, None), Err(Error::Invalid)));
        book.contacts.clear();
        let unknown = ShortAddress {
            id: [8; 32],
            ..short
        };
        book.receiving.insert(unknown.encode(), "Unknown".into());
        assert!(matches!(scope.seal(&book, None), Err(Error::Invalid)));
        book.receiving.clear();
        for i in 0..257_u32 {
            book.annotations.insert(
                format!("{i:064x}"),
                Annotation {
                    label: String::new(),
                    note: "a".repeat(1024),
                },
            );
        }
        assert!(matches!(scope.seal(&book, None), Err(Error::Limit)));
    }
}
