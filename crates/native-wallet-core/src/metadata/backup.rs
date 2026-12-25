//! Authenticated portable backup for native custody and private metadata.
//! Opening returns staged material only; no local custody or anchor is modified.

use chacha20poly1305::{
    Tag, XChaCha20Poly1305, XNonce,
    aead::{AeadInOut, KeyInit},
};
use zeroize::Zeroizing;

use super::{Book, Head, MAX_PLAINTEXT, Scope, address};
use crate::{
    identity::Identity,
    recipient::{Descriptor, Network, ShortAddress},
    vault::{Material, derive, validate_new_password},
};

const MAGIC: &[u8; 8] = b"SWBACK01";
const HEADER: usize = 48;
const TAG: usize = 16;
const FIXED: usize = 32 + 32 + 1 + 4 + 32 + 32 + 32 + 32;
pub const MAX_WIRE: usize = HEADER + FIXED + super::HEADER + MAX_PLAINTEXT + 2 * TAG;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Password,
    Format,
    Integrity,
    Identity,
    Metadata,
}

pub struct Staged {
    pub material: Material,
    pub book: Book,
    pub full_address: String,
    pub short_address: ShortAddress,
}

fn receiving(
    material: &Material,
    genesis: [u8; 32],
    network: Network,
) -> Result<(String, ShortAddress), Error> {
    let identity = Identity::derive(&material.entropy, material.network, material.account)
        .map_err(|_| Error::Identity)?;
    let full = address::full(material.network, identity.address()).map_err(|_| Error::Identity)?;
    let short = Descriptor::new_v2(network, genesis, identity.address())
        .map_err(|_| Error::Identity)?
        .short_address();
    Ok((full, short))
}

pub fn seal(
    scope: &Scope<'_>,
    book: &Book,
    password: &str,
    device_password: &str,
) -> Result<Vec<u8>, Error> {
    validate_new_password(password).map_err(|_| Error::Password)?;
    if password == device_password {
        return Err(Error::Password);
    }
    let (full, short) = receiving(scope.material, scope.genesis, scope.recipient_network)?;
    // Portable V1 restore scans one account/address only.
    let binding = Scope {
        receiving: &[short],
        ..*scope
    };
    let (head, record) = binding.seal(book, None).map_err(|_| Error::Metadata)?;
    let mut payload = Zeroizing::new(Vec::with_capacity(FIXED + record.len()));
    payload.extend(scope.material.network);
    payload.extend(scope.genesis);
    payload.push(scope.recipient_network as u8);
    payload.extend(scope.material.account.to_be_bytes());
    payload.extend_from_slice(scope.material.entropy.as_ref());
    payload.extend_from_slice(blake3::hash(full.as_bytes()).as_bytes());
    payload.extend(short.id);
    payload.extend(head.digest);
    payload.extend(record);
    let mut file = vec![0_u8; HEADER];
    file[..8].copy_from_slice(MAGIC);
    getrandom::fill(&mut file[8..]).map_err(|_| Error::Integrity)?;
    let key = derive(password, &file[8..24]).map_err(|_| Error::Password)?;
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let tag = cipher
        .encrypt_inout_detached(
            <&XNonce>::try_from(&file[24..HEADER]).expect("nonce width"),
            &file,
            payload.as_mut_slice().into(),
        )
        .map_err(|_| Error::Integrity)?;
    file.extend_from_slice(&payload);
    file.extend_from_slice(&tag);
    Ok(file)
}

pub fn open(
    file: &[u8],
    password: &str,
    network: [u8; 32],
    genesis: [u8; 32],
    recipient_network: Network,
) -> Result<Staged, Error> {
    if !(HEADER + FIXED + super::HEADER + 2 * TAG..=MAX_WIRE).contains(&file.len())
        || &file[..8] != MAGIC
    {
        return Err(Error::Format);
    }
    let end = file.len() - TAG;
    let key = derive(password, &file[8..24]).map_err(|_| Error::Password)?;
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let mut payload = Zeroizing::new(file[HEADER..end].to_vec());
    cipher
        .decrypt_inout_detached(
            <&XNonce>::try_from(&file[24..HEADER]).expect("nonce width"),
            &file[..HEADER],
            payload.as_mut_slice().into(),
            <&Tag>::try_from(&file[end..]).expect("tag width"),
        )
        .map_err(|_| Error::Integrity)?;
    if payload[..32] != network
        || payload[32..64] != genesis
        || payload[64] != recipient_network as u8
    {
        return Err(Error::Identity);
    }
    let material = Material {
        network,
        account: u32::from_be_bytes(payload[65..69].try_into().unwrap()),
        entropy: Zeroizing::new(payload[69..101].try_into().unwrap()),
    };
    let (full_address, short_address) = receiving(&material, genesis, recipient_network)?;
    if payload[101..133] != *blake3::hash(full_address.as_bytes()).as_bytes()
        || payload[133..165] != short_address.id
    {
        return Err(Error::Identity);
    }
    let book = Scope {
        material: &material,
        genesis,
        recipient_network,
        receiving: &[short_address],
    }
    .open(
        &payload[FIXED..],
        Head {
            generation: 1,
            digest: payload[165..FIXED].try_into().unwrap(),
        },
    )
    .map_err(|_| Error::Metadata)?;
    Ok(Staged {
        material,
        book,
        full_address,
        short_address,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata::Annotation;

    #[test]
    fn round_trip_and_reject_invalid_file() {
        let material = Material {
            network: [3; 32],
            account: 0,
            entropy: [5; 32].into(),
        };
        let genesis = [4; 32];
        let network = Network::Testnet;
        let (full, short) = receiving(&material, genesis, network).unwrap();
        let scope = Scope {
            material: &material,
            genesis,
            recipient_network: network,
            receiving: &[short],
        };
        let mut book = Book::default();
        let id = "01".repeat(32);
        book.annotations.insert(
            id.clone(),
            Annotation {
                label: "local label".into(),
                note: "local note".into(),
            },
        );
        let password = "Sample independent passphrase";
        assert!(matches!(
            seal(&scope, &book, password, password),
            Err(Error::Password)
        ));
        let mut file = seal(&scope, &book, password, "Sample device passphrase").unwrap();
        let open = |bytes: &[u8], password: &str| {
            open(bytes, password, scope.material.network, genesis, network)
        };
        let restored = open(&file, password).unwrap();
        assert_eq!(restored.full_address, full);
        assert_eq!(restored.short_address, short);
        assert_eq!(
            restored.material.entropy.as_ref(),
            material.entropy.as_ref()
        );
        assert_eq!(restored.book.annotations[&id].note, "local note");
        assert!(matches!(
            open(&file, "Incorrect backup password"),
            Err(Error::Integrity)
        ));
        assert!(open(&file[..HEADER], password).is_err());
        file[24] ^= 1;
        assert!(matches!(open(&file, password), Err(Error::Integrity)));
    }
}
