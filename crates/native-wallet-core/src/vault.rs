//! The native SWNVLT01 format, including header authentication and exact KDF.
use argon2::{Algorithm, Argon2, Block, Params, Version};
use bip39::{Language, Mnemonic};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Key, Tag, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

pub const VAULT_LEN: usize = 132;
const HEADER: usize = 48;
const AAD: &[u8] =
    b"siworld native wallet entropy vault v1:argon2id-v19:m65536:t3:p1:xchacha20poly1305";

/// Recovery material stays in a dedicated worker. No formatting or serde traits.
pub struct Material {
    pub network: [u8; 32],
    pub account: u32,
    pub entropy: Zeroizing<[u8; 32]>,
}
impl Material {
    /// Another account of the same recovery phrase.
    pub fn with_account(&self, account: u32) -> Self {
        Self {
            network: self.network,
            account,
            entropy: self.entropy.clone(),
        }
    }
    pub fn generate(network: [u8; 32], account: u32) -> Result<Self, String> {
        valid_network(network)?;
        let mut entropy = Zeroizing::new([0; 32]);
        getrandom::fill(entropy.as_mut())
            .map_err(|_| "Secure browser randomness is unavailable.")?;
        Ok(Self {
            network,
            account,
            entropy,
        })
    }
    pub fn restore(
        network: [u8; 32],
        account: u32,
        words: Zeroizing<String>,
    ) -> Result<Self, String> {
        valid_network(network)?;
        if words.len() > 256
            || words.split(' ').count() != 24
            || words.bytes().any(|b| !b.is_ascii_lowercase() && b != b' ')
        {
            return Err(
                "Enter exactly 24 lowercase English recovery words separated by single spaces."
                    .into(),
            );
        }
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, &words)
            .map_err(|_| "Invalid recovery words or checksum.")?;
        let bytes = Zeroizing::new(mnemonic.to_entropy());
        let entropy = Zeroizing::new(
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| "V1 recovery requires 256 bits of entropy.")?,
        );
        Ok(Self {
            network,
            account,
            entropy,
        })
    }
    pub fn words(&self) -> Zeroizing<String> {
        Zeroizing::new(
            Mnemonic::from_entropy_in(Language::English, self.entropy.as_ref())
                .expect("256-bit entropy")
                .to_string(),
        )
    }
    pub fn seal(&self, password: &str) -> Result<Vec<u8>, String> {
        validate_new_password(password)?;
        let mut out = vec![0u8; VAULT_LEN];
        out[..8].copy_from_slice(b"SWNVLT01");
        getrandom::fill(&mut out[8..HEADER])
            .map_err(|_| "Secure browser randomness is unavailable.")?;
        let key = derive(password, &out[8..24])?;
        let cipher = XChaCha20Poly1305::new(<&Key>::try_from(key.as_ref()).expect("key width"));
        let mut data = Zeroizing::new([0u8; 68]);
        data[..32].copy_from_slice(&self.network);
        data[32..36].copy_from_slice(&self.account.to_le_bytes());
        data[36..].copy_from_slice(self.entropy.as_ref());
        let tag = cipher
            .encrypt_inout_detached(
                <&XNonce>::try_from(&out[24..HEADER]).expect("nonce width"),
                &aad(&out[..HEADER]),
                data.as_mut_slice().into(),
            )
            .map_err(|_| "Wallet encryption failed.")?;
        out[HEADER..HEADER + 68].copy_from_slice(data.as_ref());
        out[HEADER + 68..].copy_from_slice(tag.as_ref());
        Ok(out)
    }
    pub fn open(bytes: &[u8], password: &str, expected: [u8; 32]) -> Result<Self, String> {
        valid_network(expected)?;
        if bytes.len() != VAULT_LEN || &bytes[..8] != b"SWNVLT01" {
            return Err("Invalid native V1 encrypted wallet file.".into());
        }
        let key = derive(password, &bytes[8..24])?;
        let cipher = XChaCha20Poly1305::new(<&Key>::try_from(key.as_ref()).expect("key width"));
        let mut data = Zeroizing::new([0u8; 68]);
        data.copy_from_slice(&bytes[HEADER..HEADER + 68]);
        cipher
            .decrypt_inout_detached(
                <&XNonce>::try_from(&bytes[24..HEADER]).expect("nonce width"),
                &aad(&bytes[..HEADER]),
                data.as_mut_slice().into(),
                <&Tag>::try_from(&bytes[HEADER + 68..]).expect("tag width"),
            )
            .map_err(|_| "Incorrect device password or damaged wallet file.")?;
        let network = data[..32].try_into().expect("network width");
        if network != expected {
            return Err("Encrypted wallet belongs to a different network.".into());
        }
        Ok(Self {
            network,
            account: u32::from_le_bytes(data[32..36].try_into().expect("account width")),
            entropy: Zeroizing::new(data[36..].try_into().expect("entropy width")),
        })
    }
}
/// Applies only when sealing new device backups. Existing files remain readable.
pub fn validate_new_password(password: &str) -> Result<(), String> {
    validate_password_basics(password)?;
    #[cfg(feature = "desktop-password-strength")]
    if !meets_guess_floor(password) {
        return Err(WEAK_GUESS_HINT.into());
    }
    Ok(())
}

#[cfg(feature = "desktop-password-strength")]
pub const WEAK_GUESS_HINT: &str = "Too easy to guess. Try a longer phrase or generate six words.";

#[cfg(feature = "desktop-password-strength")]
pub fn meets_guess_floor(password: &str) -> bool {
    zxcvbn::zxcvbn(password, &["sivault", "siworld"]).guesses() >= 1_000_000
}

pub fn validate_password_basics(password: &str) -> Result<(), String> {
    if password.len() > 1024 || password.chars().count() < 8 {
        return Err("Use at least 8 characters and at most 1024 UTF-8 bytes.".into());
    }
    let lower = Zeroizing::new(password.trim().to_ascii_lowercase());
    let candidate = lower.trim_matches(|c: char| !c.is_alphanumeric());
    let characters = Zeroizing::new(candidate.chars().map(u32::from).collect::<Vec<_>>());
    let repeated = characters.len() < 8
        || (1..=4).any(|period| {
            characters
                .iter()
                .enumerate()
                .all(|(i, value)| *value == characters[i % period])
        });
    let letters = Zeroizing::new(
        lower
            .bytes()
            .filter(u8::is_ascii_alphabetic)
            .map(char::from)
            .collect::<String>(),
    );
    let common = [
        "password",
        "passwords",
        "passwrd",
        "passw0rd",
        "qwerty",
        "qwertyuiop",
        "letmein",
        "welcome",
        "iloveyou",
        "admin",
        "administrator",
        "changeme",
        "default",
        "siworld",
        "blockchain",
        "testnet",
        "abcdefgh",
        "abcd",
        "abc",
        "psswrd",
        "pssword",
        "qazwsx",
        "asdfgh",
        "monkey",
        "dragon",
        "football",
        "baseball",
        "sunshine",
        "princess",
        "trustnoone",
    ];
    let sequential = [
        "01234567890123456789",
        "98765432109876543210",
        "abcdefghijklmnopqrstuvwxyz",
        "zyxwvutsrqponmlkjihgfedcba",
        "qwertyuiopasdfghjklzxcvbnm",
    ]
    .iter()
    .any(|sequence| sequence.contains(candidate));
    if repeated || sequential || common.contains(&letters.as_str()) {
        return Err(
            "This password is too common or repetitive. Choose a unique passphrase.".into(),
        );
    }
    Ok(())
}

#[cfg(all(test, feature = "desktop-password-strength"))]
#[test]
fn desktop_guess_floor_examples() {
    for (input, guesses, accepted) in [
        ("lanterns", 10_009, false),
        ("lanterns1", 210_160, false),
        ("correct horse", 152_743_240, true),
        ("rain over distant hills", 7_249_544_506_480_000_000, true),
        ("siege volcano universe flame fire color", u64::MAX, true),
        ("password123", 596, false),
        ("password2026", 15_000, false),
        ("qwertyuiop", 23, false),
        ("1qaz2wsx", 29, false),
        ("sivault123", 15_000, false),
    ] {
        assert_eq!(
            zxcvbn::zxcvbn(input, &["sivault", "siworld"]).guesses(),
            guesses
        );
        assert_eq!(validate_new_password(input).is_ok(), accepted);
    }
}
pub fn challenge() -> Result<[usize; 3], String> {
    let mut out = [0; 3];
    for i in 0..3 {
        loop {
            let mut b = [0];
            getrandom::fill(&mut b).map_err(|_| "Secure browser randomness is unavailable.")?;
            if b[0] < 240 {
                let n = usize::from(b[0] % 24) + 1;
                if !out[..i].contains(&n) {
                    out[i] = n;
                    break;
                }
            }
        }
    }
    Ok(out)
}
fn valid_network(network: [u8; 32]) -> Result<(), String> {
    if network == [0; 32] {
        Err("A nonzero native network ID is required.".into())
    } else {
        Ok(())
    }
}
pub(crate) fn derive(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
    if password.is_empty() || password.len() > 1024 {
        return Err("Device password must contain 1 to 1024 UTF-8 bytes.".into());
    }
    let params = Params::new(65_536, 3, 1, Some(32)).map_err(|_| "Invalid native KDF profile.")?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    let mut memory = Zeroizing::new(vec![Block::default(); 65_536]);
    argon
        .hash_password_into_with_memory(password.as_bytes(), salt, key.as_mut(), &mut memory)
        .map_err(|_| "Device password derivation failed.")?;
    Ok(key)
}
fn aad(header: &[u8]) -> Vec<u8> {
    let mut bytes = AAD.to_vec();
    bytes.extend(header);
    bytes
}
