//! Fixed-width owner-local lookup request and bounded reply.
//! Callers derive the 32-byte fingerprint with the shared address validator.

use super::{Id, RECORD_BYTES, index::MAX_CORROBORATING_PEERS};

const VERSION: u8 = 3;
pub const REQUEST_BYTES: usize = 33;
pub const MAX_REPLY_BYTES: usize = 4 + RECORD_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidMessage;

pub fn request(fingerprint: Id) -> [u8; REQUEST_BYTES] {
    let mut bytes = [VERSION; REQUEST_BYTES];
    bytes[1..].copy_from_slice(&fingerprint);
    bytes
}

pub fn decode_request(bytes: &[u8]) -> Result<Id, InvalidMessage> {
    let Some((&VERSION, fingerprint)) = bytes.split_first() else {
        return Err(InvalidMessage);
    };
    fingerprint.try_into().map_err(|_| InvalidMessage)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reply<'a> {
    Found {
        signed_record: &'a [u8],
        distinct_peers: u8,
        count_is_lower_bound: bool,
    },
    Absent,
    Syncing,
    Quarantined,
}

impl<'a> Reply<'a> {
    pub fn found(signed_record: &'a [u8], distinct_peers: usize) -> Result<Self, InvalidMessage> {
        if signed_record.len() != RECORD_BYTES || distinct_peers > MAX_CORROBORATING_PEERS {
            return Err(InvalidMessage);
        }
        Ok(Self::Found {
            signed_record,
            distinct_peers: distinct_peers as u8,
            count_is_lower_bound: distinct_peers == MAX_CORROBORATING_PEERS,
        })
    }

    pub fn decode(bytes: &'a [u8]) -> Result<Self, InvalidMessage> {
        match bytes {
            [VERSION, 0, count, bound, record @ ..] => {
                let found = Self::found(record, usize::from(*count))?;
                if *bound != u8::from(usize::from(*count) == MAX_CORROBORATING_PEERS) {
                    return Err(InvalidMessage);
                }
                Ok(found)
            }
            [VERSION, 1, 0, 0] => Ok(Self::Absent),
            [VERSION, 2, 0, 0] => Ok(Self::Syncing),
            [VERSION, 3, 0, 0] => Ok(Self::Quarantined),
            _ => Err(InvalidMessage),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, InvalidMessage> {
        match self {
            Self::Found {
                signed_record,
                distinct_peers,
                count_is_lower_bound,
            } => {
                let expected = Self::found(signed_record, usize::from(*distinct_peers))?;
                if *self != expected {
                    return Err(InvalidMessage);
                }
                let mut bytes = Vec::with_capacity(MAX_REPLY_BYTES);
                bytes.extend_from_slice(&[
                    VERSION,
                    0,
                    *distinct_peers,
                    u8::from(*count_is_lower_bound),
                ]);
                bytes.extend_from_slice(signed_record);
                Ok(bytes)
            }
            Self::Absent => Ok(vec![VERSION, 1, 0, 0]),
            Self::Syncing => Ok(vec![VERSION, 2, 0, 0]),
            Self::Quarantined => Ok(vec![VERSION, 3, 0, 0]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_is_exact_and_distinguishes_blocked_from_missing() {
        let fingerprint = [6; 32];
        let request = request(fingerprint);
        assert_eq!(decode_request(&request), Ok(fingerprint));
        assert_eq!(decode_request(&request[..32]), Err(InvalidMessage));
        assert_eq!(decode_request(&[0; REQUEST_BYTES]), Err(InvalidMessage));
        let signed = [9; RECORD_BYTES];
        for reply in [
            Reply::found(&signed, 0).unwrap(),
            Reply::found(&signed, 3).unwrap(),
            Reply::found(&signed, MAX_CORROBORATING_PEERS).unwrap(),
            Reply::Absent,
            Reply::Syncing,
            Reply::Quarantined,
        ] {
            let mut bytes = reply.encode().unwrap();
            assert_eq!(Reply::decode(&bytes), Ok(reply));
            bytes.push(0);
            assert_eq!(Reply::decode(&bytes), Err(InvalidMessage));
        }
        assert_eq!(Reply::decode(&[VERSION, 3, 1, 0]), Err(InvalidMessage));
        let mut saturated = Reply::found(&signed, MAX_CORROBORATING_PEERS)
            .unwrap()
            .encode()
            .unwrap();
        saturated[3] = 0;
        assert_eq!(Reply::decode(&saturated), Err(InvalidMessage));
    }
}
