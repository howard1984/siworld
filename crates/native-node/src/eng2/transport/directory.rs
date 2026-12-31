//! Framing for the opt-in directory exchange on authenticated ENG2 sessions.
//!
//! Directory frames must only be sent after the reserved-height probe succeeds.
//! Decoding a frame does not authenticate its signed objects.

pub mod assembly;
pub mod budget;
#[cfg(feature = "eng2-runtime")]
pub(crate) mod channel;
pub mod index;
pub mod journal;
pub mod lookup;
pub mod replica;
#[cfg(feature = "eng2-runtime")]
pub(crate) mod verification;

pub const CAPABILITY_HEIGHT: u64 = u64::MAX - 5;
pub const PAGE_BYTES: usize = 524_288;
pub const RECORD_BYTES: usize = 2_350;
pub const EVIDENCE_BYTES: usize = 16 + 2 * RECORD_BYTES;
pub const PAGE_RECORDS: u16 = 128;
pub const CHUNK_BYTES: usize = 16_384;
pub const CAPACITY: u64 = 100_000;
pub(crate) const EMPTY_PAGE_BYTES: usize = 290;
const CAPS: [u8; 2] = [0x72, 2];

pub fn capability_query() -> [u8; 9] {
    let mut bytes = [0; 9];
    bytes[0] = 2; // GET_HEADER
    bytes[1..].copy_from_slice(&CAPABILITY_HEIGHT.to_le_bytes());
    bytes
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Capability {
    Supported,
    Legacy,
}

/// An unexpected response is not permission to send extension frames.
pub fn capability_reply(bytes: &[u8]) -> Option<Capability> {
    if bytes == CAPS {
        Some(Capability::Supported)
    } else if bytes.first() == Some(&7) && bytes[1..] == CAPABILITY_HEIGHT.to_le_bytes() {
        Some(Capability::Legacy)
    } else {
        None
    }
}

pub type Id = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor {
    pub sequence: u64,
    pub record_id: Id,
}

impl Cursor {
    pub fn is_valid(self) -> bool {
        self.sequence <= CAPACITY && (self.sequence == 0) == (self.record_id == [0; 32])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlobKind {
    Page,
    Evidence,
}

impl BlobKind {
    pub fn accepts_len(self, bytes: usize) -> bool {
        match self {
            Self::Page => (EMPTY_PAGE_BYTES..=PAGE_BYTES).contains(&bytes),
            Self::Evidence => bytes == EVIDENCE_BYTES,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pull {
    Page {
        head: Cursor,
        after: Cursor,
        limit: u16,
    },
    Evidence(Id),
}

impl Pull {
    #[cfg(feature = "eng2-runtime")]
    fn frame(self) -> Frame<'static> {
        match self {
            Self::Page { head, after, limit } => Frame::GetPage { head, after, limit },
            Self::Evidence(id) => Frame::GetEvidence(id),
        }
    }

    #[cfg(feature = "eng2-runtime")]
    fn kind(self) -> BlobKind {
        match self {
            Self::Page { .. } => BlobKind::Page,
            Self::Evidence(_) => BlobKind::Evidence,
        }
    }

    #[cfg(feature = "eng2-runtime")]
    fn from_frame(frame: Frame<'_>) -> Option<Self> {
        match frame {
            Frame::GetPage { head, after, limit } => Some(Self::Page { head, after, limit }),
            Frame::GetEvidence(id) => Some(Self::Evidence(id)),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Unavailable,
    Busy { retry_after_ms: u32 },
    HeadMismatch,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    Caps,
    Head(&'a [u8; EMPTY_PAGE_BYTES]),
    GetPage {
        head: Cursor,
        after: Cursor,
        limit: u16,
    },
    BlobStart {
        kind: BlobKind,
        total: u32,
        digest: Id,
    },
    BlobChunk {
        offset: u32,
        bytes: &'a [u8],
    },
    EvidenceAvailable(Id),
    GetEvidence(Id),
    Status(Status),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidFrame;

impl<'a> Frame<'a> {
    pub fn decode(bytes: &'a [u8]) -> Result<Self, InvalidFrame> {
        let ([kind, 2], body) = bytes.split_at_checked(2).ok_or(InvalidFrame)? else {
            return Err(InvalidFrame);
        };
        let frame = match (kind, body.len()) {
            (0x72, 0) => Self::Caps,
            (0x73, EMPTY_PAGE_BYTES) => Self::Head(body.try_into().unwrap()),
            (0x74, 82) => Self::GetPage {
                head: cursor(&body[..40]),
                after: cursor(&body[40..80]),
                limit: u16::from_le_bytes(body[80..].try_into().unwrap()),
            },
            (0x75, 37) => Self::BlobStart {
                kind: match body[0] {
                    1 => BlobKind::Page,
                    2 => BlobKind::Evidence,
                    _ => return Err(InvalidFrame),
                },
                total: u32::from_le_bytes(body[1..5].try_into().unwrap()),
                digest: body[5..].try_into().unwrap(),
            },
            (0x76, 7..=16_390) => {
                let length = u16::from_le_bytes(body[4..6].try_into().unwrap()) as usize;
                if length != body.len() - 6 {
                    return Err(InvalidFrame);
                }
                Self::BlobChunk {
                    offset: u32::from_le_bytes(body[..4].try_into().unwrap()),
                    bytes: &body[6..],
                }
            }
            (0x77, 32) => Self::EvidenceAvailable(body.try_into().unwrap()),
            (0x78, 32) => Self::GetEvidence(body.try_into().unwrap()),
            (0x79, 5) => {
                let retry = u32::from_le_bytes(body[1..].try_into().unwrap());
                Self::Status(match (body[0], retry) {
                    (1, 0) => Status::Unavailable,
                    (2, 250..=5_000) => Status::Busy {
                        retry_after_ms: retry,
                    },
                    (3, 0) => Status::HeadMismatch,
                    _ => return Err(InvalidFrame),
                })
            }
            _ => return Err(InvalidFrame),
        };
        if frame.valid() {
            Ok(frame)
        } else {
            Err(InvalidFrame)
        }
    }

    fn valid(&self) -> bool {
        match self {
            Self::GetPage { head, after, limit } => {
                head.is_valid()
                    && after.is_valid()
                    && after.sequence <= head.sequence
                    && (after.sequence != head.sequence || after == head)
                    && (1..=PAGE_RECORDS).contains(limit)
            }
            Self::BlobStart { kind, total, .. } => kind.accepts_len(*total as usize),
            Self::BlobChunk { offset, bytes } => {
                !bytes.is_empty()
                    && bytes.len() <= CHUNK_BYTES
                    && (*offset as usize)
                        .checked_add(bytes.len())
                        .is_some_and(|end| end <= PAGE_BYTES)
            }
            Self::Status(Status::Busy { retry_after_ms }) => (250..=5_000).contains(retry_after_ms),
            _ => true,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, InvalidFrame> {
        if !self.valid() {
            return Err(InvalidFrame);
        }
        let mut bytes = Vec::new();
        let kind = match self {
            Self::Caps => 0x72,
            Self::Head(_) => 0x73,
            Self::GetPage { .. } => 0x74,
            Self::BlobStart { .. } => 0x75,
            Self::BlobChunk { .. } => 0x76,
            Self::EvidenceAvailable(_) => 0x77,
            Self::GetEvidence(_) => 0x78,
            Self::Status(_) => 0x79,
        };
        bytes.extend_from_slice(&[kind, 2]);
        match self {
            Self::Caps => {}
            Self::Head(page) => bytes.extend_from_slice(*page),
            Self::GetPage { head, after, limit } => {
                put_cursor(&mut bytes, *head);
                put_cursor(&mut bytes, *after);
                bytes.extend_from_slice(&limit.to_le_bytes());
            }
            Self::BlobStart {
                kind,
                total,
                digest,
            } => {
                bytes.push(match kind {
                    BlobKind::Page => 1,
                    BlobKind::Evidence => 2,
                });
                bytes.extend_from_slice(&total.to_le_bytes());
                bytes.extend_from_slice(digest);
            }
            Self::BlobChunk {
                offset,
                bytes: chunk,
            } => {
                bytes.extend_from_slice(&offset.to_le_bytes());
                bytes.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
                bytes.extend_from_slice(chunk);
            }
            Self::EvidenceAvailable(id) | Self::GetEvidence(id) => bytes.extend_from_slice(id),
            Self::Status(status) => {
                let (reason, retry) = match status {
                    Status::Unavailable => (1, 0),
                    Status::Busy { retry_after_ms } => (2, *retry_after_ms),
                    Status::HeadMismatch => (3, 0),
                };
                bytes.push(reason);
                bytes.extend_from_slice(&retry.to_le_bytes());
            }
        }
        Ok(bytes)
    }
}

fn cursor(bytes: &[u8]) -> Cursor {
    Cursor {
        sequence: u64::from_le_bytes(bytes[..8].try_into().unwrap()),
        record_id: bytes[8..].try_into().unwrap(),
    }
}

fn put_cursor(bytes: &mut Vec<u8>, cursor: Cursor) {
    bytes.extend_from_slice(&cursor.sequence.to_le_bytes());
    bytes.extend_from_slice(&cursor.record_id);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_reply_leaves_directory_disabled() {
        let mut response = capability_query();
        response[0] = 7;
        assert_eq!(capability_reply(&response), Some(Capability::Legacy));
        assert_eq!(capability_reply(&CAPS), Some(Capability::Supported));
        response[1] ^= 1;
        assert_eq!(capability_reply(&response), None);
        assert_eq!(capability_reply(&[0x72, 3]), None);
    }

    #[test]
    fn directory_frames_round_trip_and_reject_trailing_data() {
        let head = Cursor {
            sequence: 1,
            record_id: [1; 32],
        };
        let after = Cursor {
            sequence: 0,
            record_id: [0; 32],
        };
        let page = [0; EMPTY_PAGE_BYTES];
        let frames = [
            Frame::Caps,
            Frame::Head(&page),
            Frame::GetPage {
                head,
                after,
                limit: PAGE_RECORDS,
            },
            Frame::BlobStart {
                kind: BlobKind::Page,
                total: PAGE_BYTES as u32,
                digest: [2; 32],
            },
            Frame::BlobChunk {
                offset: 2,
                bytes: b"page",
            },
            Frame::EvidenceAvailable([3; 32]),
            Frame::GetEvidence([3; 32]),
            Frame::Status(Status::Busy {
                retry_after_ms: 250,
            }),
        ];
        for frame in frames {
            let mut encoded = frame.encode().unwrap();
            assert_eq!(Frame::decode(&encoded), Ok(frame));
            encoded.push(0);
            assert_eq!(Frame::decode(&encoded), Err(InvalidFrame));
        }
    }

    #[test]
    fn directory_rejects_out_of_budget_frames() {
        let chunk = [0; CHUNK_BYTES + 1];
        assert_eq!(
            Frame::BlobChunk {
                offset: 0,
                bytes: &chunk
            }
            .encode(),
            Err(InvalidFrame)
        );
        assert_eq!(
            Frame::Status(Status::Busy {
                retry_after_ms: 5_001
            })
            .encode(),
            Err(InvalidFrame)
        );
        assert_eq!(Frame::decode(&[0x79, 2, 1, 1, 0, 0, 0]), Err(InvalidFrame));
        assert_eq!(Frame::decode(&[0x7a, 2]), Err(InvalidFrame));
    }
}
