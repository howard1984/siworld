//! Versioned ranges for a single, already selected signed bootstrap object.

use super::*;

pub(super) const GET_RANGE: u8 = 0x4c;
const RANGE: u8 = 0x4d;
const OBJECT_END: usize = QUERY_BYTES - 12;
pub(crate) const RANGE_BYTES: usize = QUERY_BYTES + 40;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RangeRequest {
    pub chunk: ChunkRequest,
    pub descriptor: Descriptor,
}

impl RangeRequest {
    fn encode(self, opcode: u8) -> Result<[u8; RANGE_BYTES], p2p::Error> {
        let query = self.chunk.encode(GET_CHUNK)?;
        if self
            .chunk
            .offset
            .checked_add(u64::from(self.chunk.maximum))
            .is_none_or(|end| end > self.descriptor.length)
            || matches!(self.chunk.object, Object::Receipt { id, .. } if id == [0; 32])
        {
            return Err(p2p::Error::InvalidProtocol);
        }
        let mut bytes = [0; RANGE_BYTES];
        bytes[..OBJECT_END].copy_from_slice(&query[..OBJECT_END]);
        bytes[0] = opcode;
        bytes[OBJECT_END..OBJECT_END + 8].copy_from_slice(&self.descriptor.length.to_le_bytes());
        bytes[OBJECT_END + 8..OBJECT_END + 40].copy_from_slice(&self.descriptor.digest);
        bytes[OBJECT_END + 40..].copy_from_slice(&query[OBJECT_END..]);
        Ok(bytes)
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != RANGE_BYTES || bytes[..2] != [GET_RANGE, 1] {
            return None;
        }
        let mut legacy = [0; QUERY_BYTES];
        legacy[..OBJECT_END].copy_from_slice(&bytes[..OBJECT_END]);
        legacy[0] = GET_CHUNK;
        legacy[OBJECT_END..].copy_from_slice(&bytes[OBJECT_END + 40..]);
        let Request::BootstrapChunk(chunk) = request(&legacy)? else {
            return None;
        };
        let query = Self {
            chunk,
            descriptor: Descriptor {
                length: number(&bytes[OBJECT_END..OBJECT_END + 8]),
                digest: digest(&bytes[OBJECT_END + 8..OBJECT_END + 40]),
            },
        };
        query.encode(GET_RANGE).ok()?;
        Some(query)
    }

    fn matches(self, chunk: &Chunk) -> bool {
        chunk.descriptor == self.descriptor && chunk.bytes.len() == self.chunk.maximum as usize
    }
}

pub(crate) type RangeResponse = BootstrapResponse<ReceivedChunk>;

impl<S: Read + Write> Peer<S> {
    fn require_bootstrap_ranges(&self) -> Result<(), p2p::Error> {
        if self.mesh_features().unwrap_or(0) & FEATURE_MULTI_BOOTSTRAP == 0 {
            return Err(p2p::Error::InvalidProtocol);
        }
        Ok(())
    }

    pub(crate) fn fetch_bootstrap_range(
        &mut self,
        request: u64,
        query: RangeRequest,
        deadline: &p2p::Deadline,
    ) -> Result<RangeResponse, p2p::Error> {
        self.require_bootstrap_ranges()?;
        let encoded = query.encode(GET_RANGE)?;
        let expected = query.encode(RANGE)?;
        let maximum = RANGE_BYTES + query.chunk.maximum as usize;
        let reservation = self.reserve_bootstrap(maximum)?;
        self.send_application_before(request, &encoded, deadline)?;
        self.next_body_receipt = None;
        let (
            p2p::Packet::Control {
                kind: p2p::ENG2_MESSAGE,
                request: received,
                body: bytes,
                reservation: _frame_charge,
            },
            payload_window,
        ) = self
            .session
            .receive_eng2_measured_payload_before(deadline, maximum, RANGE_BYTES)?
        else {
            return Err(p2p::Error::InvalidProtocol);
        };
        if received != request {
            return Err(p2p::Error::InvalidProtocol);
        }
        if bytes == [MISSING] {
            return Ok(RangeResponse::Missing);
        }
        if let Some(busy) = self.bootstrap_busy(&bytes, 4)? {
            return Ok(RangeResponse::Busy(busy));
        }
        if bytes.len() != maximum || bytes[..RANGE_BYTES] != expected {
            return Err(p2p::Error::InvalidProtocol);
        }
        Ok(RangeResponse::Data(ReceivedChunk {
            chunk: Chunk {
                descriptor: query.descriptor,
                bytes: bytes[RANGE_BYTES..].to_vec(),
            },
            reservation,
            payload_window,
        }))
    }

    pub(crate) fn send_bootstrap_range(
        &mut self,
        request: u64,
        query: RangeRequest,
        chunk: &Chunk,
    ) -> Result<(), p2p::Error> {
        self.require_bootstrap_ranges()?;
        if !query.matches(chunk) {
            return self.send_bootstrap_missing(request);
        }
        let encoded = query.encode(RANGE)?;
        let mut bytes = Vec::with_capacity(RANGE_BYTES + chunk.bytes.len());
        bytes.extend_from_slice(&encoded);
        bytes.extend_from_slice(&chunk.bytes);
        self.send_bootstrap_payload(request, 4, &bytes, chunk.bytes.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot() -> RangeRequest {
        RangeRequest {
            chunk: ChunkRequest {
                bundle: [1; 32],
                object: Object::Snapshot,
                offset: 3,
                maximum: 4,
            },
            descriptor: Descriptor {
                length: 7,
                digest: [2; 32],
            },
        }
    }

    #[test]
    fn bootstrap_range_matches_the_frozen_wire_layout() {
        let query = snapshot();
        let bytes = query.encode(GET_RANGE).unwrap();
        assert_eq!(bytes.len(), 127);
        assert_eq!(&bytes[..2], &[0x4c, 1]);
        assert_eq!(&bytes[2..34], &[1; 32]);
        assert_eq!(bytes[34], 1);
        assert_eq!(&bytes[35..75], &[0; 40]);
        assert_eq!(&bytes[75..83], &7_u64.to_le_bytes());
        assert_eq!(&bytes[83..115], &[2; 32]);
        assert_eq!(&bytes[115..123], &3_u64.to_le_bytes());
        assert_eq!(&bytes[123..127], &4_u32.to_le_bytes());
        assert_eq!(RangeRequest::decode(&bytes), Some(query));
        assert!(RangeRequest::decode(&bytes[..126]).is_none());
        let mut wrong_version = bytes;
        wrong_version[1] = 2;
        assert!(RangeRequest::decode(&wrong_version).is_none());
        let mut noncanonical_snapshot = bytes;
        noncanonical_snapshot[35] = 1;
        assert!(RangeRequest::decode(&noncanonical_snapshot).is_none());
    }

    #[test]
    fn bootstrap_range_rejects_overrun_bad_anchors_and_mismatched_chunks() {
        let mut query = snapshot();
        for offset in [4, u64::MAX] {
            query.chunk.offset = offset;
            assert!(query.encode(GET_RANGE).is_err());
        }
        query = snapshot();
        for maximum in [0, MAX_CHUNK_BYTES as u32 + 1] {
            query.chunk.maximum = maximum;
            assert!(query.encode(GET_RANGE).is_err());
        }
        query = snapshot();
        query.chunk.object = Object::Receipt {
            height: 1,
            id: [0; 32],
        };
        assert!(query.encode(GET_RANGE).is_err());
        query.chunk.object = Object::Receipt {
            height: 1,
            id: [3; 32],
        };
        let frame = query.encode(GET_RANGE).unwrap();
        assert_eq!(RangeRequest::decode(&frame), Some(query));
        let mut chunk = Chunk {
            descriptor: query.descriptor,
            bytes: vec![0; 4],
        };
        assert!(query.matches(&chunk));
        chunk.descriptor.digest[0] ^= 1;
        assert!(!query.matches(&chunk));
        chunk.descriptor = query.descriptor;
        chunk.bytes.pop();
        assert!(!query.matches(&chunk));
    }
}
