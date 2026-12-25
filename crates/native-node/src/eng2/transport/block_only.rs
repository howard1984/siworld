//! First-request role negotiation for a distinct authenticated block stream.

use super::*;

// The standalone loop serves whole block exchanges. Ordinary authenticated
// lanes negotiate piece transfer separately.
const ROLE_BITS: u32 = FEATURE_BLOCK_ONLY | FEATURE_RETRY_BUSY;
const PROBE_REQUEST: u64 = 2;
const SELECT_REQUEST: u64 = 3;

impl<S: Read + Write> Peer<S> {
    pub(crate) fn is_block_only(&self) -> bool {
        self.block_only
    }

    pub(crate) fn negotiate_block_only(
        &mut self,
        version: u16,
        initiator: bool,
        deadline: &p2p::Deadline,
    ) -> Result<(), p2p::Error> {
        if version < 2 || self.mesh_protocol.is_some() || self.mesh_features.is_some() {
            return Err(p2p::Error::InvalidProtocol);
        }
        let mut query = [GET_HEADER; 9];
        query[1..].copy_from_slice(&MESH_FEATURE_HEIGHT.to_le_bytes());
        let selected = if initiator {
            self.send_application_before(PROBE_REQUEST, &query, deadline)?;
            let (request, bytes, _reservation) = self.receive_application_before(deadline, 10)?;
            if request != PROBE_REQUEST {
                return Err(p2p::Error::InvalidProtocol);
            }
            let selected = selection(&bytes)?;
            self.send_application_before(
                SELECT_REQUEST,
                &confirm_frame(MESH_FEATURE_SELECT, selected),
                deadline,
            )?;
            let (request, ack, _reservation) = self.receive_application_before(deadline, 6)?;
            if request != SELECT_REQUEST || ack != confirm_frame(MESH_FEATURE_ACK, selected) {
                return Err(p2p::Error::InvalidProtocol);
            }
            selected
        } else {
            let (request, bytes, _reservation) = self.receive_application_before(deadline, 9)?;
            if request != PROBE_REQUEST || bytes != query {
                return Err(p2p::Error::InvalidProtocol);
            }
            let mut advertise = [0; 10];
            advertise[..2].copy_from_slice(&[MESH_FEATURES, MESH_FEATURE_VERSION]);
            advertise[2..6].copy_from_slice(&ROLE_BITS.to_le_bytes());
            advertise[6..].copy_from_slice(&ROLE_BITS.to_le_bytes());
            self.send_application_before(PROBE_REQUEST, &advertise, deadline)?;
            let (request, bytes, _reservation) = self.receive_application_before(deadline, 6)?;
            if request != SELECT_REQUEST
                || bytes.len() != 6
                || bytes[..2] != [MESH_FEATURE_SELECT, MESH_FEATURE_VERSION]
            {
                return Err(p2p::Error::InvalidProtocol);
            }
            let selected = feature_word(&bytes[2..]);
            if selected & FEATURE_BLOCK_ONLY == 0 || selected & !ROLE_BITS != 0 {
                return Err(p2p::Error::InvalidProtocol);
            }
            self.send_application_before(
                SELECT_REQUEST,
                &confirm_frame(MESH_FEATURE_ACK, selected),
                deadline,
            )?;
            selected
        };
        self.mesh_protocol = Some(version);
        self.mesh_features = Some(selected);
        self.block_only = true;
        Ok(())
    }
}

fn feature_word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("fixed role word"))
}

fn selection(bytes: &[u8]) -> Result<u32, p2p::Error> {
    if bytes.len() != 10 || bytes[..2] != [MESH_FEATURES, MESH_FEATURE_VERSION] {
        return Err(p2p::Error::InvalidProtocol);
    }
    let supported = feature_word(&bytes[2..6]);
    let enabled = feature_word(&bytes[6..]);
    if enabled & !supported != 0
        || enabled & FEATURE_BLOCK_ONLY == 0
        || enabled & FEATURE_MULTI_BOOTSTRAP != 0
    {
        return Err(p2p::Error::InvalidProtocol);
    }
    Ok(enabled & ROLE_BITS)
}

fn confirm_frame(kind: u8, selected: u32) -> [u8; 6] {
    let mut frame = [0; 6];
    frame[..2].copy_from_slice(&[kind, MESH_FEATURE_VERSION]);
    frame[2..].copy_from_slice(&selected.to_le_bytes());
    frame
}

pub(super) fn allows(request: &Request) -> bool {
    use propagation::PropagationRequest;
    match request {
        Request::Propagation(
            PropagationRequest::Capability
            | PropagationRequest::Offer(_)
            | PropagationRequest::Metadata { .. }
            | PropagationRequest::Pieces(_),
        ) => true,
        Request::GetTip
        | Request::Tip { .. }
        | Request::HeaderById { .. }
        | Request::Body { .. }
        | Request::RoundDone
        | Request::Announcement(_) => true,
        Request::Busy(busy) => matches!(busy.kind, 1 | 2),
        Request::Header { height } => {
            *height < directory::CAPABILITY_HEIGHT || *height == propagation::CAPABILITY_HEIGHT
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_selection_requires_block_only_without_other_roles() {
        let mut capabilities = [0; 10];
        capabilities[..2].copy_from_slice(&[MESH_FEATURES, MESH_FEATURE_VERSION]);
        capabilities[2..6].copy_from_slice(&ROLE_BITS.to_le_bytes());
        for enabled in [
            0,
            FEATURE_RETRY_BUSY,
            FEATURE_BLOCK_ONLY | FEATURE_MULTI_BOOTSTRAP,
        ] {
            capabilities[6..].copy_from_slice(&enabled.to_le_bytes());
            assert!(selection(&capabilities).is_err());
        }
        let future = 1 << 31;
        capabilities[2..6].copy_from_slice(&(ROLE_BITS | future).to_le_bytes());
        capabilities[6..].copy_from_slice(&(FEATURE_BLOCK_ONLY | future).to_le_bytes());
        assert_eq!(selection(&capabilities).unwrap(), FEATURE_BLOCK_ONLY);
    }

    #[test]
    fn block_only_rejects_bootstrap_and_renewed_feature_selection() {
        assert!(allows(&Request::GetTip));
        assert!(allows(&Request::Header { height: 1 }));
        assert!(!allows(&Request::Header {
            height: MESH_FEATURE_HEIGHT
        }));
        assert!(!allows(&Request::Header {
            height: lanes::CAPABILITY_HEIGHT
        }));
        assert!(!allows(&Request::Header {
            height: directory::CAPABILITY_HEIGHT
        }));
        assert!(!allows(&Request::BootstrapManifest { bundle: None }));
        assert!(!allows(&Request::MeshFeatureSelection {
            selected: FEATURE_BLOCK_ONLY
        }));
    }
}
