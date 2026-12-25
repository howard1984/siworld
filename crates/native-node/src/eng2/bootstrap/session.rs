//! Outbound cold-client rounds with the universal phase order. No quarantine
//! progress is represented as accepted chain state or pending transactions.
#[cfg(feature = "eng2-runtime")]
use crate::eng2::{
    connector::MESH_RENEWAL_VERSION,
    resident::{
        mesh_policy_exchange,
        peers::{POLICY_ROUND_INTERVAL, renewal},
    },
};
use crate::{
    eng2::{
        body::Body,
        checkpoint_exchange::{self, OwnedIncoming},
        genesis::{FeeMode, Genesis},
        header::Header,
        network::{self, BootstrapPull, Error, Limits, Owner, Round, Sequence},
        transaction_exchange,
        transport::Peer,
    },
    p2p,
    wire::Hash,
};
use std::{
    io::{Read, Write},
    sync::{Arc, Mutex},
};

struct ColdOwner {
    genesis: Hash,
}
impl Owner for ColdOwner {
    fn head(&self) -> Result<(u64, Hash), String> {
        Ok((0, self.genesis))
    }
    fn header(&self, _: u64) -> Result<Option<Header>, String> {
        Ok(None)
    }
    fn block_size(&self, _: u64) -> Result<Option<usize>, String> {
        Ok(None)
    }
    fn block(&self, _: u64) -> Result<(Header, Body), String> {
        Err("unadmitted bootstrap client has no accepted proof bodies".into())
    }
    fn accept(&mut self, _: &Header, _: &Body) -> Result<(), String> {
        Err("unadmitted bootstrap client cannot accept blocks".into())
    }
}
impl transaction_exchange::Owner for ColdOwner {
    fn transaction_ids(&self) -> Vec<Hash> {
        Vec::new()
    }
    // A cold client requests no pending packets while it has no accepted state.
    fn has_transaction(&self, _: &Hash) -> bool {
        true
    }
    fn transaction_packet(&self, _: &Hash) -> Result<Option<Vec<u8>>, String> {
        Ok(None)
    }
    fn submit_transaction(
        &mut self,
        _: Hash,
        _: Hash,
        _: &[u8],
        _: &p2p::Deadline,
    ) -> Result<Hash, String> {
        Err("unadmitted bootstrap client cannot accept pending transactions".into())
    }
}

pub struct Completed<T> {
    pub round: Round,
    pub acquired: T,
    /// Decoded, bounded observations only. Retain the reservations while
    /// staging them; these packets create no signing or state authority.
    pub checkpoints: Vec<OwnedIncoming>,
    #[cfg(feature = "eng2-runtime")]
    pub retire_transport: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RoundStage {
    Pull,
    RoundClose,
    Checkpoint,
    Policy,
    Transactions,
    Renewal,
}

pub struct ColdSession {
    owner: Arc<Mutex<ColdOwner>>,
    sequence: Sequence,
    prelude_requests: usize,
    #[cfg(feature = "eng2-runtime")]
    policy_round: u8,
    #[cfg(feature = "eng2-runtime")]
    cancel: p2p::Cancellation,
    network: Hash,
    genesis: Hash,
}
impl ColdSession {
    pub fn admitted_head(&self) -> (u64, Hash) {
        (0, self.genesis)
    }
    pub fn new(genesis: &Genesis) -> Result<Self, String> {
        if genesis.fee_mode() != FeeMode::LegacyMiner {
            return Err("cold signed bootstrap requires the reviewed legacy genesis mode".into());
        }
        Ok(Self {
            owner: Arc::new(Mutex::new(ColdOwner {
                genesis: genesis.id(),
            })),
            sequence: Sequence::default(),
            prelude_requests: 0,
            #[cfg(feature = "eng2-runtime")]
            policy_round: 0,
            #[cfg(feature = "eng2-runtime")]
            cancel: p2p::Cancellation::default(),
            network: genesis.config().network,
            genesis: genesis.id(),
        })
    }
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn with_cancellation(mut self, cancel: p2p::Cancellation) -> Self {
        self.cancel = cancel;
        self
    }
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn negotiate_ordinary_source<S: Read + Write>(
        &mut self,
        peer: &mut Peer<S>,
    ) -> Result<bool, Error> {
        use crate::eng2::transport::{FEATURE_MULTI_BOOTSTRAP, FEATURE_RETRY_BUSY};
        let supported = FEATURE_MULTI_BOOTSTRAP | FEATURE_RETRY_BUSY;
        let negotiated = peer.probe_mesh_features(
            self.sequence.next()?,
            self.sequence.next()?,
            supported,
            supported,
        )?;
        self.prelude_requests = if negotiated == 0 { 1 } else { 2 };
        Ok(negotiated & FEATURE_MULTI_BOOTSTRAP != 0)
    }

    /// Perform finite acquisition, announce only genesis/height zero, finish
    /// reverse pull, consume nonsigning checkpoint packets and complete the
    /// transaction phase. Discard the peer on every error; no phase is skipped.
    pub fn round<S: Read + Write, T>(
        &mut self,
        peer: &mut Peer<S>,
        limits: Limits,
        acquire: impl FnOnce(&mut BootstrapPull<'_, S>) -> Result<T, Error>,
    ) -> Result<Completed<T>, Error> {
        self.round_observed(peer, limits, acquire, |_| {})
    }

    pub(crate) fn round_observed<S: Read + Write, T>(
        &mut self,
        peer: &mut Peer<S>,
        limits: Limits,
        acquire: impl FnOnce(&mut BootstrapPull<'_, S>) -> Result<T, Error>,
        mut stage: impl FnMut(RoundStage),
    ) -> Result<Completed<T>, Error> {
        stage(RoundStage::Pull);
        if peer.genesis_id() != self.genesis {
            return Err(Error::Protocol);
        }
        #[cfg(feature = "eng2-runtime")]
        if peer.is_mesh_session() {
            peer.begin_mesh_main_round(
                crate::eng2::mesh_policy::Limits::default().receipt_ceiling_seconds,
            );
        }
        let prelude_requests = std::mem::take(&mut self.prelude_requests);
        let (round, acquired) = network::initiate_bootstrap_with_prelude(
            peer,
            &self.owner,
            &mut self.sequence,
            limits,
            prelude_requests,
            |pull| {
                let acquired = acquire(pull)?;
                stage(RoundStage::RoundClose);
                Ok(acquired)
            },
        )?;
        stage(RoundStage::Checkpoint);
        let checkpoints = checkpoint_exchange::initiate(peer, &[], self.network)?;
        #[cfg(feature = "eng2-runtime")]
        if peer.is_mesh_session() {
            if self.policy_round == 0 {
                stage(RoundStage::Policy);
                // A quarantined client has no admitted policy state.
                mesh_policy_exchange::exchange(peer, true, 0, &[])?;
            }
            self.policy_round = (self.policy_round + 1) % POLICY_ROUND_INTERVAL;
        }
        stage(RoundStage::Transactions);
        transaction_exchange::initiate(peer, &self.owner)?;
        #[cfg(feature = "eng2-runtime")]
        let retire_transport = if peer
            .mesh_protocol()
            .is_some_and(|version| version >= MESH_RENEWAL_VERSION)
        {
            stage(RoundStage::Renewal);
            renewal::decline(peer, &self.cancel)?
        } else {
            false
        };
        Ok(Completed {
            round,
            acquired,
            checkpoints,
            #[cfg(feature = "eng2-runtime")]
            retire_transport,
        })
    }
}
