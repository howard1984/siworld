//! Offline payment construction over the verified engineering-v2 receipt prefix.
//!
//! These APIs do not authorize submission or change the read-only website gate.
use super::*;
#[cfg(not(siworld_native_node))]
use crate::proofs::NativeProver;
use crate::{
    proofs::NativeVerifier,
    sip_spend::{
        self, SipBatchQuote, SipInput, SipPaymentPart, SipPaymentPlanError, SipSpendQuote,
    },
    wallet::{FeeTier, OwnedNote},
    wire::{MAX_ENVELOPE_BYTES, SIDECAR_BYTES, Sidecar, Transaction},
};
use native::{
    FriParams,
    codec::ProofContext,
    encryption::PaymentAddress,
    multi_asset::{AssetId, MIN_PACKAGE_DEPOSIT, SIP_ASSET_ID},
    multi_asset_transaction::TransactionProver,
};

/// The protocol snapshot lifetime is independent of proof-storage retention.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaymentAnchor {
    pub network: Hash,
    pub snapshot: Snapshot,
}
impl PaymentAnchor {
    /// The last candidate block whose parent still admits this anchor.
    pub fn last_possible_inclusion(self) -> Option<u64> {
        self.snapshot.height.checked_add(SNAPSHOT_WINDOW as u64)
    }

    pub fn check_lifetime(&self, expected: Hash, height: u64) -> Result<(), String> {
        if self.network != expected {
            return Err("eng2 payment network differs".into());
        }
        if height
            .checked_sub(self.snapshot.height)
            .is_none_or(|age| age >= SNAPSHOT_WINDOW as u64)
        {
            return Err("eng2 payment anchor expired or is in the future".into());
        }
        Ok(())
    }
}

impl Eng2LightState {
    pub(super) fn spendable_sip_atoms(row: &OwnedNote, height: u64) -> Option<u64> {
        let note = row.note();
        (!row.spent
            && note.asset_id == SIP_ASSET_ID
            && note.unlock_height <= height
            && note.value > 0)
            .then_some(note.value)
    }

    pub(crate) fn sip_inputs(&self, reserved: &[DigestBytes]) -> Vec<SipInput> {
        let height = self.height();
        let reserved = reserved.iter().collect::<BTreeSet<_>>();
        let mut inputs = self
            .wallet
            .receipts()
            .iter()
            .filter_map(|row| {
                let atoms = Self::spendable_sip_atoms(row, height)?;
                (!reserved.contains(&row.commitment)).then_some(SipInput {
                    commitment: row.commitment,
                    atoms,
                })
            })
            .collect::<Vec<_>>();
        inputs.sort_unstable_by_key(|input| (std::cmp::Reverse(input.atoms), input.commitment));
        inputs
    }

    pub(crate) fn sip_fee(&self, priority: bool) -> Result<u64, String> {
        base_fee(self.height())
            .checked_mul(if priority { 4 } else { 1 })
            .ok_or_else(|| "eng2 payment fee overflow".into())
    }

    pub fn sip_spend_quote(
        &self,
        priority: bool,
        reserved: &[DigestBytes],
    ) -> Result<SipSpendQuote, String> {
        Ok(sip_spend::quote(
            &self.sip_inputs(reserved),
            self.sip_fee(priority)?,
            MIN_PACKAGE_DEPOSIT,
        ))
    }

    /// Preview a fixed amount or send all at the verified tip. Use the exact
    /// amount and maximum fee shown here when confirming the payment.
    pub fn sip_batch_quote(
        &self,
        amount: Option<u128>,
        priority: bool,
        reserved: &[DigestBytes],
    ) -> Result<SipBatchQuote, SipPaymentPlanError> {
        let parts = self.sip_payment_parts(amount, priority, reserved)?;
        Ok(SipBatchQuote::from_parts(&parts))
    }

    /// Plan a fixed recipient amount or, with `None`, send all economical inputs.
    /// The caller must reserve the returned inputs before preparing any part.
    pub fn sip_payment_plan(
        &self,
        amount: Option<u128>,
        priority: bool,
        reserved: &[DigestBytes],
    ) -> Result<Vec<SipPaymentPart>, String> {
        self.sip_payment_parts(amount, priority, reserved)
            .map_err(|error| error.to_string())
    }

    fn sip_payment_parts(
        &self,
        amount: Option<u128>,
        priority: bool,
        reserved: &[DigestBytes],
    ) -> Result<Vec<SipPaymentPart>, SipPaymentPlanError> {
        if self.height() == 0 {
            return Err(SipPaymentPlanError::UnverifiedTip);
        }
        let fee = self
            .sip_fee(priority)
            .map_err(|_| SipPaymentPlanError::FeeOverflow)?;
        sip_spend::plan(&self.sip_inputs(reserved), fee, amount, MIN_PACKAGE_DEPOSIT)
    }

    /// Quote standard-fee self payments using the wallet's background policy.
    /// The caller must have an unlocked, synchronized wallet and validate the
    /// active device lease before reserving or preparing any returned part.
    /// Supply the budget left after reserving fees for unsettled operations.
    pub fn sip_consolidation_plan(
        &self,
        now: u64,
        remaining_fee_budget: u64,
        in_flight: usize,
        reserved: &[DigestBytes],
    ) -> Result<Vec<SipPaymentPart>, String> {
        if self.height() == 0 {
            return Err("eng2 consolidation requires the complete verified receipt tip".into());
        }
        let fee = self.sip_fee(false)?;
        let mut useful_count = 0;
        let mut ready = Vec::new();
        for input in self.sip_inputs(reserved) {
            if input.atoms <= fee {
                continue;
            }
            useful_count += 1;
            if self.sip_background_ready(&input.commitment, now)? {
                ready.push(input);
            }
        }
        Ok(sip_spend::plan_consolidation(
            ready,
            useful_count,
            fee,
            remaining_fee_budget,
            in_flight,
        ))
    }

    pub(crate) fn sip_background_ready(
        &self,
        commitment: &DigestBytes,
        now: u64,
    ) -> Result<bool, String> {
        Ok(self
            .wallet
            .automatic_ready_timestamp(commitment)?
            .is_some_and(|eligible_at| eligible_at <= now))
    }

    pub fn prepare_sip_recipient(
        &mut self,
        expected: Hash,
        anchor: Snapshot,
        recipient: &[u8; 1232],
        amount: u64,
        priority: bool,
        reserved: &[DigestBytes],
    ) -> Result<String, String> {
        let address = Self::decode_sip_recipient(recipient)?;
        self.prepare_sip(expected, anchor, &address, amount, priority, reserved)
    }

    /// Prepare a planned payment to a recipient stored in native address bytes.
    pub fn prepare_sip_part_recipient(
        &mut self,
        expected: Hash,
        anchor: Snapshot,
        recipient: &[u8; 1232],
        priority: bool,
        part: &SipPaymentPart,
        reserved_elsewhere: &[DigestBytes],
    ) -> Result<String, String> {
        let address = Self::decode_sip_recipient(recipient)?;
        self.prepare_sip_part(
            expected,
            anchor,
            &address,
            priority,
            part,
            reserved_elsewhere,
        )
    }

    /// Decode the native recipient bytes from a validated full wallet address.
    pub fn decode_sip_recipient(recipient: &[u8; 1232]) -> Result<PaymentAddress, String> {
        let owner = decode_digest(recipient[..48].try_into().expect("recipient owner width"))
            .map_err(|_| "Invalid recipient owner.")?;
        PaymentAddress::new(
            owner,
            recipient[48..].try_into().expect("recipient key width"),
        )
        .map_err(|_| "Invalid recipient key.".into())
    }

    pub fn check_payment_anchor(
        &self,
        expected: Hash,
        snapshot: Snapshot,
    ) -> Result<&CanonicalSnapshot, String> {
        PaymentAnchor {
            network: self.context.config().network,
            snapshot,
        }
        .check_lifetime(expected, self.height())?;
        self.state.snapshot(snapshot)
    }

    /// The exact verified tip is required because private paths track that tip.
    /// Return private reservation data only to the encrypted worker journal.
    pub fn prepare_sip(
        &mut self,
        expected: Hash,
        anchor: Snapshot,
        recipient: &PaymentAddress,
        amount: u64,
        priority: bool,
        reserved: &[DigestBytes],
    ) -> Result<String, String> {
        self.check_sip_preparation(expected, anchor)?;
        if reserved.len() > 128 {
            return Err("eng2 prepared payment or reservation bound rejected".into());
        }
        let fee = self.sip_fee(priority)?;
        let target = amount
            .checked_add(fee)
            .ok_or("eng2 payment amount overflow")?;
        let mut selected = [None, None];
        let mut total = 0u128;
        for (index, input) in self.sip_inputs(reserved).into_iter().take(2).enumerate() {
            selected[index] = Some(input.commitment);
            total += u128::from(input.atoms);
            if total >= u128::from(target) {
                break;
            }
        }
        if total < u128::from(target) {
            return Err("insufficient mature unreserved SIP within two eng2 inputs".into());
        }
        let part = SipPaymentPart {
            amount_atoms: amount,
            fee_atoms: fee,
            inputs: selected,
        };
        self.stage_sip_payment(expected, anchor, recipient, priority, &part, total)
    }

    /// Prepare the exact inputs of a durably reserved payment part. The
    /// caller supplies commitments reserved by other parts and payments.
    /// A refreshed anchor is allowed only if the inputs and fee still match.
    pub fn prepare_sip_part(
        &mut self,
        expected: Hash,
        anchor: Snapshot,
        recipient: &PaymentAddress,
        priority: bool,
        part: &SipPaymentPart,
        reserved_elsewhere: &[DigestBytes],
    ) -> Result<String, String> {
        self.check_sip_preparation(expected, anchor)?;
        let total = self.validate_sip_part(priority, part, reserved_elsewhere, None)?;
        self.stage_sip_payment(expected, anchor, recipient, priority, part, total)
    }

    /// Prepare a reserved background consolidation for this wallet's address.
    /// The caller must recheck the device lease and fee reservation before proving
    /// and again before authorizing submission.
    pub fn prepare_sip_consolidation(
        &mut self,
        expected: Hash,
        anchor: Snapshot,
        now: u64,
        part: &SipPaymentPart,
        reserved_elsewhere: &[DigestBytes],
    ) -> Result<String, String> {
        self.check_sip_preparation(expected, anchor)?;
        if part.inputs[1].is_none() {
            return Err("eng2 consolidation requires two inputs".into());
        }
        let total = self.validate_sip_part(false, part, reserved_elsewhere, Some(now))?;
        let recipient = self.wallet.address();
        self.stage_sip_payment(expected, anchor, &recipient, false, part, total)
    }

    pub(crate) fn validate_sip_part(
        &self,
        priority: bool,
        part: &SipPaymentPart,
        reserved_elsewhere: &[DigestBytes],
        consolidation_at: Option<u64>,
    ) -> Result<u128, String> {
        if part.fee_atoms != self.sip_fee(priority)? {
            return Err("eng2 planned payment fee differs from the verified fee".into());
        }
        if part.inputs[0].is_none() || part.inputs[0] == part.inputs[1] || part.amount_atoms == 0 {
            return Err(
                "eng2 planned payment requires a positive amount and distinct inputs".into(),
            );
        }
        let target = part
            .amount_atoms
            .checked_add(part.fee_atoms)
            .ok_or("eng2 payment amount overflow")?;
        let height = self.height();
        let mut total = 0u128;
        for commitment in part.inputs.iter().flatten() {
            if reserved_elsewhere.contains(commitment) {
                return Err("eng2 planned input is not available at the verified tip".into());
            }
            let atoms = self
                .wallet
                .receipts()
                .iter()
                .find(|row| &row.commitment == commitment)
                .and_then(|row| Self::spendable_sip_atoms(row, height))
                .ok_or("eng2 planned input is not available at the verified tip")?;
            if let Some(now) = consolidation_at
                && (atoms <= part.fee_atoms || !self.sip_background_ready(commitment, now)?)
            {
                return Err("eng2 consolidation input is not eligible for background use".into());
            }
            total += u128::from(atoms);
        }
        if total < u128::from(target) {
            return Err("eng2 planned inputs cannot cover the amount and fee".into());
        }
        if consolidation_at.is_some() && total != u128::from(target) {
            return Err("eng2 consolidation must send the full input value after fees".into());
        }
        if !sip_spend::valid_outputs(
            total,
            part.amount_atoms,
            part.fee_atoms,
            MIN_PACKAGE_DEPOSIT,
        ) {
            return Err("eng2 payment outputs do not satisfy the minimum deposit and size".into());
        }
        Ok(total)
    }

    pub(crate) fn check_sip_preparation(
        &self,
        expected: Hash,
        anchor: Snapshot,
    ) -> Result<(), String> {
        self.check_payment_anchor(expected, anchor)?;
        if anchor != self.tip_snapshot().selector || self.height() == 0 {
            return Err("eng2 payment requires the complete verified receipt tip".into());
        }
        if self.prepared.is_some() {
            return Err("eng2 prepared payment or reservation bound rejected".into());
        }
        Ok(())
    }

    fn stage_sip_payment(
        &mut self,
        expected: Hash,
        anchor: Snapshot,
        recipient: &PaymentAddress,
        priority: bool,
        part: &SipPaymentPart,
        total: u128,
    ) -> Result<String, String> {
        let payment = self.wallet.prepare_light_transfer(
            &self.state,
            part.inputs,
            recipient,
            AssetId(SIP_ASSET_ID.0),
            part.amount_atoms,
            if priority {
                FeeTier::Priority
            } else {
                FeeTier::Standard
            },
            self.state.timestamp(),
            &self.paths.all_paths(),
        )?;
        let record = json!({
            "version":2,"phase":"reserved","network":crate::local::hex(&expected),
            "genesis":crate::local::hex(&self.context.genesis()),
            "rules":crate::local::hex(&self.context.rules()),
            "profile":crate::local::hex(&self.context.profile()),"fee_mode":self.context.fee_mode(),
            "anchor_height":anchor.height,"anchor_tip":crate::local::hex(&anchor.block_id),
            "expires_at_height":anchor.height.checked_add(SNAPSHOT_WINDOW as u64).ok_or("eng2 anchor height overflow")?,
            "commitment_root":crate::local::hex(&self.tip_snapshot().commitment_root),
            "recent_root":crate::local::hex(&self.tip_snapshot().recent_root),
            "statement_id":crate::local::hex(&payment.record().statement_id(&expected)),
            "inputs":part.inputs.iter().flatten().map(|value|crate::local::hex(value)).collect::<Vec<_>>(),
            "payment_opening":crate::local::hex(payment.payment_opening().expose_encapsulation_coins()),
            "public":crate::local::hex(&payment.public().encode()),
            "amount_atoms":part.amount_atoms.to_string(),"fee_atoms":part.fee_atoms.to_string(),"input_atoms":total.to_string()
        }).to_string();
        self.prepared = Some(payment);
        Ok(record)
    }

    /// Generate a frozen native proof and verify it independently before return.
    /// The returned framing is envelope || sidecar, without a relay length prefix.
    pub fn prove_sip(&mut self) -> Result<Vec<u8>, String> {
        let payment = self.prepared.as_ref().ok_or("no reserved eng2 payment")?;
        self.check_payment_anchor(self.context.config().network, payment.record().snapshot)?;
        for nf in payment.public().nf {
            if self.state.spent.contains(&encode_digest(&nf)) {
                return Err("eng2 payment input was spent after preparation".into());
            }
        }
        let prover = self.prover.get_or_insert_with(|| {
            TransactionProver::new(FriParams {
                log_blowup: 7,
                num_queries: 41,
                query_pow_bits: 20,
                commit_pow_bits: 0,
                batch_pow_bits: 20,
                max_log_arity: 1,
            })
        });
        let (proof, _) =
            prover.prove_at_snapshot(payment.witness(), payment.record().snapshot.height);
        let transaction = Transaction {
            record: payment.record().clone(),
            proof: postcard::to_allocvec(&proof).map_err(|_| "eng2 proof encoding failed")?,
        };
        let mut packet = transaction.encode_envelope(&self.context.config().network)?;
        packet.extend_from_slice(&payment.sidecar().encode()?);
        self.check_payment_packet(self.context.config().network, &packet)?;
        Ok(packet)
    }

    /// Produce the salted transport envelope required by the pinned ENG2
    /// genesis. The legacy offline proof API remains separate.
    #[cfg(not(siworld_native_node))]
    pub fn prove_sip_for_genesis(&mut self) -> Result<Vec<u8>, String> {
        let expected = self.context.config().network;
        let payment = self.prepared.take().ok_or("no reserved eng2 payment")?;
        self.check_payment_anchor(expected, payment.record().snapshot)?;
        let prover = NativeProver::for_genesis(&self.context)?;
        let proved = payment.prove(&prover)?;
        let mut packet = proved.transaction.encode_envelope(&expected)?;
        packet.extend_from_slice(&proved.sidecar.encode()?);
        self.check_payment_packet_for_genesis(expected, &packet)?;
        Ok(packet)
    }

    /// Verify the exact network, retained eng2 snapshot, opening and native proof.
    /// This is not full-node admission: global non-owned spends are not available.
    pub fn check_payment_packet(&self, expected: Hash, packet: &[u8]) -> Result<String, String> {
        self.check_payment_packet_with_verifier(expected, packet, NativeVerifier::new)
    }

    #[cfg(not(siworld_native_node))]
    pub fn check_payment_packet_for_genesis(
        &self,
        expected: Hash,
        packet: &[u8],
    ) -> Result<String, String> {
        self.check_payment_packet_with_verifier(expected, packet, || {
            NativeVerifier::for_genesis(&self.context)
        })
    }

    fn check_payment_packet_with_verifier(
        &self,
        expected: Hash,
        packet: &[u8],
        verifier: impl FnOnce() -> Result<NativeVerifier, String>,
    ) -> Result<String, String> {
        if expected != self.context.config().network
            || !(crate::wire::TX_PREFIX_BYTES + SIDECAR_BYTES..=MAX_ENVELOPE_BYTES + SIDECAR_BYTES)
                .contains(&packet.len())
        {
            return Err("eng2 payment packet context or size rejected".into());
        }
        let split = packet.len() - SIDECAR_BYTES;
        let tx = Transaction::decode_envelope(&packet[..split], &expected)?;
        let snapshot = self.check_payment_anchor(expected, tx.record.snapshot)?;
        let sidecar = Sidecar::decode(&packet[split..])?;
        sidecar.check_opening(&tx.record, &expected)?;
        let public = PublicTransaction::decode(&tx.record.body)
            .map_err(|_| "eng2 payment public values rejected")?;
        for nf in public.nf {
            if self.state.spent.contains(&encode_digest(&nf)) {
                return Err("eng2 payment owned input is already spent".into());
            }
        }
        verifier()?.verify_transaction(
            &public,
            &ProofContext::for_snapshot(
                expected,
                tx.record.snapshot.height,
                tx.record.snapshot.block_id,
            ),
            &decode_digest(&tx.record.fee_commit).map_err(|_| "eng2 payment fee rejected")?,
            &decode_digest(&snapshot.recent_root)
                .map_err(|_| "eng2 payment anchor root rejected")?,
            &tx.proof,
        )?;
        Ok(json!({"statement_id":crate::local::hex(&tx.record.statement_id(&expected)),
            "anchor_height":tx.record.snapshot.height,"anchor_tip":crate::local::hex(&tx.record.snapshot.block_id),
            "proof_verified":true,"send_supported":false}).to_string())
    }

    pub fn clear_eng2_prepared(&mut self) {
        self.prepared = None;
    }

    /// Preserve only the warm prover across an authenticated candidate adoption.
    /// A private witness must be rebuilt and reserved against the adopted prefix.
    pub fn retain_eng2_prover(&mut self, previous: &mut Self) {
        self.prover = previous.prover.take();
    }

    pub fn payment_inclusion_valid(&self, height: u64, id: Hash) -> bool {
        self.header(height).and_then(|header| header.id().ok()) == Some(id)
    }

    /// Authenticate inclusion against an already committed header; receipt bytes
    /// alone cannot create a new canonical head or establish full-node validity.
    pub fn payment_receipt(
        &self,
        height: u64,
        bytes: &[u8],
        statement: Hash,
    ) -> Result<String, String> {
        let inclusion = self.authenticated_payment_receipt(height, bytes, statement)?;
        Ok(
            json!({"statement_id":crate::local::hex(&statement),"height":height,
            "block_id":crate::local::hex(&inclusion.block_id),
            "receipt_authenticated":true,"full_node_consensus_verified":false})
            .to_string(),
        )
    }

    /// Return the block only after the exact statement has been authenticated
    /// against the complete local receipt commitment.
    pub fn authenticated_payment_receipt(
        &self,
        height: u64,
        bytes: &[u8],
        statement: Hash,
    ) -> Result<Snapshot, String> {
        let header = self
            .header(height)
            .ok_or("eng2 payment receipt header is not committed")?;
        let raw = header
            .encode()
            .map_err(|_| "eng2 receipt header rejected")?;
        let receipt = ReceiptBlock::decode(&self.context, &raw, bytes)?;
        if !receipt
            .transactions()
            .iter()
            .any(|record| record.statement_id(&self.context.config().network) == statement)
        {
            return Err("eng2 payment statement absent from authenticated receipt".into());
        }
        Ok(Snapshot {
            height,
            block_id: header
                .id()
                .map_err(|_| "eng2 receipt header identity rejected")?,
        })
    }
}
