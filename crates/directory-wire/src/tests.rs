use super::*;
use siworld_native_wallet_core::{address, hex};

const NETWORK: Id = [11; 32];
const GENESIS: Id = [22; 32];
const NOW: u64 = 43_200;

#[test]
fn formal_chain_requires_the_retained_anchor() {
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("../tests/fixtures/formal-anchor-v3.json")).unwrap();
    let field = |name: &str| vector[name].as_str().unwrap();
    let network = field("network_id");
    let genesis = field("genesis_id");
    let chain = Chain::parse(network, genesis).unwrap();
    let anchor = Chain::parse(field("anchor_public_key"), genesis)
        .unwrap()
        .network();
    let verifier = Verifier::new(chain, anchor).unwrap();
    assert_eq!(hex(&verifier.anchor_id), field("anchor_id"));

    let synthetic = Fixture::new();
    let other_key = synthetic.key.verifying_key().to_bytes();
    assert!(matches!(
        Verifier::new(chain, other_key),
        Err(Error::Anchor)
    ));
    for mixed in [
        Chain::parse(network, &hex(&GENESIS)).unwrap(),
        Chain::parse(&hex(&NETWORK), genesis).unwrap(),
    ] {
        assert!(matches!(
            Verifier::new(mixed, anchor),
            Err(Error::WrongChain)
        ));
    }
}

struct Fixture {
    chain: Chain,
    key: SigningKey,
    verifier: Verifier,
}

impl Fixture {
    fn new() -> Self {
        let chain = Chain::parse(&hex(&NETWORK), &hex(&GENESIS)).unwrap();
        let key = SigningKey::from_bytes(&[31; 32]);
        let verifier = Verifier::new(chain, key.verifying_key().to_bytes()).unwrap();
        Self {
            chain,
            key,
            verifier,
        }
    }

    fn request(&self, tag: u8, nonce: u8) -> Vec<u8> {
        let mut recipient = [0; 1232];
        recipient[0] = tag;
        let full = address::full(NETWORK, &recipient).unwrap();
        let mut bytes = Registration::new_bytes(self.chain, &full, NOW, [nonce; 32]).unwrap();
        // Precomputed work keeps the deterministic verification cases cheap.
        let work: u64 = match (tag, nonce) {
            (2, 3) => 17_273_191,
            (4, 5) => 2_428_013,
            _ => panic!("unknown registration fixture"),
        };
        bytes[MAX_REGISTRATION_BYTES - 8..].copy_from_slice(&work.to_le_bytes());
        bytes
    }

    fn record(&self, after: Position, tag: u8, nonce: u8) -> Vec<u8> {
        self.verifier
            .sign_record(
                &self.key,
                &Registration::decode(&self.request(tag, nonce)).unwrap(),
                NOW,
                after,
            )
            .unwrap()
    }

    fn page(&self, after: Position, head: Position, records: &[Vec<u8>]) -> Vec<u8> {
        self.verifier
            .sign_page(&self.key, head, after, records)
            .unwrap()
    }
}

fn position(sequence: u64, record: &[u8]) -> Position {
    Position {
        sequence,
        id: record_id(record),
    }
}

#[test]
fn registration_work_commits_to_every_request_field_and_time_is_bounded() {
    let f = Fixture::new();
    let bytes = f.request(2, 3);
    let request = Registration::decode(&bytes).unwrap();
    assert_eq!(
        f.verifier.verify_registration(&request, NOW).unwrap(),
        f.chain.from_full(request.full_address).unwrap().1
    );
    assert_eq!(
        f.verifier.verify_registration(&request, NOW + 601),
        Err(Error::TimeWindow)
    );
    assert_eq!(
        f.verifier.verify_registration(&request, NOW - 61),
        Err(Error::TimeWindow)
    );
    assert!(f.verifier.verify_registration(&request, NOW - 60).is_ok());
    assert!(f.verifier.verify_registration(&request, NOW + 600).is_ok());
    for offset in [8, 40, 72, 80, 2154] {
        let mut changed = bytes.clone();
        changed[offset] ^= 1;
        let changed = Registration::decode(&changed).unwrap();
        assert_ne!(changed.work_digest(), request.work_digest());
        assert!(!changed.has_valid_work());
    }
    let mut changed = bytes.clone();
    changed[118] = if changed[118] == b'a' { b'b' } else { b'a' };
    assert!(!Registration::decode(&changed).unwrap().has_valid_work());
    assert!(Registration::decode(&bytes[..bytes.len() - 1]).is_err());
    let mut trailing = bytes;
    trailing.push(0);
    assert!(Registration::decode(&trailing).is_err());
}

#[test]
fn independent_server_signature_and_work_are_required() {
    let f = Fixture::new();
    let mut record = f.record(Position::EMPTY, 2, 3);
    assert!(f.verifier.verify_record(&record).is_ok());
    *record.last_mut().unwrap() ^= 1;
    assert_eq!(
        f.verifier.verify_record(&record).unwrap_err(),
        Error::ServerSignature
    );
    record.truncate(record.len() - SIGNATURE_BYTES);
    *record.last_mut().unwrap() ^= 1;
    append_signature(&f.key, RECORD_DOMAIN, &mut record);
    assert_eq!(
        f.verifier.verify_record(&record).unwrap_err(),
        Error::InvalidWorkProof
    );
}

#[test]
fn fixed_head_requires_a_contiguous_signed_prefix() {
    let f = Fixture::new();
    let first = f.record(Position::EMPTY, 2, 3);
    let second = f.record(position(1, &first), 4, 5);
    let head = position(2, &second);
    let header = f.page(head, head, &[]);
    assert_eq!(f.verifier.verify_page(&header).unwrap().head, head);
    let page = f.page(Position::EMPTY, head, &[first.clone(), second.clone()]);
    let page = f.verifier.verify_page(&page).unwrap();
    assert_eq!(page.records.len(), 2);
    assert_eq!(page.through, head);
    let wrong = f.page(Position::EMPTY, position(2, &first), &[second, first]);
    assert_eq!(f.verifier.verify_page(&wrong).unwrap_err(), Error::Sequence);
}

#[test]
fn only_same_sequence_equivocation_produces_evidence() {
    let f = Fixture::new();
    let first = f.record(Position::EMPTY, 2, 3);
    let alternative = f.record(Position::EMPTY, 4, 5);
    let duplicate = f.record(position(1, &first), 2, 3);
    let a = f.verifier.verify_record(&first).unwrap();
    let b = f.verifier.verify_record(&alternative).unwrap();
    let c = f.verifier.verify_record(&duplicate).unwrap();
    assert!(equivocation(&a, &a).is_none());
    assert!(equivocation(&a, &c).is_none());
    let evidence = equivocation(&a, &b).unwrap();
    assert_eq!(equivocation(&b, &a).unwrap(), evidence);
    assert_eq!(
        f.verifier.verify_evidence(&evidence).unwrap()[0].sequence(),
        1
    );
    let page = f.page(
        Position::EMPTY,
        position(2, &alternative),
        &[first.clone(), alternative],
    );
    assert_eq!(
        f.verifier.verify_page(&page).unwrap_err(),
        Error::Equivocation(evidence)
    );
    let duplicate_fingerprint = a.fingerprint();
    let wanted_head = position(2, &duplicate);
    assert_eq!(
        f.verifier
            .verify_requested_page(&page, wanted_head, Position::EMPTY, 128)
            .unwrap_err(),
        Error::Sequence
    );
    let unlinked_duplicate = f.record(
        Position {
            sequence: 1,
            id: [9; 32],
        },
        2,
        3,
    );
    let unlinked_head = position(2, &unlinked_duplicate);
    let unlinked = f.page(
        Position::EMPTY,
        unlinked_head,
        &[first.clone(), unlinked_duplicate],
    );
    assert_eq!(
        f.verifier
            .verify_requested_page(&unlinked, unlinked_head, Position::EMPTY, 128)
            .unwrap_err(),
        Error::Sequence
    );
    let page = f.page(
        Position::EMPTY,
        position(2, &duplicate),
        &[first, duplicate],
    );
    assert_eq!(
        f.verifier.verify_page(&page).unwrap_err(),
        Error::DuplicateFingerprint(duplicate_fingerprint)
    );
}

#[test]
fn batch_bounds_and_framing_are_exact() {
    let f = Fixture::new();
    let request = f.request(2, 3);
    let batch = encode_registrations(&[request.clone(), request.clone()]).unwrap();
    assert_eq!(
        decode_registrations(&batch).unwrap(),
        [request.as_slice(); 2]
    );
    assert!(decode_registrations(&batch[..batch.len() - 1]).is_err());
    let mut trailing = batch;
    trailing.push(0);
    assert!(decode_registrations(&trailing).is_err());
    assert!(encode_registrations(&vec![request; 129]).is_err());
}

#[test]
fn version_three_vector_matches_the_wasm_fixture() {
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("../tests/fixtures/version-3.json")).unwrap();
    let string = |name: &str| vector[name].as_str().unwrap();
    let bytes = |name: &str| {
        let text = string(name);
        (0..text.len())
            .step_by(2)
            .map(|offset| u8::from_str_radix(&text[offset..offset + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    };
    let chain = Chain::parse(string("network"), string("genesis")).unwrap();
    let verifier = Verifier::new(chain, bytes("anchor").try_into().unwrap()).unwrap();
    let registration = bytes("registration");
    let request = Registration::decode(&registration).unwrap();
    let expected = string("fingerprint");
    assert_eq!(request.work_nonce, vector["work"].as_u64().unwrap());
    assert_eq!(hex(&request.work_digest()), string("work_digest"));
    assert_eq!(
        request.find_work(request.work_nonce - 1, 2),
        Some(request.work_nonce)
    );
    assert_eq!(request.find_work(0, MAX_WORK_TRIALS + 1), None);
    assert_eq!(
        hex(&verifier.verify_registration(&request, NOW).unwrap()),
        expected
    );
    let (address, _) = chain.from_full(string("address")).unwrap();
    assert_eq!(address.short_address, string("short"));
    let record = bytes("record");
    let short = string("short");
    let verified = verifier.verify_lookup(short, &record).unwrap();
    assert_eq!(
        verifier
            .verify_lookup(&short.to_ascii_uppercase(), &record)
            .unwrap_err(),
        Error::Fingerprint
    );
    assert_eq!(
        verifier
            .verify_lookup(&encode_short(&[42; 32]), &record)
            .unwrap_err(),
        Error::Fingerprint
    );
    assert_eq!(verified.full_address(), string("address"));
    assert_eq!(hex(&verified.id()), string("record_id"));
    let page = bytes("page");
    assert_eq!(
        verifier.verify_page(&page).unwrap().through.id,
        verified.id()
    );
    assert!(verifier.verify_evidence(&bytes("evidence")).is_ok());
}
