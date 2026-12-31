use siworld_native_wallet_core::{
    public_payment::{is_public_short, public_short, read_public_short},
    recipient::ShortAddress,
};

const ORDINARY: &str = "si1pm7fsphy3c868xclak3xd8xj9fnvrgumpt4mafwhd392hdwgcqz0qvtap8m";

#[test]
fn both_short_spellings_carry_one_fingerprint() {
    let short = ShortAddress::parse(ORDINARY).unwrap();
    let public = public_short(&short.id);
    assert_eq!(
        public,
        "sipub1pm7fsphy3c868xclak3xd8xj9fnvrgumpt4mafwhd392hdwgcqz0qme47dz"
    );
    assert!(is_public_short(&public) && !is_public_short(ORDINARY));
    assert_eq!(read_public_short(&public).unwrap().encode(), ORDINARY);
    // Wallets that do not know the public spelling refuse it, and the reverse.
    assert!(ShortAddress::parse(&public).is_err());
    assert!(read_public_short(ORDINARY).is_err());
}

#[test]
fn a_changed_public_short_address_is_refused() {
    let public = public_short(&[0x5a; 32]);
    for i in 0..public.len() {
        for other in ["q", "p", "z", "1", "A"] {
            let mut text = public.clone();
            text.replace_range(i..=i, other);
            assert!(
                text == public || read_public_short(&text).is_err(),
                "{i} {other}"
            );
        }
    }
    for text in [
        "",
        "sipub1p",
        &public.to_uppercase(),
        &public[..64],
        &format!("{public}q"),
        &format!(" {public}"),
    ] {
        assert!(read_public_short(text).is_err(), "{text}");
    }
    // The ordinary body under the public prefix has the wrong checksum.
    assert!(read_public_short(&ORDINARY.replacen("si1p", "sipub1p", 1)).is_err());
}
