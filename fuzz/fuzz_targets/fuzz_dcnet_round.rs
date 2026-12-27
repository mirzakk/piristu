#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_crypto::slh_dsa::{DualSigningKeypair, DualVerifyingKey};
use shadow_dcnet::{
    DcNetReservation, DcNetSubmission, RoundBlameReveal, aggregate_dcnet_round,
    identify_disruptors_privacy_preserving, resolve_reservations,
};
use std::collections::BTreeMap;
use std::sync::OnceLock;

fn cached_keys() -> &'static BTreeMap<u8, DualVerifyingKey> {
    static KEYS: OnceLock<BTreeMap<u8, DualVerifyingKey>> = OnceLock::new();
    KEYS.get_or_init(|| {
        let mut map = BTreeMap::new();
        for id in 1u8..=3 {
            if let Ok(kp) = DualSigningKeypair::generate() {
                map.insert(id, kp.public.clone());
            }
        }
        map
    })
}

fuzz_target!(|data: &[u8]| {
    let keys = cached_keys();
    if let Ok(res) = postcard::from_bytes::<Vec<DcNetReservation>>(data) {
        let _ = resolve_reservations(&res, keys);
    }
    // Split independent byte slices so submissions and blame reveals can both decode simultaneously!
    if let Ok((subs, rest)) = postcard::take_from_bytes::<Vec<DcNetSubmission>>(data) {
        let _ = aggregate_dcnet_round(&subs, keys, 64);
        if let Ok(reveals) = postcard::from_bytes::<Vec<RoundBlameReveal>>(rest) {
            let _ = identify_disruptors_privacy_preserving(&reveals, &subs, keys);
        }
    }
    if let Ok(reveals) = postcard::from_bytes::<Vec<RoundBlameReveal>>(data) {
        let _ = identify_disruptors_privacy_preserving(&reveals, &[], keys);
    }
});
