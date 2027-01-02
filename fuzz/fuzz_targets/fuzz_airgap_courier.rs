#![no_main]

use libfuzzer_sys::fuzz_target;
use shadow_core::airgap_courier::{BlindOpticalCourier, OfflineCarrierBundleDecoder};
use shadow_transport::loopback_mixnet::SimulatedMixnetFabric;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = core::str::from_utf8(data)
        && let Ok(fabric) = SimulatedMixnetFabric::new_five_hop_diverse()
    {
        let mut courier = BlindOpticalCourier::new(fabric, None);
        let mut off_dec = OfflineCarrierBundleDecoder::new(None);
        for line in text.lines().take(8) {
            let _ = courier.ingest_offline_droplet(line);
            let _ = off_dec.ingest_droplet(line);
        }
        let _ = courier.audit_zero_key_custody();
    }
});
