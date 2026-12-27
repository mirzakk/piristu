#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_crypto::slh_dsa::DualSigningKeypair;
use shadow_directory::{ConsensusDirectory, DirectoryAuthoritySet};
use shadow_tuf::{
    BinaryTransparencyConsistencyProof, BinaryTransparencyProof, SignedTufRelease,
    TufReleaseVerifier,
};
use std::sync::OnceLock;

fn auth_keys() -> &'static (DualSigningKeypair, DualSigningKeypair) {
    static PAIR: OnceLock<(DualSigningKeypair, DualSigningKeypair)> = OnceLock::new();
    PAIR.get_or_init(|| {
        (
            DualSigningKeypair::generate().unwrap(),
            DualSigningKeypair::generate().unwrap(),
        )
    })
}

fuzz_target!(|data: &[u8]| {
    let (a0, a1) = auth_keys();
    if let Ok(dir) = postcard::from_bytes::<ConsensusDirectory>(data) {
        if let Ok(mut auth) =
            DirectoryAuthoritySet::new(vec![a0.public.clone(), a1.public.clone()], 2)
        {
            let _ = auth.verify_and_accept_directory(&dir, 1_760_000_000);
        }
    }
    // Sequential take_from_bytes splits independent slices for release + BT proof + consistency proof!
    if let Ok((rel, rest)) = postcard::take_from_bytes::<SignedTufRelease>(data) {
        if let Ok(mut tuf) = TufReleaseVerifier::new(
            vec![a0.public.clone(), a1.public.clone()],
            2,
            vec![a0.public.clone()],
            1,
            0,
        ) {
            if let Ok((proof, tail)) = postcard::take_from_bytes::<BinaryTransparencyProof>(rest) {
                let cons = postcard::from_bytes::<BinaryTransparencyConsistencyProof>(tail).ok();
                let _ = tuf.verify_and_accept_update_with_consistency(
                    &rel,
                    &proof,
                    cons.as_ref(),
                    b"apk",
                    1_760_000_000,
                );
            }
        }
    }
    if let Ok(cons) = postcard::from_bytes::<BinaryTransparencyConsistencyProof>(data) {
        if let Ok(mut tuf) = TufReleaseVerifier::new(
            vec![a0.public.clone(), a1.public.clone()],
            2,
            vec![a0.public.clone()],
            1,
            0,
        ) {
            let _ = tuf.verify_consistency_proof(&cons);
        }
    }
});
