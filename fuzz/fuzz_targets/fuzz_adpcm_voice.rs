#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_media::enf_scrubber::scrub_forensic_audio_pcm16_checked;
use shadow_media::voice_note::{
    VoiceAnonymizerProfile, anonymize_voice_pcm, decode_adpcm_frame, extract_waveform_peaks_64,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(pcm) = decode_adpcm_frame(data) {
        let capped = &pcm[..pcm.len().min(3200)];
        let _ = extract_waveform_peaks_64(capped);
        let _ = scrub_forensic_audio_pcm16_checked(capped);
        let _ = anonymize_voice_pcm(capped, VoiceAnonymizerProfile::DeepShift);
        let _ = anonymize_voice_pcm(capped, VoiceAnonymizerProfile::SyntheticFlat);
    }
});
