# Piristu (`SHADOW-Ω`) Permanent Engineering Rules

These rules are mandatory and permanent for every future change in this repository:

1. **Zero Scaffolds, Zero Placeholders, Zero "Planned for v1.x" Features:**
   - Nothing in the codebase may remain as a `SCAFFOLD`, in-memory mock/stub, unwired FFI command, unused `ShadowCoreBridge` method, or live-WAN `Degraded` placeholder.
   - Every network plane, transport, cryptographic primitive, server daemon, and Android UI control must be 100% genuinely functional end-to-end.
2. **Never Remove Features to Hide Defects:**
   - Never delete, disable, or simplify away a designed capability to resolve a bug, warning, or test failure. Fix the root cause and complete the full real-world implementation.
3. **Full Multi-VM Check-Up & Debug Log Inspection Required:**
   - Every screen, button, text field, chip, switch, dialog/sheet, and Android OS lifecycle transition (Home button -> return, Recents / `FLAG_SECURE`, Screen Off/On + active call exemption, system picker exemption, screen rotation, Wi-Fi <-> Mobile roaming circuit purge, process death / cold restart, locked spooler capture + unlock drain, USB lock-screen trap, 3-slot deniability, camouflage, Panic Wipe forensic zero-residue) must be verified end-to-end across multiple live QEMU Android virtual machines (`emulator-5554`, `emulator-5556`, `emulator-5558` — NEVER touch physical USB devices).
   - During testing, inspect Debug-mode structured traces (`PiristuTrace` / `logcat`) and server logs for EVERY action to catch swallowed exceptions, UI freezes/ANRs, or silent desyncs, and repeat the fix-rebuild-retest cycle until **0 issues remain**.
   - Also verify the R8-minified Release APK (`ZERO_GMS_MATCHES=0`, 3-ABI stripped 16 KB aligned, zero debug log leakage).
4. **Hardening & Supply-Chain Invariants:**
   - Keep `#![forbid(unsafe_code)]` on all non-FFI/memlock crates, zero production `unwrap()`/`expect()`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo deny check`, ProVerif formal proofs, libFuzzer targets, and Zero-GMS / Zero-FCM Android builds.
