---
trigger: always_on
description: Permanent Piristu (SHADOW-OMEGA) zero-scaffold, zero-feature-removal, and multi-VM debug-traced full-checkup engineering policy.
---

# Piristu Zero-Scaffold & 100% Functional Policy

1. **Zero Scaffolds / Zero "Planned" Features:** Never leave any plane, transport, FFI command, `ShadowCoreBridge` method, or UI control as a `SCAFFOLD`, in-memory-only stub, `Degraded` placeholder, or "planned for v1.x". Every capability in the codebase must be 100% live and functional.
2. **Never Delete Features to Fix Issues:** Never strip out a feature to clear a defect, warning, or test failure. Always complete and harden the real functionality.
3. **Mandatory Multi-VM Real-Human Check-Up + Debug Log Inspection:** Before declaring completion on feature or release work, test every button, text field, dialog, network plane, and Android lifecycle transition (Home->return, Recents, Screen Off/On, call exemption, picker exemption, rotation, roaming, process death, locked spooler, camouflage, 3-slot deniability, Panic Wipe) across multiple QEMU Android VMs (`-s emulator-555X` only; never target physical devices), inspecting Debug-build traces & server outputs for every action, fixing every defect found, and re-testing until 0 issues remain. Also verify R8 Release APK integrity and zero debug leakage.
