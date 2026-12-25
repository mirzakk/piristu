---
name: Feature or Protocol Proposal
about: Suggest an enhancement, transport adapter, or security hardening improvement
title: "[Proposal]: "
labels: enhancement
---

## Summary
Describe the feature, transport, or hardening improvement clearly.

## Threat Model & Security Impact
- Which threat-model class in `specs/THREAT_MODEL.md` does this improve?
- Does it preserve `#![forbid(unsafe_code)]`, zero production `unwrap`/`expect`, Zero-GMS, and uniform `4096 B` wire framing?

## Proposed Design
Outline affected crates, wire/vault schema compatibility, and verification strategy (unit tests, fuzz target, ProVerif model).
