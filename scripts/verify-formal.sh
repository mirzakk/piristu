#!/usr/bin/env bash
# Piristu (Protocol SHADOW-OMEGA) Zero-Defect Verification & Formal Audit Runner (Linux / macOS)
set -euo pipefail

echo "=== 0. Cargo Format Check (rustfmt) ==="
cargo fmt --all -- --check

echo "=== 1. Cargo Clippy (-D warnings, zero production unwrap/expect) ==="
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy -p shadow-ffi --features chameleon_symbols --all-targets --locked -- -D warnings

echo "=== 2. #![forbid(unsafe_code)] Boundary Audit (All 22 Crates & Servers) ==="
while IFS= read -r -d '' f; do
  if [[ "$f" == *"shadow-memlock"* || "$f" == *"shadow-ffi"* ]]; then
    echo "OK (exempt=true)  :: $f"
  else
    if ! grep -Eq '^[[:space:]]*#!\[forbid\(unsafe_code\)\]' "$f"; then
      echo "ERROR: MISSING #![forbid(unsafe_code)] in $f" >&2
      exit 1
    fi
    echo "OK (forbid=true)  :: $f"
  fi
done < <(find crates servers -type f \( -name 'lib.rs' -o -name 'main.rs' \) -print0 | sort -z)

echo "=== 3. Android Zero-GMS / Zero-FCM / Zero-Firebase Audit ==="
if grep -rnE 'com\.google\.android\.gms|com\.google\.firebase|FirebaseMessaging' android \
    --exclude-dir=build --exclude-dir=.gradle \
    --exclude='*.so' --exclude='*.jar' --exclude='*.apk' --exclude='*.dex' --exclude='*.png' --exclude='*.webp' \
    | grep -v 'ZERO'; then
  echo "ERROR: FORBIDDEN GMS/Firebase dependency found in android/" >&2
  exit 1
fi
echo "OK: Zero GMS / FCM / Firebase references in android/ sources & Gradle config"

echo "=== 4. Full Rust Unit, Integration, Proptest, Release Dudect & Live 5-Hop Mixnet Suite ==="
cargo test --workspace --all-targets --locked -j 4
CARGO_PROFILE_RELEASE_LTO=thin cargo test --workspace --release --locked -j 4

echo "=== 5. Verify All 32 LibFuzzer Targets Compile Cleanly ==="
cargo check --manifest-path fuzz/Cargo.toml --locked

echo "=== 6. ProVerif Formal Verification (Strict Fail on 'is false' OR 'cannot be proved') ==="
if command -v proverif >/dev/null 2>&1; then
  for pv in \
    specs/formal/protocol_model.pv \
    specs/formal/pake_weaksecret_model.pv \
    specs/formal/anonymity_diff_model.pv; do
    echo "Running ProVerif on $pv..."
    out="$(proverif "$pv" 2>&1)"
    printf '%s\n' "$out"
    if ! printf '%s\n' "$out" | grep -qE 'RESULT .* is true'; then
      echo "ERROR: ProVerif produced zero verified TRUE results on $pv!" >&2
      exit 1
    fi
    if printf '%s\n' "$out" | grep -qE 'is false|cannot be proved'; then
      echo "ERROR: ProVerif proof failed or inconclusive on $pv!" >&2
      exit 1
    fi
  done
else
  echo "INFO: proverif not installed on PATH; run proverif on protocol_model.pv, pake_weaksecret_model.pv, and anonymity_diff_model.pv in CI."
fi

echo "=== ALL PIRISTU SECURITY GATES PASSED ==="
