#!/usr/bin/env bash
# Piristu — 1-Command Android APK Alignment, Signing (v2+v3) & Verification Helper (Linux / macOS)
# Signs `app-release-unsigned.apk` (or a downloaded `piristu-*-android-release-unsigned.apk`)
# so Android 9+ (API 28+) installs it cleanly without `INSTALL_PARSE_FAILED_NO_CERTIFICATES`.
#
# Usage:
#   ./scripts/sign-apk.sh [input_unsigned.apk] [output_signed.apk] [keystore.jks]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INPUT_APK="${1:-${REPO_ROOT}/android/app/build/outputs/apk/standard/release/app-standard-release-unsigned.apk}"
if [[ ! -f "${INPUT_APK}" ]]; then
  echo "ERROR: Unsigned APK not found at ${INPUT_APK}" >&2
  echo "Build it first with './gradlew :app:assembleStandardRelease' or pass the APK path as arg 1." >&2
  exit 1
fi

DEFAULT_OUT="${INPUT_APK%-unsigned.apk}-signed.apk"
if [[ "${DEFAULT_OUT}" == "${INPUT_APK}" ]]; then
  DEFAULT_OUT="${INPUT_APK%.apk}-signed.apk"
fi
OUT_APK="${2:-${DEFAULT_OUT}}"
KEYSTORE_PATH="${3:-${SHADOW_KEYSTORE_PATH:-${HOME}/.piristu-release.jks}}"
KEY_ALIAS="${SHADOW_KEY_ALIAS:-piristu_release}"

SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
if [[ -z "${SDK_ROOT}" ]]; then
  for cand in "${HOME}/Android/Sdk" "${HOME}/Library/Android/sdk"; do
    if [[ -d "${cand}/build-tools" ]]; then
      SDK_ROOT="${cand}"
      break
    fi
  done
fi
if [[ -z "${SDK_ROOT}" || ! -d "${SDK_ROOT}/build-tools" ]]; then
  echo "ERROR: Android SDK build-tools not found. Set ANDROID_SDK_ROOT." >&2
  exit 1
fi

BT_DIR="$(ls -d "${SDK_ROOT}/build-tools/"* | sort -V | tail -n 1)"
ZIPALIGN="${BT_DIR}/zipalign"
APKSIGNER="${BT_DIR}/apksigner"

STORE_PASS="${SHADOW_KEYSTORE_PASS:-}"
KEY_PASS="${SHADOW_KEY_PASS:-}"
if [[ -z "${STORE_PASS}" ]]; then
  read -r -s -p "Enter keystore password (min 6 chars): " STORE_PASS
  echo ""
fi
KEY_PASS="${KEY_PASS:-${STORE_PASS}}"
export STORE_PASS KEY_PASS
if [[ "${#STORE_PASS}" -lt 6 ]]; then
  echo "ERROR: Keystore password must be at least 6 characters." >&2
  exit 1
fi

if [[ ! -f "${KEYSTORE_PATH}" ]]; then
  echo "Generating personal RSA-4096 Android signing keystore at ${KEYSTORE_PATH} ..."
  (
    umask 077
    keytool -genkeypair -v \
      -keystore "${KEYSTORE_PATH}" \
      -storetype PKCS12 \
      -alias "${KEY_ALIAS}" \
      -keyalg RSA -keysize 4096 -validity 10000 \
      -storepass:env STORE_PASS -keypass:env KEY_PASS \
      -dname "CN=Piristu Personal Release, OU=Local Signing, O=Piristu, C=XX"
  )
  chmod 600 "${KEYSTORE_PATH}"
fi

ALIGNED_TMP="${OUT_APK}.aligned.tmp"
trap 'rm -f "${ALIGNED_TMP}" "${OUT_APK}.idsig"' EXIT

echo "1/3 Aligning APK (16 KB page-aligned native .so for Android 15/16)..."
"${ZIPALIGN}" -P 16 -f 4 "${INPUT_APK}" "${ALIGNED_TMP}"

echo "2/3 Signing APK with APK Signature Scheme v2 + v3 (minSdk 28)..."
"${APKSIGNER}" sign \
  --ks "${KEYSTORE_PATH}" \
  --ks-key-alias "${KEY_ALIAS}" \
  --ks-pass "env:STORE_PASS" \
  --key-pass "env:KEY_PASS" \
  --v1-signing-enabled false \
  --v2-signing-enabled true \
  --v3-signing-enabled true \
  --min-sdk-version 28 \
  --out "${OUT_APK}" \
  "${ALIGNED_TMP}"

echo "3/3 Verifying APK signatures (API 28+ v2 & v3)..."
"${APKSIGNER}" verify --min-sdk-version 28 --verbose "${OUT_APK}"

echo ""
echo "SUCCESS! Phone-installable signed APK ready: ${OUT_APK}"
sha256sum "${OUT_APK}" || shasum -a 256 "${OUT_APK}"
