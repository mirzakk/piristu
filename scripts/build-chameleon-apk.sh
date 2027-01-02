#!/usr/bin/env bash
# One-Command Polymorphic Chameleon Zero-Brand APK Builder (Linux/macOS)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BASE_FLAVOR="${BASE_FLAVOR:-chameleonCalc}"
APP_ID="${CHAMELEON_APP_ID:-}"
APP_LABEL="${CHAMELEON_LABEL:-}"
LIB_NAME="${CHAMELEON_LIB_NAME:-}"
VERSION_NAME="${CHAMELEON_VERSION_NAME:-}"
SLAB_MIB="${CHAMELEON_SLAB_MIB:-16}"
SKIP_JNI_BUILD="${SKIP_JNI_BUILD:-0}"

if [[ "${BASE_FLAVOR}" == "chameleonCalc" ]]; then
  APP_ID="${APP_ID:-com.localtools.numpad}"
  APP_LABEL="${APP_LABEL:-Calculator}"
  LIB_NAME="${LIB_NAME:-numpad_math}"
  VERSION_NAME="${VERSION_NAME:-2.4.1}"
else
  APP_ID="${APP_ID:-com.localtools.jotpad}"
  APP_LABEL="${APP_LABEL:-Notes}"
  LIB_NAME="${LIB_NAME:-notes_idx}"
  VERSION_NAME="${VERSION_NAME:-3.1.0}"
fi

for v in "${APP_ID}" "${APP_LABEL}" "${LIB_NAME}"; do
  if echo "${v}" | grep -Eiq 'piristu|shadow'; then
    echo "ERROR: Polymorphic Chameleon parameter '${v}' contains forbidden brand token!" >&2
    exit 1
  fi
done

FLAVOR_JNI_DIR="${REPO_ROOT}/android/app/src/${BASE_FLAVOR}/jniLibs"
if [[ "${SKIP_JNI_BUILD}" != "1" ]]; then
  rm -rf "${FLAVOR_JNI_DIR}"
  CHAMELEON_SYMBOLS=1 NATIVE_LIB_BASENAME="${LIB_NAME}" OUTPUT_JNILIBS_DIR="${FLAVOR_JNI_DIR}" \
    bash "${REPO_ROOT}/scripts/build-android-jni.sh"
fi

FLAVOR_CAP="$(echo "${BASE_FLAVOR:0:1}" | tr '[:lower:]' '[:upper:]')${BASE_FLAVOR:1}"
(
  cd "${REPO_ROOT}/android"
  ./gradlew ":app:assemble${FLAVOR_CAP}Release" --no-daemon \
    "-PchameleonAppId=${APP_ID}" \
    "-PchameleonLabel=${APP_LABEL}" \
    "-PchameleonLibName=${LIB_NAME}" \
    "-PchameleonVersionName=${VERSION_NAME}" \
    "-PchameleonSlabMib=${SLAB_MIB}"
)

BUILT_APK="$(find "${REPO_ROOT}/android/app/build/outputs/apk/${BASE_FLAVOR}/release" -maxdepth 1 -name '*.apk' | head -n 1)"
if [[ -z "${BUILT_APK}" ]]; then
  echo "ERROR: Built Chameleon APK not found" >&2
  exit 1
fi

bash "${REPO_ROOT}/scripts/audit-chameleon-stealth.sh" "${BUILT_APK}"
echo "CHAMELEON_BUILD_READY: ${BUILT_APK}"
