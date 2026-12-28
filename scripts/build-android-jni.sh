#!/usr/bin/env bash
# Reproducible 3-ABI Linux/macOS CI Cross-Compilation & Strip Script for `shadow-ffi`
set -euo pipefail

API_LEVEL="${API_LEVEL:-28}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
JNILIBS="${REPO_ROOT}/android/app/src/main/jniLibs"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1735689600}"

NDK_ROOT="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [[ -z "${NDK_ROOT}" ]]; then
  echo "ERROR: ANDROID_NDK_HOME is not set" >&2
  exit 1
fi

HOST_TAG="linux-x86_64"
if [[ "$(uname -s)" == "Darwin" ]]; then
  HOST_TAG="darwin-x86_64"
fi
NDK_BIN="${NDK_ROOT}/toolchains/llvm/prebuilt/${HOST_TAG}/bin"
STRIP_BIN="${NDK_BIN}/llvm-strip"
OBJCOPY_BIN="${NDK_BIN}/llvm-objcopy"
CARGO_HOME_DIR="${CARGO_HOME:-${HOME}/.cargo}"
RUSTUP_HOME_DIR="${RUSTUP_HOME:-${HOME}/.rustup}"
REMAP_FLAGS="--remap-path-prefix=${REPO_ROOT}=/shadow-src --remap-path-prefix=${CARGO_HOME_DIR}=/cargo-home --remap-path-prefix=${RUSTUP_HOME_DIR}=/rustup-home -C link-arg=-Wl,--build-id=none -C link-arg=-Wl,-z,relro,-z,now"

if [[ ! -x "${STRIP_BIN}" ]]; then
  echo "ERROR: llvm-strip not found at ${STRIP_BIN}" >&2
  exit 1
fi

cd "${REPO_ROOT}"

build_abi() {
  local target="$1"
  local abi="$2"
  local clang_prefix="$3"
  local target_upper
  target_upper="$(echo "${target}" | tr 'a-z-' 'A-Z_')"
  local target_under
  target_under="$(echo "${target}" | tr '-' '_')"

  local abi_flags="${REMAP_FLAGS}"
  if [[ "${abi}" == "arm64-v8a" || "${abi}" == "x86_64" ]]; then
    abi_flags="${abi_flags} -C link-arg=-Wl,-z,max-page-size=16384"
  fi
  export "CARGO_TARGET_${target_upper}_LINKER=${NDK_BIN}/${clang_prefix}-clang"
  export "CC_${target_under}=${NDK_BIN}/${clang_prefix}-clang"
  export "CXX_${target_under}=${NDK_BIN}/${clang_prefix}-clang++"
  export "AR_${target_under}=${NDK_BIN}/llvm-ar"
  export "CARGO_TARGET_${target_upper}_RUSTFLAGS=${abi_flags}"

  echo "==> Building ${target} (${abi})..."
  cargo build --release --locked -p shadow-ffi --target "${target}"

  local target_dir="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
  mkdir -p "${JNILIBS}/${abi}"
  cp -f "${target_dir}/${target}/release/libshadow_ffi.so" "${JNILIBS}/${abi}/libshadow_ffi.so"
  "${STRIP_BIN}" --strip-unneeded "${JNILIBS}/${abi}/libshadow_ffi.so"
  if [[ -x "${OBJCOPY_BIN}" ]]; then
    "${OBJCOPY_BIN}" --remove-section=.comment "${JNILIBS}/${abi}/libshadow_ffi.so"
  fi
  ls -lh "${JNILIBS}/${abi}/libshadow_ffi.so"
}

build_abi "aarch64-linux-android" "arm64-v8a" "aarch64-linux-android${API_LEVEL}"
build_abi "armv7-linux-androideabi" "armeabi-v7a" "armv7a-linux-androideabi${API_LEVEL}"
build_abi "x86_64-linux-android" "x86_64" "x86_64-linux-android${API_LEVEL}"

echo "All 3 Android ABIs built & stripped reproducibly."
