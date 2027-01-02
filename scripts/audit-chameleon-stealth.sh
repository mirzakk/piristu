#!/usr/bin/env bash
# Automated Zero-Brand & Zero-GMS Forensic Audit Gate for Chameleon APKs (Linux/macOS)
set -euo pipefail

APK_PATH="${1:?Usage: audit-chameleon-stealth.sh <path-to-chameleon-release.apk>}"
NDK_ROOT="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
LLVM_NM=""
if [[ -n "${NDK_ROOT}" ]]; then
  LLVM_NM="$(find "${NDK_ROOT}/toolchains/llvm/prebuilt" -maxdepth 3 -name llvm-nm 2>/dev/null | head -n 1 || true)"
fi
AAPT2="$(command -v aapt2 || true)"

python3 - "${APK_PATH}" "${LLVM_NM}" "${AAPT2}" <<'PY'
import os, re, subprocess, sys, tempfile, zipfile

apk_path, llvm_nm, aapt2 = sys.argv[1], sys.argv[2], sys.argv[3]
BRAND_PATTERNS = [
    re.compile(rb"piristu", re.IGNORECASE),
    re.compile(rb"org[./_]shadow", re.IGNORECASE),
    re.compile(rb"java_org_shadow", re.IGNORECASE),
    re.compile(rb"shadow_ffi", re.IGNORECASE),
    re.compile(rb"shadow_forensic", re.IGNORECASE),
    re.compile(rb"shadow-qr://", re.IGNORECASE),
    re.compile(rb"shadow://", re.IGNORECASE),
    re.compile(rb"piristu://", re.IGNORECASE),
]
GMS_PATTERNS = [
    re.compile(rb"com/google/android/gms"),
    re.compile(rb"com/google/firebase"),
]

brand_leaks, gms_leaks, abis = [], [], []

def scan_blob(label, data):
    for pat in BRAND_PATTERNS:
        for m in pat.finditer(data):
            ctx = data[max(0, m.start() - 24):min(len(data), m.end() + 24)]
            brand_leaks.append(f"{label}: {ctx!r}")
            if len(brand_leaks) >= 25:
                return
    for tok in (b"p\x00i\x00r\x00i\x00s\x00t\x00u\x00", b"o\x00r\x00g\x00.\x00s\x00h\x00a\x00d\x00o\x00w\x00", b"s\x00h\x00a\x00d\x00o\x00w\x00_\x00f\x00f\x00i\x00"):
        idx = data.lower().find(tok)
        if idx != -1:
            brand_leaks.append(f"{label}[utf16]: offset={idx}")

with zipfile.ZipFile(apk_path, "r") as z:
    for name in z.namelist():
        nb = name.encode("utf-8", "ignore")
        for pat in BRAND_PATTERNS:
            if pat.search(nb):
                brand_leaks.append(f"zip_path: {name}")
        if name.startswith("lib/") and name.endswith(".so"):
            abis.append(name)
        if name in ("AndroidManifest.xml", "resources.arsc") or name.endswith(".dex"):
            data = z.read(name)
            scan_blob(name, data)
            if name.endswith(".dex"):
                for gp in GMS_PATTERNS:
                    if gp.search(data):
                        gms_leaks.append(f"{name}: {gp.pattern!r}")
                if b"PiristuTrace" in data:
                    brand_leaks.append(f"{name}: PiristuTrace debug tag found in Release DEX!")

    if aapt2 and os.path.exists(aapt2):
        out = subprocess.check_output([aapt2, "dump", "xmltree", apk_path, "--file", "AndroidManifest.xml"], stderr=subprocess.STDOUT)
        scan_blob("aapt2_manifest", out)

    ANDROIDX_JETPACK_SOS = {"libandroidx.graphics.path.so", "libimage_processing_util_jni.so", "libsurface_util_jni.so"}
    if llvm_nm and os.path.exists(llvm_nm):
        with tempfile.TemporaryDirectory() as td:
            app_so_count = 0
            for so_name in abis:
                base = os.path.basename(so_name)
                so_dst = os.path.join(td, base)
                with open(so_dst, "wb") as f:
                    f.write(z.read(so_name))
                nm_out = subprocess.check_output([llvm_nm, "-D", "--defined-only", so_dst], text=True, stderr=subprocess.STDOUT)
                exported = [line.split()[-1] for line in nm_out.splitlines() if line.strip()]
                if base in ANDROIDX_JETPACK_SOS:
                    bad_syms = [s for s in exported if "shadow" in s.lower() or "piristu" in s.lower()]
                    if bad_syms:
                        brand_leaks.append(f"elf_exports[{so_name}]: {bad_syms[:10]}")
                else:
                    app_so_count += 1
                    bad_syms = [s for s in exported if "shadow" in s.lower() or "piristu" in s.lower() or s.startswith("Java_")]
                    if bad_syms:
                        brand_leaks.append(f"elf_exports[{so_name}]: {bad_syms[:10]}")
                    if "JNI_OnLoad" not in exported:
                        brand_leaks.append(f"elf_exports[{so_name}]: missing JNI_OnLoad!")
            if app_so_count < 3:
                brand_leaks.append(f"elf_exports: expected 3 app ABI .so libraries, found {app_so_count}")

print(f"CHAMELEON_STEALTH_AUDIT apk={os.path.basename(apk_path)} ZERO_BRAND_LEAKS={len(brand_leaks)} ZERO_GMS_MATCHES={len(gms_leaks)} ABIS={sorted(abis)}")
for leak in brand_leaks[:20]:
    print(f"  [BRAND_LEAK] {leak}")
for g in gms_leaks[:10]:
    print(f"  [GMS_LEAK] {g}")

if brand_leaks or gms_leaks or len(abis) < 3:
    sys.exit(1)
PY
