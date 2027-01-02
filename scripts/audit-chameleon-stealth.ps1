# Automated Zero-Brand & Zero-GMS Forensic Audit Gate for Chameleon APKs (Windows PowerShell)
# Scans AndroidManifest.xml (binary + aapt2), ZIP entry paths, resources.arsc, ALL classes*.dex
# string pools, and llvm-nm -D dynamic exports of every embedded .so library!
# Fails with non-zero exit code unless ZERO_BRAND_LEAKS=0 AND ZERO_GMS_MATCHES=0!

param(
    [Parameter(Mandatory = $true)]
    [string]$ApkPath
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path $ApkPath)) {
    throw "APK not found: $ApkPath"
}

$ndkBin = $null
$ndkBase = Join-Path $env:LOCALAPPDATA "Android\Sdk\ndk"
if ($env:ANDROID_NDK_HOME -and (Test-Path $env:ANDROID_NDK_HOME)) {
    $cand = Join-Path $env:ANDROID_NDK_HOME "toolchains\llvm\prebuilt\windows-x86_64\bin"
    if (Test-Path $cand) { $ndkBin = $cand }
}
if (-not $ndkBin -and (Test-Path $ndkBase)) {
    $latest = Get-ChildItem $ndkBase -Directory | Sort-Object { try { [version]$_.Name } catch { [version]"0.0.0.0" } } -Descending | Select-Object -First 1
    if ($latest) {
        $cand = Join-Path $latest.FullName "toolchains\llvm\prebuilt\windows-x86_64\bin"
        if (Test-Path $cand) { $ndkBin = $cand }
    }
}
$llvmNm = if ($ndkBin -and (Test-Path (Join-Path $ndkBin "llvm-nm.exe"))) { Join-Path $ndkBin "llvm-nm.exe" } else { "" }

$bt = Get-ChildItem (Join-Path $env:LOCALAPPDATA "Android\Sdk\build-tools") -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
$aapt2 = if ($bt -and (Test-Path (Join-Path $bt.FullName "aapt2.exe"))) { Join-Path $bt.FullName "aapt2.exe" } else { "" }

@'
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
# Note: exclude benign AndroidX/Material UI shadow properties like "ambientShadowColor", "spotShadowColor",
# "outlineAmbientShadowColor", "shadowElevation", "setShadowLayer", "dropShadow" which are standard Android UI APIs!
BENIGN_UI_SHADOW = re.compile(rb"(ambient|spot|elevation|outline|drop|layer|paint|box|card|key|text|draw|render|surface)shadow|shadow(color|elevation|radius|dx|dy|layer|alpha|bitmap|offset|drawable|size|bounds|clip|view)", re.IGNORECASE)
GMS_PATTERNS = [
    re.compile(rb"com/google/android/gms"),
    re.compile(rb"com/google/firebase"),
]

brand_leaks = []
gms_leaks = []
abis = []

def scan_blob(label, data):
    for pat in BRAND_PATTERNS:
        for m in pat.finditer(data):
            ctx = data[max(0, m.start() - 24):min(len(data), m.end() + 24)]
            brand_leaks.append(f"{label}: {ctx!r}")
            if len(brand_leaks) >= 25:
                return
    # Also scan UTF-16LE (Android binary XML & resources.arsc strings!)
    for tok in (b"p\x00i\x00r\x00i\x00s\x00t\x00u\x00", b"o\x00r\x00g\x00.\x00s\x00h\x00a\x00d\x00o\x00w\x00", b"s\x00h\x00a\x00d\x00o\x00w\x00_\x00f\x00f\x00i\x00"):
        idx = data.lower().find(tok)
        if idx != -1:
            brand_leaks.append(f"{label}[utf16]: offset={idx} tok={tok!r}")

with zipfile.ZipFile(apk_path, "r") as z:
    for name in z.namelist():
        nb = name.encode("utf-8", "ignore")
        for pat in BRAND_PATTERNS:
            if pat.search(nb):
                brand_leaks.append(f"zip_path: {name}")
        if name.startswith("lib/") and name.endswith(".so"):
            abis.append(name)
            if "shadow" in name.lower() or "piristu" in name.lower():
                brand_leaks.append(f"so_name: {name}")
        if name in ("AndroidManifest.xml", "resources.arsc") or name.endswith(".dex"):
            data = z.read(name)
            scan_blob(name, data)
            if name.endswith(".dex"):
                for gp in GMS_PATTERNS:
                    if gp.search(data):
                        gms_leaks.append(f"{name}: {gp.pattern!r}")
                if b"PiristuTrace" in data:
                    brand_leaks.append(f"{name}: PiristuTrace debug tag found in Release DEX!")

    # Verify aapt2 decoded manifest has ZERO brand leaks
    if aapt2 and os.path.exists(aapt2):
        out = subprocess.check_output([aapt2, "dump", "xmltree", apk_path, "--file", "AndroidManifest.xml"], stderr=subprocess.STDOUT)
        scan_blob("aapt2_manifest", out)

    # Verify llvm-nm -D on every .so has ZERO shadow/piristu exports, and our app Rust .so exports ONLY JNI_OnLoad/JNI_OnUnload!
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
'@ | python - $ApkPath $llvmNm $aapt2
exit $LASTEXITCODE
