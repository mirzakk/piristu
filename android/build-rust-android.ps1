# Reproducible 3-ABI Rust -> Android NDK Cross-Compilation & Strip Script for `shadow-ffi`
# Supports BOTH `standard` (`libshadow_ffi.so` -> `src/standard/jniLibs`) AND polymorphic
# Chameleon zero-brand builds (`-ChameleonMode -NativeLibBasename numpad_math -OutputJniLibsDir ...`)
# with `--features chameleon_symbols`, `chameleon_exports.map` (ONLY `JNI_OnLoad`/`JNI_OnUnload`!),
# neutral path remapping (`/src`, `/cargo`, `/rustup`), 16 KB alignment, `RELRO+BIND_NOW`, and strip!

param(
    [string[]]$Targets = @(
        "aarch64-linux-android",
        "armv7-linux-androideabi",
        "x86_64-linux-android"
    ),
    [int]$ApiLevel = 28,
    [string]$PinnedNdkVersion = "28.2.13676358",
    [string]$NativeLibBasename = "",
    [string]$OutputJniLibsDir = "",
    [switch]$ChameleonMode
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot

if (-not $NativeLibBasename) {
    $NativeLibBasename = if ($env:NATIVE_LIB_BASENAME) { $env:NATIVE_LIB_BASENAME } else { "shadow_ffi" }
}
if ($env:CHAMELEON_SYMBOLS -eq "1") {
    $ChameleonMode = $true
}
if (-not $OutputJniLibsDir) {
    if ($env:OUTPUT_JNILIBS_DIR) {
        $OutputJniLibsDir = $env:OUTPUT_JNILIBS_DIR
    } elseif ($ChameleonMode) {
        $OutputJniLibsDir = Join-Path $PSScriptRoot "app\src\chameleonCalc\jniLibs"
    } else {
        $OutputJniLibsDir = Join-Path $PSScriptRoot "app\src\standard\jniLibs"
    }
}
$JniLibs = $OutputJniLibsDir

$AbiMap = @{
    "aarch64-linux-android"   = @{ Abi = "arm64-v8a";    ClangPrefix = "aarch64-linux-android$ApiLevel" }
    "armv7-linux-androideabi" = @{ Abi = "armeabi-v7a";  ClangPrefix = "armv7a-linux-androideabi$ApiLevel" }
    "x86_64-linux-android"    = @{ Abi = "x86_64";       ClangPrefix = "x86_64-linux-android$ApiLevel" }
}

function Resolve-NdkBin {
    if ($env:ANDROID_NDK_HOME -and (Test-Path $env:ANDROID_NDK_HOME)) {
        $cand = Join-Path $env:ANDROID_NDK_HOME "toolchains\llvm\prebuilt\windows-x86_64\bin"
        if (Test-Path $cand) { return $cand }
    }
    $ndkBase = Join-Path $env:LOCALAPPDATA "Android\Sdk\ndk"
    if (Test-Path $ndkBase) {
        $pinned = Join-Path $ndkBase $PinnedNdkVersion
        if (Test-Path $pinned) {
            $cand = Join-Path $pinned "toolchains\llvm\prebuilt\windows-x86_64\bin"
            if (Test-Path $cand) { return $cand }
        }
        $latest = Get-ChildItem $ndkBase -Directory | Sort-Object { try { [version]$_.Name } catch { [version]"0.0.0.0" } } -Descending | Select-Object -First 1
        if ($latest) {
            $cand = Join-Path $latest.FullName "toolchains\llvm\prebuilt\windows-x86_64\bin"
            if (Test-Path $cand) { return $cand }
        }
    }
    throw "Android NDK not found. Set ANDROID_NDK_HOME or install NDK $PinnedNdkVersion via Android SDK Manager."
}

Push-Location $RepoRoot
try {
    $ndkBin = Resolve-NdkBin
    $stripExe = Join-Path $ndkBin "llvm-strip.exe"
    $objcopyExe = Join-Path $ndkBin "llvm-objcopy.exe"
    if (-not (Test-Path $stripExe)) {
        throw "Required llvm-strip.exe not found at $stripExe"
    }
    Write-Host "Using Android NDK LLVM toolchain at $ndkBin (ChameleonMode=$ChameleonMode, Lib=lib$NativeLibBasename.so)" -ForegroundColor Cyan

    if (-not $env:SOURCE_DATE_EPOCH) {
        $env:SOURCE_DATE_EPOCH = "1735689600"
    }
    $cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE ".cargo" }
    $rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $env:USERPROFILE ".rustup" }
    $srcAlias = if ($ChameleonMode) { "/src" } else { "/shadow-src" }
    $tgtAlias = if ($ChameleonMode) { "/target" } else { "/shadow-target" }
    $targetRemap = if ($env:CARGO_TARGET_DIR) { " --remap-path-prefix=$($env:CARGO_TARGET_DIR)=$tgtAlias" } else { "" }

    $exportsMap = (Join-Path $RepoRoot "crates\shadow-ffi\chameleon_exports.map") -replace "\\", "/"
    $baseFlags = "--remap-path-prefix=$RepoRoot=$srcAlias --remap-path-prefix=$cargoHome=/cargo-home --remap-path-prefix=$rustupHome=/rustup-home$targetRemap -C link-arg=-Wl,--build-id=none -C link-arg=-Wl,-z,relro,-z,now"

    foreach ($t in $Targets) {
        $meta = $AbiMap[$t]
        $targetUpper = ($t -replace "-", "_").ToUpperInvariant()
        $targetUnderscore = $t -replace "-", "_"
        $clang = Join-Path $ndkBin "$($meta.ClangPrefix)-clang.cmd"
        $clangxx = Join-Path $ndkBin "$($meta.ClangPrefix)-clang++.cmd"
        $ar = Join-Path $ndkBin "llvm-ar.exe"

        $abiFlags = if ($meta.Abi -in @("arm64-v8a", "x86_64")) {
            "$baseFlags -C link-arg=-Wl,-z,max-page-size=16384"
        } else {
            $baseFlags
        }
        Set-Item -Path "Env:CARGO_TARGET_${targetUpper}_LINKER" -Value $clang
        Set-Item -Path "Env:CC_${targetUnderscore}" -Value $clang
        Set-Item -Path "Env:CXX_${targetUnderscore}" -Value $clangxx
        Set-Item -Path "Env:AR_${targetUnderscore}" -Value $ar
        Set-Item -Path "Env:CARGO_TARGET_${targetUpper}_RUSTFLAGS" -Value $abiFlags

        Write-Host "Building reproducible lib$NativeLibBasename.so for $t ($($meta.Abi))..." -ForegroundColor Cyan
        if ($ChameleonMode) {
            # Pass version-script & soname via `cargo rustc --` so polymorphic Chameleon flavors share 100%
            # of compiled dependencies and only re-link the final cdylib!
            cargo rustc --release --locked -p shadow-ffi --lib --features chameleon_symbols --target $t -- `
                "-C" "link-arg=-Wl,--version-script=$exportsMap" `
                "-C" "link-arg=-Wl,-soname,lib$NativeLibBasename.so"
        } else {
            cargo build --release --locked -p shadow-ffi --target $t
        }
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

        $targetBase = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $RepoRoot "target" }
        $srcSo = Join-Path $targetBase "$t\release\libshadow_ffi.so"
        $destDir = Join-Path $JniLibs $meta.Abi
        New-Item -ItemType Directory -Force -Path $destDir | Out-Null
        $destSo = Join-Path $destDir "lib$NativeLibBasename.so"
        Copy-Item -Force $srcSo $destSo

        if (Test-Path $stripExe) {
            & $stripExe --strip-unneeded $destSo
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        if (Test-Path $objcopyExe) {
            & $objcopyExe --remove-section=.comment $destSo
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        $sz = (Get-Item $destSo).Length
        Write-Host "  -> $($meta.Abi)/lib$NativeLibBasename.so stripped & .comment removed ($sz bytes)" -ForegroundColor Green
    }
    Write-Host "All $($Targets.Count) ABIs built & stripped cleanly into $JniLibs" -ForegroundColor Green
} finally {
    Pop-Location
}
