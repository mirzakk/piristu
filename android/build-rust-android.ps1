# Reproducible 3-ABI Rust -> Android NDK Cross-Compilation & Strip Script for `shadow-ffi`
# Builds arm64-v8a, armeabi-v7a, AND x86_64 with `--release --locked`, path remapping,
# SOURCE_DATE_EPOCH, pinned NDK toolchain, and `llvm-strip --strip-unneeded`!

param(
    [string[]]$Targets = @(
        "aarch64-linux-android",
        "armv7-linux-androideabi",
        "x86_64-linux-android"
    ),
    [int]$ApiLevel = 28,
    [string]$PinnedNdkVersion = "28.2.13676358"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$JniLibs = Join-Path $PSScriptRoot "app\src\main\jniLibs"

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
    Write-Host "Using Android NDK LLVM toolchain at $ndkBin" -ForegroundColor Cyan

    # Reproducible build environment: deterministic timestamps & stripped host filesystem paths
    if (-not $env:SOURCE_DATE_EPOCH) {
        $env:SOURCE_DATE_EPOCH = "1735689600"
    }
    $cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE ".cargo" }
    $rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $env:USERPROFILE ".rustup" }
    $targetRemap = if ($env:CARGO_TARGET_DIR) { " --remap-path-prefix=$($env:CARGO_TARGET_DIR)=/shadow-target" } else { "" }
    $baseFlags = "--remap-path-prefix=$RepoRoot=/shadow-src --remap-path-prefix=$cargoHome=/cargo-home --remap-path-prefix=$rustupHome=/rustup-home$targetRemap -C link-arg=-Wl,--build-id=none -C link-arg=-Wl,-z,relro,-z,now"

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

        Write-Host "Building reproducible libshadow_ffi.so for $t ($($meta.Abi))..." -ForegroundColor Cyan
        cargo build --release --locked -p shadow-ffi --target $t
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

        $targetBase = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $RepoRoot "target" }
        $srcSo = Join-Path $targetBase "$t\release\libshadow_ffi.so"
        $destDir = Join-Path $JniLibs $meta.Abi
        New-Item -ItemType Directory -Force -Path $destDir | Out-Null
        $destSo = Join-Path $destDir "libshadow_ffi.so"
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
        Write-Host "  -> $($meta.Abi)/libshadow_ffi.so stripped & .comment removed ($sz bytes)" -ForegroundColor Green
    }
    Write-Host "All $($Targets.Count) ABIs built & stripped cleanly into $JniLibs" -ForegroundColor Green
} finally {
    Pop-Location
}
