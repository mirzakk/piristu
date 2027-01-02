# Piristu — 1-Command Android APK Alignment, Signing (v2+v3) & Verification Helper (Windows PowerShell 5.1)
# Signs `app-release-unsigned.apk` (or a downloaded `piristu-*-android-release-unsigned.apk`)
# so Android 9+ (API 28+) installs it cleanly without `INSTALL_PARSE_FAILED_NO_CERTIFICATES`.
#
# Usage:
#   .\scripts\sign-apk.ps1
#   .\scripts\sign-apk.ps1 -InputApk .\piristu-v1.2.4-android-release-unsigned.apk -OutApk .\piristu-v1.2.4-android-release-signed.apk

param(
    [string]$InputApk = "",
    [string]$OutApk = "",
    [string]$KeystorePath = "",
    [string]$KeyAlias = "piristu_release",
    [string]$StorePass = "",
    [string]$KeyPass = "",
    [switch]$CreateKeystoreIfMissing = $true
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot

if (-not $InputApk) {
    $InputApk = Join-Path $RepoRoot "android\app\build\outputs\apk\standard\release\app-standard-release-unsigned.apk"
}
if (-not (Test-Path $InputApk)) {
    throw "Unsigned APK not found at: $InputApk`nBuild it first with '.\gradlew.bat :app:assembleStandardRelease' or pass -InputApk <path>."
}
$InputApk = (Resolve-Path $InputApk).Path

if (-not $OutApk) {
    $dir = Split-Path -Parent $InputApk
    $base = [System.IO.Path]::GetFileNameWithoutExtension($InputApk) -replace '-unsigned$', ''
    $OutApk = Join-Path $dir "$base-signed.apk"
}

if (-not $KeystorePath) {
    $KeystorePath = Join-Path $env:USERPROFILE ".piristu-release.jks"
}

function Find-BuildToolsDir {
    $candidates = @()
    if ($env:ANDROID_SDK_ROOT) { $candidates += (Join-Path $env:ANDROID_SDK_ROOT "build-tools") }
    if ($env:ANDROID_HOME) { $candidates += (Join-Path $env:ANDROID_HOME "build-tools") }
    if ($env:LOCALAPPDATA) { $candidates += (Join-Path $env:LOCALAPPDATA "Android\Sdk\build-tools") }
    foreach ($btRoot in ($candidates | Select-Object -Unique)) {
        if (Test-Path $btRoot) {
            $ver = Get-ChildItem $btRoot -Directory | Sort-Object Name -Descending | Select-Object -First 1
            if ($ver -and (Test-Path (Join-Path $ver.FullName "apksigner.bat"))) {
                return $ver.FullName
            }
        }
    }
    throw "Android SDK build-tools (zipalign + apksigner) not found. Install Android SDK Build-Tools or set ANDROID_SDK_ROOT."
}

function Find-JavaHome {
    $candidates = @()
    if ($env:JAVA_HOME) { $candidates += $env:JAVA_HOME }
    $adoptium = Get-ChildItem "C:\Program Files\Eclipse Adoptium" -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending
    foreach ($d in $adoptium) { $candidates += $d.FullName }
    $ms = Get-ChildItem "C:\Program Files\Microsoft" -Directory -Filter "jdk-*" -ErrorAction SilentlyContinue | Sort-Object Name -Descending
    foreach ($d in $ms) { $candidates += $d.FullName }
    $asJbr = "C:\Program Files\Android\Android Studio\jbr"
    if (Test-Path $asJbr) { $candidates += $asJbr }
    foreach ($jh in $candidates) {
        if ($jh -and (Test-Path (Join-Path $jh "bin\keytool.exe"))) {
            return $jh
        }
    }
    throw "Valid JDK (with keytool.exe and java.exe) not found. Install JDK 21 or set JAVA_HOME."
}

$javaHome = Find-JavaHome
$env:JAVA_HOME = $javaHome
$env:PATH = "$(Join-Path $javaHome 'bin');$env:PATH"
$keytool = Join-Path $javaHome "bin\keytool.exe"

$btDir = Find-BuildToolsDir
$zipalign = Join-Path $btDir "zipalign.exe"
$apksigner = Join-Path $btDir "apksigner.bat"

Write-Host "Using JDK: $javaHome" -ForegroundColor Cyan
Write-Host "Using Android Build-Tools: $btDir" -ForegroundColor Cyan

if (-not $StorePass) { $StorePass = $env:SHADOW_KEYSTORE_PASS }
if (-not $KeyPass) { $KeyPass = $env:SHADOW_KEY_PASS }

if (-not $StorePass) {
    $sec = Read-Host -AsSecureString "Enter keystore password (min 6 chars)"
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try { $StorePass = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}
if (-not $KeyPass) { $KeyPass = $StorePass }
if ($StorePass.Length -lt 6) {
    throw "Keystore password must be at least 6 characters."
}

$alignedTmp = "$OutApk.aligned.tmp"
$env:PIRISTU_KS_PASS = $StorePass
$env:PIRISTU_KEY_PASS = $KeyPass
try {
    if (-not (Test-Path $KeystorePath)) {
        if (-not $CreateKeystoreIfMissing) {
            throw "Keystore does not exist at $KeystorePath"
        }
        Write-Host "Generating personal RSA-4096 Android signing keystore at $KeystorePath ..." -ForegroundColor Yellow
        & $keytool -genkeypair -v `
            -keystore $KeystorePath `
            -storetype PKCS12 `
            -alias $KeyAlias `
            -keyalg RSA -keysize 4096 -validity 10000 `
            -storepass:env PIRISTU_KS_PASS -keypass:env PIRISTU_KEY_PASS `
            -dname "CN=Piristu Personal Release, OU=Local Signing, O=Piristu, C=XX"
        if ($LASTEXITCODE -ne 0) { throw "keytool failed with exit code $LASTEXITCODE" }
    }

    Write-Host "1/3 Aligning APK (16 KB page-aligned native .so for Android 15/16)..." -ForegroundColor Cyan
    & $zipalign -P 16 -f 4 $InputApk $alignedTmp
    if ($LASTEXITCODE -ne 0) { throw "zipalign failed with exit code $LASTEXITCODE" }

    Write-Host "2/3 Signing APK with APK Signature Scheme v2 + v3 (minSdk 28)..." -ForegroundColor Cyan
    & $apksigner sign `
        --ks $KeystorePath `
        --ks-key-alias $KeyAlias `
        --ks-pass "env:PIRISTU_KS_PASS" `
        --key-pass "env:PIRISTU_KEY_PASS" `
        --v1-signing-enabled false `
        --v2-signing-enabled true `
        --v3-signing-enabled true `
        --min-sdk-version 28 `
        --out $OutApk `
        $alignedTmp
    if ($LASTEXITCODE -ne 0) { throw "apksigner sign failed with exit code $LASTEXITCODE" }

    Write-Host "3/3 Verifying APK signatures (API 28+ v2 & v3)..." -ForegroundColor Cyan
    & $apksigner verify --min-sdk-version 28 --verbose $OutApk
    if ($LASTEXITCODE -ne 0) { throw "apksigner verify failed with exit code $LASTEXITCODE" }

    $hash = (Get-FileHash $OutApk -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host ""
    Write-Host "SUCCESS! Phone-installable signed APK ready:" -ForegroundColor Green
    Write-Host "  File   : $OutApk" -ForegroundColor Green
    Write-Host "  SHA-256: $hash" -ForegroundColor Green
    Write-Host "  Install: adb install -r `"$OutApk`"" -ForegroundColor Cyan
} finally {
    Remove-Item Env:PIRISTU_KS_PASS -ErrorAction SilentlyContinue
    Remove-Item Env:PIRISTU_KEY_PASS -ErrorAction SilentlyContinue
    if (Test-Path $alignedTmp) { Remove-Item -Force $alignedTmp -ErrorAction SilentlyContinue }
    $idsig = "$OutApk.idsig"
    if (Test-Path $idsig) { Remove-Item -Force $idsig -ErrorAction SilentlyContinue }
}
