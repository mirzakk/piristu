# One-Command Polymorphic Chameleon Zero-Brand APK Builder (Windows PowerShell)
# Compiles 3-ABI stripped `--features chameleon_symbols` JNI (`JNI_OnLoad`/`JNI_OnUnload` ONLY!),
# builds the R8-repackaged Release APK with user-chosen unique ApplicationId, Display Label,
# Native Library Name, Container Filename, Slab Size, and personal signing key, then runs the
# mandatory `audit-chameleon-stealth.ps1` Zero-Brand + Zero-GMS forensic gate!

param(
    [ValidateSet("chameleonCalc", "chameleonNotes")]
    [string]$BaseFlavor = "chameleonCalc",
    [string]$AppId = "",
    [string]$AppLabel = "",
    [string]$NativeLibName = "",
    [string]$VersionName = "",
    [int]$SlabMib = 16,
    [string]$StorageDir = "",
    [string]$ContainerFile = "",
    [string]$PepperFile = "",
    [string]$PrefsPrefix = "",
    [string]$KeystorePath = "",
    [string]$KeystorePass = "",
    [string]$KeyAlias = "release",
    [string]$KeyPass = "",
    [string]$OutputApk = "",
    [switch]$SkipJniBuild
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot

if (-not $AppId) {
    $AppId = if ($BaseFlavor -eq "chameleonCalc") { "com.localtools.numpad" } else { "com.localtools.jotpad" }
}
if (-not $AppLabel) {
    $AppLabel = if ($BaseFlavor -eq "chameleonCalc") { "Calculator" } else { "Notes" }
}
if (-not $NativeLibName) {
    $NativeLibName = if ($BaseFlavor -eq "chameleonCalc") { "numpad_math" } else { "notes_idx" }
}
if (-not $VersionName) {
    $VersionName = if ($BaseFlavor -eq "chameleonCalc") { "2.4.1" } else { "3.1.0" }
}

# Reject accidental brand tokens in polymorphic inputs
foreach ($val in @($AppId, $AppLabel, $NativeLibName, $StorageDir, $ContainerFile, $PepperFile, $PrefsPrefix)) {
    if ($val -match "(?i)piristu|shadow") {
        throw "Polymorphic Chameleon parameter '$val' contains a forbidden brand token ('piristu'/'shadow')!"
    }
}

$FlavorJniDir = Join-Path $RepoRoot "android\app\src\$BaseFlavor\jniLibs"

# 1. Build 3-ABI stripped `--features chameleon_symbols` JNI library into flavor jniLibs
if (-not $SkipJniBuild) {
    if (Test-Path $FlavorJniDir) {
        Get-ChildItem $FlavorJniDir -Recurse -Filter "*.so" | Remove-Item -Force
    }
    & (Join-Path $RepoRoot "android\build-rust-android.ps1") `
        -ChameleonMode `
        -NativeLibBasename $NativeLibName `
        -OutputJniLibsDir $FlavorJniDir
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

# 2. Assemble R8-repackaged Release APK with Gradle property overrides
$FlavorCap = $BaseFlavor.Substring(0, 1).ToUpperInvariant() + $BaseFlavor.Substring(1)
$GradleTask = ":app:assemble${FlavorCap}Release"
$GradleArgs = @(
    $GradleTask,
    "--no-daemon",
    "-PchameleonAppId=$AppId",
    "-PchameleonLabel=$AppLabel",
    "-PchameleonLibName=$NativeLibName",
    "-PchameleonVersionName=$VersionName",
    "-PchameleonSlabMib=$SlabMib"
)
if ($StorageDir) { $GradleArgs += "-PchameleonStorageDir=$StorageDir" }
if ($ContainerFile) { $GradleArgs += "-PchameleonContainerFile=$ContainerFile" }
if ($PepperFile) { $GradleArgs += "-PchameleonPepperFile=$PepperFile" }
if ($PrefsPrefix) { $GradleArgs += "-PchameleonPrefsPrefix=$PrefsPrefix" }

if (-not $env:JAVA_HOME) {
    $jdk = (Get-ChildItem 'C:\Program Files\Eclipse Adoptium','C:\Program Files\Microsoft','C:\Program Files\Java' -Recurse -Filter javac.exe -ErrorAction SilentlyContinue | Select-Object -First 1)
    if ($jdk) { $env:JAVA_HOME = $jdk.Directory.Parent.FullName }
}

Push-Location (Join-Path $RepoRoot "android")
try {
    & .\gradlew.bat @GradleArgs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

$ApkOutDir = Join-Path $RepoRoot "android\app\build\outputs\apk\$BaseFlavor\release"
$BuiltApk = Get-ChildItem $ApkOutDir -Filter "*.apk" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $BuiltApk) {
    throw "Built Chameleon APK not found in $ApkOutDir"
}

$FinalApk = $BuiltApk.FullName
if ($KeystorePath -and (Test-Path $KeystorePath)) {
    $bt = Get-ChildItem (Join-Path $env:LOCALAPPDATA "Android\Sdk\build-tools") | Sort-Object Name -Descending | Select-Object -First 1
    $apksigner = Join-Path $bt.FullName "apksigner.bat"
    if (-not $OutputApk) {
        $OutputApk = Join-Path $ApkOutDir "${AppId}-${VersionName}-signed.apk"
    }
    $effectiveKeyPass = if ($KeyPass) { $KeyPass } else { $KeystorePass }
    & $apksigner sign --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true `
        --ks $KeystorePath --ks-pass "pass:$KeystorePass" --key-pass "pass:$effectiveKeyPass" `
        --ks-key-alias $KeyAlias --out $OutputApk $BuiltApk.FullName
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $FinalApk = $OutputApk
} elseif ($OutputApk) {
    Copy-Item -Force $BuiltApk.FullName $OutputApk
    $FinalApk = $OutputApk
}

# 3. Mandatory Zero-Brand & Zero-GMS Forensic Audit Gate
& (Join-Path $PSScriptRoot "audit-chameleon-stealth.ps1") -ApkPath $FinalApk
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "CHAMELEON_BUILD_READY: $FinalApk (AppId=$AppId, Label=$AppLabel, Lib=lib$NativeLibName.so, Slab=${SlabMib}MiB)" -ForegroundColor Green
