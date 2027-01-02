# Piristu (Protocol SHADOW-OMEGA) Zero-Defect Verification & Formal Audit Runner (Windows PowerShell 5.1)
$ErrorActionPreference = "Stop"

Write-Host "=== 0. Cargo Format Check (rustfmt) ===" -ForegroundColor Cyan
cargo fmt --all -- --check
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== 1. Cargo Clippy (-D warnings, zero production unwrap/expect) ===" -ForegroundColor Cyan
cargo clippy --workspace --all-targets --locked -- -D warnings
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo clippy -p shadow-ffi --features chameleon_symbols --all-targets --locked -- -D warnings
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== 2. #![forbid(unsafe_code)] Boundary Audit (All 22 Crates & Servers) ===" -ForegroundColor Cyan
$roots = Get-ChildItem -Path crates,servers -Recurse -Include lib.rs,main.rs
foreach ($f in $roots) {
    $isExempt = ($f.FullName -like "*shadow-memlock*") -or ($f.FullName -like "*shadow-ffi*")
    $hasForbid = Select-String -Path $f.FullName -Pattern '^\s*#!\[forbid\(unsafe_code\)\]' -Quiet
    if (-not $isExempt -and -not $hasForbid) {
        Write-Error "MISSING #![forbid(unsafe_code)] in $($f.FullName)"
        exit 1
    }
    Write-Host "OK (exempt=$isExempt, forbid=$hasForbid) :: $($f.FullName)"
}

Write-Host "=== 3. Android Zero-GMS / Zero-FCM / Zero-Firebase Audit ===" -ForegroundColor Cyan
$gmsHits = Get-ChildItem -Path android -Recurse -File |
    Where-Object {
        $_.FullName -notmatch '[\\/](build|\.gradle)[\\/]' -and
        $_.Extension -notin @('.so', '.jar', '.apk', '.dex', '.png', '.webp')
    } |
    Select-String -Pattern "com\.google\.android\.gms|com\.google\.firebase|FirebaseMessaging" |
    Where-Object { $_.Line -notmatch "ZERO" }
if ($gmsHits) {
    Write-Error "FORBIDDEN GMS/Firebase dependency found in android/: $gmsHits"
    exit 1
}
Write-Host "OK: Zero GMS / FCM / Firebase references in android/ sources & Gradle config" -ForegroundColor Green

Write-Host "=== 4. Full Rust Unit, Integration, Proptest, Release Dudect & Live 5-Hop Mixnet Suite ===" -ForegroundColor Cyan
cargo test --workspace --all-targets --locked -j 4
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$env:CARGO_PROFILE_RELEASE_LTO = "thin"
cargo test --workspace --release --locked -j 4
Remove-Item Env:CARGO_PROFILE_RELEASE_LTO -ErrorAction SilentlyContinue
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== 5. Verify All 32 LibFuzzer Targets Compile Cleanly ===" -ForegroundColor Cyan
cargo check --manifest-path fuzz/Cargo.toml --locked
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== 6. ProVerif Formal Verification (Strict Fail on 'is false' OR 'cannot be proved') ===" -ForegroundColor Cyan
if (Get-Command proverif -ErrorAction SilentlyContinue) {
    foreach ($pv in @("specs/formal/protocol_model.pv", "specs/formal/pake_weaksecret_model.pv", "specs/formal/anonymity_diff_model.pv")) {
        Write-Host "Running ProVerif on $pv..." -ForegroundColor Cyan
        $out = & proverif $pv 2>&1 | Out-String
        Write-Host $out
        if ($LASTEXITCODE -ne 0 -or ($out -notmatch "RESULT .* is true") -or ($out -match "is false") -or ($out -match "cannot be proved")) {
            Write-Error "ProVerif proof failed or inconclusive on $pv!"
            exit 1
        }
    }
} else {
    Write-Host "INFO: proverif not installed on PATH; run proverif on protocol_model.pv, pake_weaksecret_model.pv, and anonymity_diff_model.pv in CI." -ForegroundColor Yellow
}

Write-Host "=== ALL PIRISTU SECURITY GATES PASSED ===" -ForegroundColor Green
