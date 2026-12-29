$ErrorActionPreference = 'Stop'
$frontend = Split-Path $PSScriptRoot
$repository = Split-Path $frontend
$triple = 'x86_64-pc-windows-msvc'
$output = Join-Path $frontend "target\installer\$triple\release"
$core = Join-Path $repository 'build\packguard.exe'
$model = Join-Path $repository 'build\packguard.model'
$lightMalware = Join-Path $repository 'build\light-malware.model'
$lightHarmless = Join-Path $repository 'build\light-harmless.model'

function Invoke-Build([string[]] $What) {
    $env:RUSTFLAGS = '-C target-feature=+crt-static'
    cargo build --release --locked -j 4 --target $triple --target-dir "$frontend\target\installer" @What
    if ($LASTEXITCODE -ne 0) { throw "cargo build $What failed" }
}

foreach ($file in $core, $model, $lightMalware, $lightHarmless) {
    if (-not (Test-Path $file)) { throw "$file is missing; run scripts\build-windows.ps1 first" }
}
Push-Location $frontend
$flags = $env:RUSTFLAGS
try {
    Invoke-Build '-p', 'packguard-window'
    Invoke-Build '-p', 'packguard-setup', '--bin', 'uninstall'
    $env:PACKGUARD_APP = "$output\packguard-app.exe"
    $env:PACKGUARD_CORE = $core
    $env:PACKGUARD_MODEL = $model
    $env:PACKGUARD_LIGHT_MALWARE = $lightMalware
    $env:PACKGUARD_LIGHT_HARMLESS = $lightHarmless
    $env:PACKGUARD_UNINSTALL = "$output\uninstall.exe"
    Invoke-Build '-p', 'packguard-setup', '--bin', 'packguard-setup'
    Copy-Item "$output\packguard-setup.exe" "$frontend\target\packguard-setup.exe"
    Get-Item "$frontend\target\packguard-setup.exe" | Select-Object FullName, Length
} finally {
    $env:RUSTFLAGS = $flags
    $env:PACKGUARD_APP = $null
    $env:PACKGUARD_CORE = $null
    $env:PACKGUARD_MODEL = $null
    $env:PACKGUARD_LIGHT_MALWARE = $null
    $env:PACKGUARD_LIGHT_HARMLESS = $null
    $env:PACKGUARD_UNINSTALL = $null
    Pop-Location
}
