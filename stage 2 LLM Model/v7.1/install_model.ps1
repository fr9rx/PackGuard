$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ModelDir = Join-Path $ScriptDir "model_int8"
$Archive = Join-Path $ScriptDir "packguard-stage2-v7.1-onnx.tar.gz"
$Url = if ($env:PACKGUARD_V71_MODEL_URL) { $env:PACKGUARD_V71_MODEL_URL } else { "https://github.com/asembarhoush-dotcom/PackGuard/releases/download/v2.0-model/packguard-stage2-v7.1-onnx.tar.gz" }
$ExpectedSha = if ($env:PACKGUARD_V71_SHA256) { $env:PACKGUARD_V71_SHA256.ToUpperInvariant() } else { "BE44E9D35A8D5587B85C914A6B6F27EF029B3A8675C466C79983C7600E7FFEAD" }

New-Item -ItemType Directory -Force -Path $ModelDir | Out-Null
Write-Host "[PackGuard Stage 2 v7.1] Downloading Cascade INT8 ONNX bundle + Prototype Bank + ModernBERT tokenizer..."
Invoke-WebRequest -Uri $Url -OutFile $Archive -UseBasicParsing

$ActualSha = (Get-FileHash -Path $Archive -Algorithm SHA256).Hash.ToUpperInvariant()
if ($ExpectedSha -ne "PENDING_V7_1_RELEASE_SHA256" -and $ActualSha -ne $ExpectedSha) {
    Remove-Item -Force $Archive -ErrorAction SilentlyContinue
    throw "SHA-256 mismatch! expected=$ExpectedSha actual=$ActualSha"
}

tar -xzf $Archive -C $ModelDir
Remove-Item -Force $Archive -ErrorAction SilentlyContinue

Write-Host "[PackGuard Stage 2 v7.1] Installed to $ModelDir (sha256=$ActualSha)."
Get-ChildItem $ModelDir | Select-Object Name, Length
