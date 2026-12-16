$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ModelDir = Join-Path $ScriptDir "model_int8"
$Archive = Join-Path $ScriptDir "packguard-stage2-v8-onnx.tar.gz"
$Url = if ($env:PACKGUARD_V8_MODEL_URL) { $env:PACKGUARD_V8_MODEL_URL } else { "https://github.com/asembarhoush-dotcom/PackGuard/releases/download/v2.0-model/packguard-stage2-v8-onnx.tar.gz" }
$ExpectedSha = if ($env:PACKGUARD_V8_SHA256) { $env:PACKGUARD_V8_SHA256.ToUpperInvariant() } else { "1DC6D847A864628DFDC4415D770601A6F6213FEEA019414B49BD538D31745EA7" }

New-Item -ItemType Directory -Force -Path $ModelDir | Out-Null
Write-Host "[PackGuard Stage 2 v8] Downloading Fast 3-Stage Funnel INT8 ONNX bundle + Dual Prototype Bank + ModernBERT tokenizer..."
Invoke-WebRequest -Uri $Url -OutFile $Archive -UseBasicParsing

$ActualSha = (Get-FileHash -Path $Archive -Algorithm SHA256).Hash.ToUpperInvariant()
if ($ExpectedSha -ne "PENDING_V8_RELEASE_SHA256" -and $ActualSha -ne $ExpectedSha) {
    Remove-Item -Force $Archive -ErrorAction SilentlyContinue
    throw "SHA-256 mismatch! expected=$ExpectedSha actual=$ActualSha"
}

tar -xzf $Archive -C $ModelDir
Remove-Item -Force $Archive -ErrorAction SilentlyContinue

Write-Host "[PackGuard Stage 2 v8] Installed to $ModelDir (sha256=$ActualSha)."
Get-ChildItem $ModelDir | Select-Object Name, Length
