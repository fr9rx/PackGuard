$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ModelDir = Join-Path $ScriptDir "model_int8"
$Archive = Join-Path $ScriptDir "packguard-stage2-v7.3-onnx.tar.gz"
$Url = if ($env:PACKGUARD_V73_MODEL_URL) { $env:PACKGUARD_V73_MODEL_URL } else { "https://github.com/asembarhoush-dotcom/PackGuard/releases/download/v2.0-model/packguard-stage2-v7.3-onnx.tar.gz" }
$ExpectedSha = if ($env:PACKGUARD_V73_SHA256) { $env:PACKGUARD_V73_SHA256.ToUpperInvariant() } else { "2C3D015352B51C76838119E93695D1A13FBB85B12A07223D76B89140CE4F6E30" }

New-Item -ItemType Directory -Force -Path $ModelDir | Out-Null
Write-Host "[PackGuard Stage 2 v7.3] Downloading 3-Stage Funnel INT8 ONNX bundle + Dual Prototype Bank + ModernBERT tokenizer..."
Invoke-WebRequest -Uri $Url -OutFile $Archive -UseBasicParsing

$ActualSha = (Get-FileHash -Path $Archive -Algorithm SHA256).Hash.ToUpperInvariant()
if ($ExpectedSha -ne "PENDING_V7_3_RELEASE_SHA256" -and $ActualSha -ne $ExpectedSha) {
    Remove-Item -Force $Archive -ErrorAction SilentlyContinue
    throw "SHA-256 mismatch! expected=$ExpectedSha actual=$ActualSha"
}

tar -xzf $Archive -C $ModelDir
Remove-Item -Force $Archive -ErrorAction SilentlyContinue

Write-Host "[PackGuard Stage 2 v7.3] Installed to $ModelDir (sha256=$ActualSha)."
Get-ChildItem $ModelDir | Select-Object Name, Length
