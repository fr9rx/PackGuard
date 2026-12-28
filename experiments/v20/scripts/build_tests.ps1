param(
    [string[]]$Checks = @('string_token_test\string_token_check', 'normalise_js_ex_test\normalise_js_ex_check',
        'ast_js_ex_test\ast_js_ex_check', 'plain_length_test\plain_length_check', 'normalise_js_test\normalise_js_check',
        'collapse_repeats_test\collapse_repeats_check', 'ast_js_test\ast_js_check',
        'word_points_find_test\word_points_find_check', 'read_calibration_test\read_calibration_check'),
    [string]$Out = 'build\v20-tests',
    [int]$AtOnce = [Math]::Max(1, [Environment]::ProcessorCount - 1)
)

$ErrorActionPreference = 'Continue'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$out = Join-Path $root $Out
$objects = Join-Path $out 'objects'
New-Item -ItemType Directory -Force $objects | Out-Null
$xz = Join-Path $root 'build\windows\xz-5.8.3-install'
$flags = @('-target', 'x86_64-windows-gnu', '-std=c17', '-O1', '-g', '-Wall', '-Wextra', '-Wpedantic', '-DLZMA_API_STATIC',
    '-I', (Join-Path $root 'src'), '-I', (Join-Path $xz 'include'))

function Start-Limited([string]$File, [string[]]$Arguments, [string]$Log) {
    while (@($script:running | Where-Object { -not $_.HasExited }).Count -ge $AtOnce) { Start-Sleep -Milliseconds 50 }
    $process = Start-Process $File -ArgumentList $Arguments -NoNewWindow -PassThru -RedirectStandardOutput "$Log.out" -RedirectStandardError "$Log.err"
    $null = $process.Handle
    $script:running += $process
    return $process
}

function Wait-All {
    foreach ($process in $script:running) { $process.WaitForExit() }
    $script:running = @()
}

$running = @()
$headers = (Get-ChildItem (Join-Path $root 'src') -Filter '*.h' | Measure-Object LastWriteTime -Maximum).Maximum
foreach ($source in Get-ChildItem (Join-Path $root 'src') -Filter '*.c' | Where-Object { $_.Name -ne 'main.c' }) {
    $object = Join-Path $objects ($source.BaseName + '.o')
    if ((Test-Path $object) -and (Get-Item $object).LastWriteTime -gt $source.LastWriteTime -and (Get-Item $object).LastWriteTime -gt $headers) { continue }
    $null = Start-Limited 'zig' (@('cc') + $flags + @('-c', '-o', $object, $source.FullName)) (Join-Path $objects $source.BaseName)
}
Wait-All
Get-ChildItem $objects -Filter '*.err' | Where-Object Length -gt 0 | ForEach-Object { Get-Content $_.FullName -TotalCount 12 }

foreach ($check in $Checks) {
    $exe = Join-Path $out ((Split-Path $check -Leaf) + '.exe')
    if (Test-Path $exe) { Remove-Item $exe }
    $inputs = @((Join-Path $root "tests\$check.c")) + (Get-ChildItem $objects -Filter '*.o').FullName + @((Join-Path $xz 'lib\liblzma.a'))
    $null = Start-Limited 'zig' (@('cc') + $flags + @('-o', $exe) + $inputs) "$exe.build"
}
Wait-All

$runs = @{}
foreach ($check in $Checks) {
    $exe = Join-Path $out ((Split-Path $check -Leaf) + '.exe')
    Get-Content "$exe.build.err" -TotalCount 12
    if (-not (Test-Path $exe)) { continue }
    $extra = @('0')
    if ($check -like '*plain_length_check') {
        $extra = @('7', '200') + (Get-ChildItem (Join-Path $root 'tests\js_parse_test'), (Join-Path $root 'tests\clean_js_test') -Filter '*.js').FullName
    }
    if ($check -like '*read_calibration_check') { $extra = @((Join-Path $root 'tests\read_calibration_test')) }
    $runs[$check] =Start-Limited $exe $extra $exe
}
Wait-All

$bad = 0
foreach ($check in $Checks) {
    if (-not $runs.ContainsKey($check)) { "NOT BUILT $check"; $bad++; continue }
    $exe = Join-Path $out ((Split-Path $check -Leaf) + '.exe')
    $said = @(Get-Content "$exe.out")
    if ($runs[$check].ExitCode -ne 0) { $bad++ }
    $said | Where-Object { $_ -notlike 'PASS*' } | Select-Object -First 40
    "${check}: exit $($runs[$check].ExitCode), $(@($said | Where-Object { $_ -like 'PASS*' }).Count) PASS"
}
exit $bad
