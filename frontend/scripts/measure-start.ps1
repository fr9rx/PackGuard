param(
    [Parameter(Mandatory)] [string] $Program,
    [string[]] $Arguments = @(),
    [int] $Runs = 5
)
Add-Type -Namespace PackGuard -Name Windows -MemberDefinition @'
[DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr window);
'@
$times = foreach ($run in 1..$Runs) {
    $start = @{ FilePath = (Resolve-Path $Program).Path; PassThru = $true }
    if ($Arguments.Count) { $start.ArgumentList = $Arguments }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $process = Start-Process @start
    try {
        do {
            Start-Sleep -Milliseconds 5
            $process.Refresh()
            if ($process.HasExited) { throw "The program ended early with code $($process.ExitCode)" }
            if ($clock.Elapsed.TotalSeconds -gt 20) { throw 'No window after 20 seconds' }
        } until ($process.MainWindowHandle -ne 0 -and [PackGuard.Windows]::IsWindowVisible($process.MainWindowHandle))
        $clock.ElapsedMilliseconds
    } finally {
        if (-not $process.HasExited) { Stop-Process -Id $process.Id }
        $process.WaitForExit()
    }
}
[pscustomobject]@{ Program = Split-Path $Program -Leaf; WindowVisibleMs = $times -join ', ' } | Format-List
