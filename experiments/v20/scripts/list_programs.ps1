param([Parameter(Mandatory)][string]$Out)

$ErrorActionPreference = 'Stop'

function Get-SystemProgram {
    $folders = "$env:SystemRoot\System32", "$env:SystemRoot\System32\WindowsPowerShell\v1.0", "$env:SystemRoot\System32\OpenSSH"
    Get-ChildItem $folders -Filter *.exe -File -ErrorAction SilentlyContinue |
        Where-Object { $_.VersionInfo.CompanyName -like 'Microsoft*' -or $_.VersionInfo.LegalCopyright -like '*Microsoft*' -or
                       $_.Name -in 'curl.exe', 'tar.exe', 'ssh.exe', 'scp.exe', 'sftp.exe' } |
        ForEach-Object { $_.BaseName.ToLowerInvariant() }
}

function Get-CommandPromptWord {
    cmd /c help | ForEach-Object { if ($_ -cmatch '^([A-Z]{2,})\s') { $Matches[1].ToLowerInvariant() } }
}

function Get-PowerShellWord {
    $modules = 'Microsoft.PowerShell.Core', 'Microsoft.PowerShell.Utility', 'Microsoft.PowerShell.Management',
               'Microsoft.PowerShell.Security'
    $cmdlets = Get-Command -CommandType Cmdlet | Where-Object { $_.Source -in $modules } | ForEach-Object { $_.Name }
    $aliases = powershell -NoProfile -Command '(Get-Alias).Name'
    @($cmdlets) + @($aliases) | Where-Object { $_ -match '^[A-Za-z][A-Za-z0-9-]+$' } | ForEach-Object { $_.ToLowerInvariant() }
}

$words = @(Get-SystemProgram) + @(Get-CommandPromptWord) + @(Get-PowerShellWord) | Sort-Object -Unique
[IO.File]::WriteAllText($Out, (($words -join "`n") + "`n"))
"$($words.Count) names"
