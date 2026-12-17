[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('windows-update','winget')][string]$Channel)
$ErrorActionPreference='Stop'
if (-not [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) { throw 'Use the independent SYSTEM deployment task.' }
$base='C:\Program Files\PatchplanTrust'
$dest=Join-Path $base ([guid]::NewGuid().ToString('N'))
$approval=Join-Path $base 'approval.json'
& "$base\patchplan-tuf.exe" refresh 'C:\ProgramData\PatchplanTrust\policy.json' $approval "$base\route.json" $dest
if ($LASTEXITCODE -ne 0) { throw 'Release verification failed.' }
try {
    $options=@{Channel=$Channel;Update=$true;WinGetSystem=($Channel -eq 'winget')}
    & "$dest\Install-Runner.ps1" @options
} finally {
    Remove-Item -Recurse -LiteralPath $dest -Force
}
