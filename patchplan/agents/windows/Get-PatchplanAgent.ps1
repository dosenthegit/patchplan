#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('windows-update','winget')][string]$Channel,
    [uri]$Server,
    [string]$CertificateThumbprint,
    [SecureString]$EnrollmentSecret,
    [ValidateSet('Tls12','Tls13','SystemDefault')][string]$TlsPolicy = 'SystemDefault',
    [switch]$AcceptWindowsUpdateEulas,
    [switch]$AcceptWinGetAgreements,
    [switch]$WinGetSystem,
    [switch]$UseSystemExecutionPolicy
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

# PATCHPLAN_DEFAULTS
. (Join-Path $PSScriptRoot 'Transport.ps1') # PATCHPLAN_TRANSPORT

if (-not $Channel) { throw 'Select windows-update or winget using -Channel.' }
if (-not $Server -or -not $Server.IsAbsoluteUri -or $Server.Scheme -ne 'https' -or
    $Server.AbsolutePath -ne '/' -or $Server.Query -or $Server.Fragment -or $Server.UserInfo) {
    throw 'Enter the HTTPS Patchplan origin without a path.'
}
if ($Channel -eq 'windows-update' -or $WinGetSystem) {
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this bootstrap from an elevated PowerShell session.'
    }
}

$secret = if ($EnrollmentSecret) { $EnrollmentSecret } else { Read-Host 'Enrollment code or Home agent token' -AsSecureString }
$ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
try { $token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }

if ($token -cnotmatch '^(enroll-)?[a-f0-9]{64}$') { throw 'Invalid agent credential.' }
$certPath = ''
if ($token.StartsWith('enroll-') -and -not $CertificateThumbprint) {
    $CertificateThumbprint = Read-Host 'Device certificate store thumbprint'
}
if ($CertificateThumbprint) {
    $thumbprint = $CertificateThumbprint -replace '\s',''
    if ($thumbprint -notmatch '^[a-f0-9A-F]{40}$') { throw 'Invalid certificate store thumbprint.' }
    $store = if ($Channel -eq 'windows-update' -or $WinGetSystem) { 'LocalMachine' } else { 'CurrentUser' }
    $certPath = "Cert:\$store\My\$thumbprint"
}
try {
    $bundle = Invoke-PatchplanRequest -Server $Server -Operation download -Payload @{channel=$Channel} `
        -Token $token -TlsPolicy $TlsPolicy -CertPath $certPath
} finally { Remove-Variable token }

if ($bundle.channel -cne $Channel) { throw 'Patchplan returned an unexpected agent channel.' }
$stage = Join-Path $env:LOCALAPPDATA ('PatchplanBootstrap-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -Path $stage -ItemType Directory
try {
    foreach ($name in 'Install-Runner.ps1','Inventory.ps1','Runner.ps1','Transport.ps1') {
        $contents = [Convert]::FromBase64String($bundle.files.$name)
        [IO.File]::WriteAllBytes((Join-Path $stage $name),$contents)
    }
    $arguments = @{}
    foreach ($entry in $PSBoundParameters.GetEnumerator()) { $arguments[$entry.Key] = $entry.Value }
    $arguments.Channel = $Channel
    $arguments.Server = $Server
    $arguments.EnrollmentSecret = $secret
    if ($CertificateThumbprint) { $arguments.CertificateThumbprint = $CertificateThumbprint }
    & (Join-Path $stage 'Install-Runner.ps1') @arguments
} finally {
    Remove-Item -LiteralPath $stage -Recurse -Force
}
