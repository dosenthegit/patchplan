# Use on an independently approved Organization Trust export.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Export,[Parameter(Mandatory)][string]$Directory,
      [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$Thumbprint,
      [Parameter(Mandatory)][uri]$Timestamp)
$ErrorActionPreference='Stop'
if ($Timestamp.Scheme -ne 'https') {throw 'HTTPS timestamp required.'}
function Protect-ReleaseFile([string]$Name) {
    $path=Join-Path $Directory $Name
    & signtool sign /sha1 $Thumbprint /tr $Timestamp.AbsoluteUri /td SHA256 /fd SHA256 $path
    if ($LASTEXITCODE) {throw 'Signing failed.'}
    $s=Get-AuthenticodeSignature -LiteralPath $path
    if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Thumbprint -ne $Thumbprint) {throw 'Publisher validation failed.'}
}
Protect-ReleaseFile 'patchplan-windows-inventory.exe'
& node (Join-Path $PSScriptRoot '../../scripts/sign-release.mjs') bind $Export $Directory
if ($LASTEXITCODE) {throw 'Windows helper binding failed.'}
foreach ($name in 'Inventory.ps1','Transport.ps1','Runner.ps1','Install-Runner.ps1') {Protect-ReleaseFile $name}
