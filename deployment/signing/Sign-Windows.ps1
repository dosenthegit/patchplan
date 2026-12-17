# Run on an isolated Windows signing worker, after independent review.
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$ExportFile,
  [Parameter(Mandatory)][string]$Reference,
  [Parameter(Mandatory)][string]$Directory,
  [Parameter(Mandatory)][string]$Thumbprint,
  [Parameter(Mandatory)][uri]$Timestamp,
  [ValidateSet('Store','Vault')][string]$Provider='Store'
)
$ErrorActionPreference='Stop'
if ($Timestamp.Scheme -ne 'https') { throw 'HTTPS timestamp required' }
$cli=Join-Path $PSScriptRoot '../../scripts/sign-release.mjs'
$review=Join-Path $PSScriptRoot '../../scripts/release-evidence.mjs'
node $review review $ExportFile $Reference
if ($LASTEXITCODE -ne 0) { throw 'Build mismatch' }
node $cli extract $ExportFile $Directory
if ($LASTEXITCODE -ne 0) { throw 'Extraction failed' }
function Set-ReleaseSignature([string]$Path) {
  if ($Provider -eq 'Store') {
    signtool.exe sign /sha1 $Thumbprint /fd SHA256 /tr $Timestamp.AbsoluteUri /td SHA256 $Path
  } else {
    AzureSignTool sign -kvu $env:VAULT_URL -kvc $env:VAULT_CERT -kvm -fd sha256 -tr $Timestamp.AbsoluteUri -td sha256 $Path
  }
  if ($LASTEXITCODE -ne 0) { throw 'Signing failed' }
  $signature=Get-AuthenticodeSignature -LiteralPath $Path
  if ($signature.Status -ne 'Valid' -or !$signature.TimeStamperCertificate -or $signature.SignerCertificate.Thumbprint -ne $Thumbprint) { throw 'Publisher or timestamp check failed' }
}
Set-ReleaseSignature (Join-Path $Directory 'patchplan-windows-inventory.exe')
node $cli bind $ExportFile $Directory
if ($LASTEXITCODE -ne 0) { throw 'Helper binding failed' }
foreach ($script in @('Runner.ps1','Transport.ps1','Inventory.ps1','Install-Runner.ps1')) {
  Set-ReleaseSignature (Join-Path $Directory $script)
}
