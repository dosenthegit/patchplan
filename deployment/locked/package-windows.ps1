[CmdletBinding()]
param([Parameter(Mandatory)][string]$Packet,[Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$Thumbprint,[Parameter(Mandatory)][uri]$Timestamp)
$ErrorActionPreference='Stop'
$Packet=(Resolve-Path -LiteralPath $Packet).Path
$m=(Get-Content -Raw -LiteralPath $Packet | ConvertFrom-Json).manifest | ConvertFrom-Json
if ($m.target -cne 'windows-amd64' -or $m.version -cnotmatch '^\d{1,3}\.\d{1,3}\.\d{1,5}$' -or $Timestamp.Scheme -ne 'https') { throw 'Invalid release.' }
$out=Join-Path $PWD ("patchplan-agent-release-"+$m.version+".msi")
if (Test-Path -LiteralPath $out) { throw 'Output exists.' }
& wix build -arch x64 -d "Version=$($m.version)" -d "Packet=$Packet" -o $out (Join-Path $PSScriptRoot 'release.wxs')
if ($LASTEXITCODE) {throw 'MSI build failed.'}
& signtool sign /sha1 $Thumbprint /tr $Timestamp.AbsoluteUri /td SHA256 /fd SHA256 $out
if ($LASTEXITCODE) {throw 'MSI signing failed.'}
& signtool verify /pa /all $out
if ($LASTEXITCODE) {throw 'MSI verification failed.'}
