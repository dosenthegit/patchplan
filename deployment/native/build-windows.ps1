#Requires -Version 7.4
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$true
Set-Location "$PSScriptRoot\..\.."
$v=(Get-Content -Raw package.json|ConvertFrom-Json).agentVersion
if ($env:RELEASE_TAG -cne "v$v" -or $env:RELEASE_CERT -notmatch '^[0-9a-f]{40}$' -or $env:TIMESTAMP_URL -notmatch '^https://') {throw 'Invalid signing configuration'}
New-Item -ItemType Directory -Path agents/go/build -Force | Out-Null
New-Item -ItemType Directory -Path signing-out,dist-native,dist-native/trust-tools | Out-Null
$env:GOARCH='amd64'
$env:CGO_ENABLED='0'
Push-Location agents/windows/go
go test ./...
go build -buildvcs=false -trimpath -o ../../go/build/patchplan-windows-inventory.exe .
Pop-Location
foreach ($tool in 'guard','tuf') {
 Push-Location $tool
 go mod verify
 go test ./...
 go build -buildvcs=false -trimpath -o "../dist-native/trust-tools/patchplan-$tool.exe" .
 Pop-Location
}
foreach ($file in 'Configure-Guard.ps1','Uninstall-Runner.ps1') {Copy-Item "deployment/native/$file" dist-native/trust-tools}
foreach ($file in Get-ChildItem dist-native/trust-tools -File) {
 signtool sign /sha1 $env:RELEASE_CERT /tr $env:TIMESTAMP_URL /td SHA256 /fd SHA256 $file.FullName
 signtool verify /pa $file.FullName
}
$cli='scripts/sign-release.mjs'
$d='signing-out/windows-amd64'
node $cli export windows-amd64 $env:RELEASE_PROFILE > "$d.json"
node $cli extract "$d.json" $d
& ./deployment/locked/sign-windows.ps1 -Export "$d.json" -Directory $d -Thumbprint $env:RELEASE_CERT -Timestamp $env:TIMESTAMP_URL
node $cli prepare "$d.json" $d "$d.manifest" > "$d.draft"
patchplan-sign "$d.manifest" "$d.sig"
node $cli attach "$d.draft" "$d.sig" $env:RELEASE_POLICY > dist-native/windows-amd64.packet.json
Push-Location dist-native
& ../deployment/locked/package-windows.ps1 -Packet windows-amd64.packet.json -Thumbprint $env:RELEASE_CERT -Timestamp $env:TIMESTAMP_URL
Copy-Item ../deployment/native/Native.ps1 .
signtool sign /sha1 $env:RELEASE_CERT /tr $env:TIMESTAMP_URL /td SHA256 /fd SHA256 Native.ps1
signtool verify /pa Native.ps1
$msi="patchplan-agent-release-$v.msi"
$hash=(Get-FileHash $msi).Hash
Set-Content -Encoding ascii approved-msi.sha256 $hash
$id=$env:WINGET_ID
if (!$id) {$id='Patchplan.Agent'}
if ($id -notmatch '^[A-Za-z0-9]+(\.[A-Za-z0-9-]+)+$' -or $env:MSI_PUBLIC_BASE -notmatch '^https://[a-zA-Z0-9./:_-]+$') {throw 'Invalid publication metadata'}
@"
PackageIdentifier: $id
PackageVersion: $v
PackageLocale: en-US
Publisher: Patchplan
PackageName: Patchplan Agent Release
License: AGPL-3.0-only
ShortDescription: Patchplan machine agent release for local admission
InstallerType: msi
Scope: machine
InstallerSwitches:
  Custom: PPORIGIN=winget
Installers:
  - Architecture: x64
    InstallerUrl: $($env:MSI_PUBLIC_BASE.TrimEnd('/'))/$msi
    InstallerSha256: $hash
ManifestType: singleton
ManifestVersion: 1.6.0
"@ | Set-Content -Encoding utf8 "$id.yaml"
winget validate --manifest "$id.yaml"
Pop-Location
