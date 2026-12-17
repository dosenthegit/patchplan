#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
 [Parameter(Mandatory)][ValidateSet('windows-update','winget')][string]$Channel,
 [Parameter(Mandatory)][string]$Manifest,
 [switch]$Refresh,
 [int]$StartUTC,[int]$EndUTC,[string]$ApprovalKey=''
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2
if (-not [Environment]::Is64BitProcess) {throw 'Use 64-bit PowerShell.'}
if ($Refresh -and ($PSBoundParameters.ContainsKey('StartUTC') -or $PSBoundParameters.ContainsKey('EndUTC') -or $ApprovalKey)) {throw 'Refresh cannot change local permissions.'}
if (-not $Refresh -and (-not $PSBoundParameters.ContainsKey('StartUTC') -or -not $PSBoundParameters.ContainsKey('EndUTC'))) {throw 'Specify an explicit UTC maintenance window.'}
$base='C:\Program Files\Patchplan Guard'
$trust='C:\Program Files\PatchplanTrust'
$agentName=if ($Channel -eq 'windows-update') {'Windows Update'} else {'WinGet System'}
$runtime=Join-Path $env:ProgramFiles ('PatchplanAgent - '+$agentName)
$taskName='Patchplan Agent - '+$agentName
$trusted=@('S-1-5-18','S-1-5-32-544')
function Assert-PlainPath([string]$Path) {
 $current=$Path
 while ($current) {
  if ((Get-Item -LiteralPath $current -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {throw ('Reparse point: '+$current)}
  $current=Split-Path -Parent $current
 }
}
function Assert-Protected([string]$Path) {
 Assert-PlainPath $Path
 $acl=Get-Acl -LiteralPath $Path
 if ($trusted -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) {throw ('Untrusted owner: '+$Path)}
 foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
  if ($rule.AccessControlType -eq 'Allow' -and -not ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
    ($rule.FileSystemRights.value__ -band 0x500d0156) -and $trusted -notcontains $rule.IdentityReference.Value) {throw ('Untrusted write access: '+$Path)}
 }
}
function Read-Local([string]$Path) {Assert-Protected $Path; Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json}
function Write-Atomic([string]$Path,[byte[]]$Bytes) {
 if (Test-Path -LiteralPath $Path) {Assert-Protected $Path}
 $tmp=Join-Path $base ([guid]::NewGuid().ToString('N'))
 try {
  $stream=[IO.File]::Open($tmp,'CreateNew','Write','None')
  try {$stream.Write($Bytes,0,$Bytes.Length);$stream.Flush($true)} finally {$stream.Dispose()}
  # Inherit the protected ACL; normalize owner to the local Administrators group.
  $acl=Get-Acl -LiteralPath $tmp
  $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
  Set-Acl -LiteralPath $tmp -AclObject $acl
  if (Test-Path -LiteralPath $Path) {[IO.File]::Replace($tmp,$Path,$null)} else {[IO.File]::Move($tmp,$Path)}
 } finally {if (Test-Path -LiteralPath $tmp) {Remove-Item -LiteralPath $tmp -Force}}
}
Assert-Protected $base
Assert-Protected $trust
Assert-Protected $runtime
$exe=Join-Path $base 'patchplan-guard.exe'
Assert-Protected $exe
$Manifest=[IO.Path]::GetFullPath($Manifest)
Assert-Protected (Split-Path -Parent $Manifest)
Assert-Protected $Manifest
if ((Get-Item -LiteralPath $Manifest).Length -gt 8192) {throw 'Invalid manifest size.'}
$approval=Read-Local (Join-Path $trust 'approval.json')
$raw=[IO.File]::ReadAllBytes($Manifest)
$sha=[Security.Cryptography.SHA256]::Create()
try {$pin=[BitConverter]::ToString($sha.ComputeHash($raw)).Replace('-','').ToLowerInvariant()} finally {$sha.Dispose()}
$m=[Text.Encoding]::UTF8.GetString($raw) | ConvertFrom-Json
if ($pin -cne $approval.ManifestSHA256 -or $m.version -cne $approval.Version -or $m.schema -cne 'patchplan-release-v1' -or $m.target -cne 'windows-amd64') {throw 'Independent approval does not match the manifest.'}
$task=Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction Stop
if ($task.State -eq 'Running') {throw 'Wait until the agent is idle before provisioning Guard.'}
$enabled=$task.Settings.Enabled
$lock=$null
try {
 if ($enabled) {Disable-ScheduledTask -InputObject $task | Out-Null}
 $lockPath=Join-Path $runtime 'runner.lock'
 if (Test-Path -LiteralPath $lockPath) {Assert-Protected $lockPath}
 $lock=[IO.File]::Open($lockPath,'OpenOrCreate','ReadWrite','None')
 foreach ($pending in 'pending.json','pending-go.json') {if (Test-Path -LiteralPath (Join-Path $runtime $pending)) {throw 'Resolve pending maintenance first.'}}
 $settings=Read-Local (Join-Path $runtime 'runner.json')
 if ($settings.channel -cne $Channel -or $settings.profile -cnotin 'managed','restricted' -or ($Channel -eq 'winget' -and $settings.wingetSystem -ne $true)) {throw 'A matching Managed or Restricted machine agent is required.'}
 foreach ($file in 'patchplan-windows-inventory.exe','Runner.ps1','Transport.ps1','Inventory.ps1') {
  $path=Join-Path $runtime $file;Assert-Protected $path
  if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $m.files.$file) {throw ('Installed artifact differs: '+$file)}
 }
 $flags=@{}
 foreach ($field in 'allowPatch','allowPatchAll','allowReboot') {
  if (-not $settings.PSObject.Properties[$field] -or $settings.$field -isnot [bool]) {throw 'Invalid local permissions.'}
  $flags[$field]=$settings.$field
 }
 if (($flags.allowPatchAll -and -not $flags.allowPatch) -or ($Channel -eq 'winget' -and $flags.allowReboot)) {throw 'Invalid bulk or restart policy.'}
 $policy=Join-Path $base ($Channel+'.json')
 $manifestPath=Join-Path $base ($Channel+'.manifest.json')
 $replay=Join-Path $base $Channel
 $exists=Test-Path -LiteralPath $policy
 if ([bool]$Refresh -ne $exists) {throw 'Use -Refresh for existing policy. Initial provisioning must not overwrite trust state.'}
 if ($Refresh) {
  $old=Read-Local $policy
  if ($old.profile -cne $settings.profile -or $old.channel -cne $Channel) {throw 'Local profiles differ; independent review required.'}
  foreach ($field in @($flags.Keys)) {
   if ($old.$field -isnot [bool] -or ($old.$field -and -not $flags[$field])) {throw 'Existing Guard and agent permissions differ.'}
   $flags[$field]=$old.$field
  }
  $StartUTC=$old.startUTC;$EndUTC=$old.endUTC
  $ApprovalKey=if ($old.PSObject.Properties['approvalKey']) {$old.approvalKey} else {''}
  $device=([guid]$old.device).ToString()
  Assert-Protected $replay
 } else {
  if ((Test-Path -LiteralPath $replay) -or (Test-Path -LiteralPath $manifestPath)) {throw 'Existing trust state needs local review; do not reset replay markers.'}
  $device=[guid]::NewGuid().ToString()
 }
 if ($StartUTC -lt 0 -or $EndUTC -gt 1440 -or $StartUTC -ge $EndUTC) {throw 'Invalid UTC window.'}
 if (($settings.profile -eq 'managed' -and $ApprovalKey) -or ($settings.profile -eq 'restricted' -and (-not $ApprovalKey -or [Convert]::FromBase64String($ApprovalKey).Length -ne 32))) {throw 'Restricted requires an independent raw Ed25519 public key.'}
 $data=[ordered]@{profile=$settings.profile;device=$device;channel=$Channel;startUTC=$StartUTC;endUTC=$EndUTC;allowPatch=$flags.allowPatch;allowPatchAll=$flags.allowPatchAll;allowReboot=$flags.allowReboot;manifestSHA256=$pin}
 if ($ApprovalKey) {$data.approvalKey=$ApprovalKey}
 if (-not $Refresh) {
  $null=New-Item -ItemType Directory -Path $replay
  $acl=Get-Acl -LiteralPath $replay;$acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'));Set-Acl -LiteralPath $replay -AclObject $acl
 }
 Write-Atomic $manifestPath $raw
 Write-Atomic $policy ([Text.Encoding]::UTF8.GetBytes(($data|ConvertTo-Json -Compress)))
 & $exe $Channel integrity
 if ($LASTEXITCODE -ne 0) {throw 'Local Guard integrity failed; maintenance remains blocked.'}
 Write-Output ('Local Guard integrity passed; configured profile: '+$settings.profile)
} finally {
 if ($lock) {$lock.Dispose()}
 if ($enabled) {Enable-ScheduledTask -TaskName $taskName -TaskPath '\' | Out-Null}
}
