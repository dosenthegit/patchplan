#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
 [Parameter(Mandatory)][ValidateSet('Register','Timer','SelfUpdate')][string]$Action,
 [ValidateSet('windows-update','winget')][string]$Channel='windows-update',
 [uri]$Server,[SecureString]$EnrollmentSecret,[string]$Project='dosenthegit/patchplan',
 [string]$PackageId='Patchplan.Agent',[string]$Source='winget',
 [ValidateSet('Inventory','Managed','Restricted')][string]$Profile='Inventory',
 [switch]$AcceptWinGetAgreements,[string]$CertificateThumbprint,
 [switch]$AllowPatchAll,[switch]$AllowReboot,[switch]$AcceptWindowsUpdateEulas,
 [int]$GuardStartUTC,[int]$GuardEndUTC,[string]$GuardApprovalKey
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not [Environment]::Is64BitProcess) {throw 'Use 64-bit PowerShell'}
$hasGuardWindow=$PSBoundParameters.ContainsKey('GuardStartUTC') -or $PSBoundParameters.ContainsKey('GuardEndUTC')
if ($hasGuardWindow -and (-not $PSBoundParameters.ContainsKey('GuardStartUTC') -or -not $PSBoundParameters.ContainsKey('GuardEndUTC') -or $Profile -eq 'Inventory' -or $Action -ne 'Register')) {throw 'Explicit Guard window is for initial Managed or Restricted registration only.'}
if ($GuardApprovalKey -and (-not $hasGuardWindow -or $Profile -ne 'Restricted')) {throw 'An independent approval key requires an explicit Restricted window.'}
if ($hasGuardWindow -and ($GuardStartUTC -lt 0 -or $GuardEndUTC -gt 1440 -or $GuardStartUTC -ge $GuardEndUTC)) {throw 'Invalid UTC window.'}
if ($hasGuardWindow -and $Profile -eq 'Restricted' -and (-not $GuardApprovalKey -or [Convert]::FromBase64String($GuardApprovalKey).Length -ne 32)) {throw 'Restricted requires an independent raw Ed25519 public key.'}
$base='C:\Program Files\PatchplanTrust' 
$config="$base\native.json"
$packet='C:\Program Files\Patchplan Release\release.packet.json'
$approval="$base\approval.json"
$marker='C:\Program Files\PatchplanAgent - Windows Update\release-check.request'
function Read-Local([string]$Path) {Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json}
function Write-Local([string]$Path,$Object) {
 $temp=Join-Path $base ([guid]::NewGuid().ToString('N'))
 [IO.File]::WriteAllText($temp,($Object|ConvertTo-Json -Compress))
 if ([IO.File]::Exists($Path)) {[IO.File]::Replace($temp,$Path,$null)} else {[IO.File]::Move($temp,$Path)}
}
function Assert-Publisher([string]$Path) {
 $sig=Get-AuthenticodeSignature -LiteralPath $Path
 if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ne $pin) {throw 'Publisher validation failed'}
}
function Install-LocalChannel($Options,[string]$Destination) {
 $name=if ($Options.Channel -eq 'windows-update') {'Windows Update'} else {'WinGet System'}
 $taskName='Patchplan Agent - '+$name
 $guardBase='C:\Program Files\Patchplan Guard'
 $policy=Join-Path $guardBase ($Options.Channel+'.json')
 $existingPolicy=Test-Path -LiteralPath $policy
 if ($hasGuardWindow -and $existingPolicy) {throw 'Existing Guard policy is retained; use independent local review to change permissions.'}
 $configure=$existingPolicy -or $hasGuardWindow
 if ($configure) {
  $helper=Join-Path $guardBase 'Configure-Guard.ps1'
  Assert-Publisher $helper
  Assert-Publisher (Join-Path $guardBase 'patchplan-guard.exe')
  $Options.DeferStart=$true
  $oldTask=Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
  $enable=(-not $oldTask) -or $oldTask.Settings.Enabled
 }
 & "$Destination\Install-Runner.ps1" @Options
 if ($configure) {
  $guardOptions=@{Channel=$Options.Channel;Manifest=(Join-Path $Destination 'verified-manifest.json')}
  if ($existingPolicy) {$guardOptions.Refresh=$true} else {
   $guardOptions.StartUTC=$GuardStartUTC;$guardOptions.EndUTC=$GuardEndUTC
   if ($GuardApprovalKey) {$guardOptions.ApprovalKey=$GuardApprovalKey}
  }
  # Fail closed: leave the updated channel disabled if local admission fails.
  & $helper @guardOptions
  if ($enable) {Enable-ScheduledTask -TaskName $taskName -TaskPath '\' | Out-Null; Start-ScheduledTask -TaskName $taskName -TaskPath '\'}
 }
}
function Get-Origin {
 $value=Get-ItemPropertyValue -Path 'HKLM:\SOFTWARE\Patchplan\Native' -Name Origin
 if ($value -cnotin 'github','winget') {throw 'Missing MSI origin'}
 return $value
}
$lock=[IO.File]::Open("$base\controller.lock",'OpenOrCreate','ReadWrite','None')
$tmp=Join-Path $base ([guid]::NewGuid().ToString('N'))
try {
 $route=Get-Origin
 $register=$Action -eq 'Register'
 if (!$register -and ($AllowPatchAll -or $AllowReboot -or $Profile -ne 'Inventory')) {throw 'Local maintenance flags are registration-only'}
 if ($register -and ($AllowPatchAll -or $AllowReboot) -and $Profile -eq 'Inventory') {throw 'Maintenance flags require Managed or Restricted'}
 if ($AllowReboot -and $Channel -ne 'windows-update') {throw 'Restart is a Windows Update permission'}
 if ($register -and (-not $Server -or $Server.Scheme -ne 'https')) {throw 'HTTPS server required'}
 if (Test-Path -LiteralPath $config) {
  $cfg=Read-Local $config
  if ($cfg.Route -cne $route) {throw 'Installer origin changed'}
 } elseif ($register) {
  $cfg=@{Route=$route;Project=$Project;Id=$PackageId;Source=$Source;Pin=(Get-Content "$base\publisher.txt" -Raw).Trim()}
 } else {throw 'Register first'}
 $pin=$cfg.Pin
 if ($pin -cnotmatch '^[a-fA-F0-9]{40}$' -or $cfg.Project -cnotmatch '^[a-zA-Z0-9-]+/[a-zA-Z0-9_.-]+$' -or $cfg.Project.Contains('..') -or $cfg.Id -cnotmatch '^[a-zA-Z0-9][a-zA-Z0-9_.-]+$' -or $cfg.Source -cnotmatch '^[a-zA-Z0-9][a-zA-Z0-9_.-]*$') {throw 'Invalid local deployment settings'}
 if ($register) { Assert-Publisher "$base\Native.ps1" }
 $snapshot=Get-FileHash $approval
 $approved=Read-Local $approval
 $v=$approved.Version
 if ($v -cnotmatch '^\d{1,3}\.\d{1,3}\.\d{1,5}$') {throw 'Invalid release'}
 $state="$base\applied.json"
 if (Test-Path $state) {
  $old=Read-Local $state
  if ([version]$v -lt [version]$old.Version -or ([version]$v -eq [version]$old.Version -and $old.ManifestSHA256 -ne $approved.ManifestSHA256)) {throw 'Rollback or replacement denied'}
  if (!$register -and $old.Version -eq $v) {if (Test-Path $marker) {Remove-Item $marker};return}
 }
 if ($Action -eq 'Timer') {
  $stamp="$base\last-check.json"
  $delay=if (Test-Path $marker) {1} else {24}
  if ((Test-Path $stamp) -and (Get-Item $stamp).LastWriteTimeUtc -gt [datetime]::UtcNow.AddHours(-$delay)) {return}
  Write-Local $stamp $v
  if (Test-Path $marker) {Remove-Item $marker}
 }
 [void][IO.Directory]::CreateDirectory($tmp)
 $manifest=(Read-Local $packet).manifest | ConvertFrom-Json
 if (!$register -and $manifest.version -ne $v) {
  if ([version]$manifest.version -gt [version]$v) {throw 'Newer package already staged'}
  if ($route -eq 'winget') {
   $exe=Get-AppxPackage -AllUsers -Name Microsoft.DesktopAppInstaller | Sort-Object Version -Descending | Select-Object -First 1
   $winget=Join-Path $exe.InstallLocation 'winget.exe'
   if (!$winget.StartsWith('C:\Program Files\WindowsApps\',[StringComparison]::OrdinalIgnoreCase) -or (Get-AuthenticodeSignature $winget).Status -ne 'Valid') {throw 'Untrusted WinGet'}
   & $winget upgrade --exact --id $cfg.Id --source $cfg.Source --version $v --scope machine --silent --disable-interactivity
   if ($LASTEXITCODE) {throw 'WinGet upgrade failed'}
  } else {
   $msi="$tmp\release.msi"
   $hash=(Get-Content "$base\approved-msi.sha256" -Raw).Trim()
   if ($hash -notmatch '^[a-f0-9]{64}$') {throw 'Missing independent MSI digest'}
   [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
   Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/$($cfg.Project)/releases/download/v$v/patchplan-agent-release-$v.msi" -OutFile $msi -TimeoutSec 180
   if ((Get-FileHash $msi).Hash -ne $hash) {throw 'Wrong MSI digest'}
   Assert-Publisher $msi
   $proc=Start-Process "$env:SystemRoot\System32\msiexec.exe" -ArgumentList ('/i "'+$msi+'" /qn /norestart') -Wait -PassThru
   if ($proc.ExitCode -ne 0) {throw 'MSI installation requires review'}
  }
 }
 if ((Get-Origin) -cne $route) {throw 'Unexpected installer origin'}
 $dest="$tmp\verified"
 & "$base\patchplan-tuf.exe" stage 'C:\ProgramData\PatchplanTrust\policy.json' $packet $approval $dest
 if ($LASTEXITCODE -or (Get-FileHash $approval).Hash -ne $snapshot.Hash) {throw 'Release verification failed'}
 foreach ($file in 'patchplan-windows-inventory.exe','Install-Runner.ps1','Runner.ps1','Inventory.ps1','Transport.ps1') {Assert-Publisher "$dest\$file"}
 if ($register) {
  $options=@{Channel=$Channel;Server=$Server;AgentProfile=$Profile;WinGetSystem=($Channel -eq 'winget');AcceptWinGetAgreements=$AcceptWinGetAgreements;AllowPatchAll=$AllowPatchAll;AllowReboot=$AllowReboot;AcceptWindowsUpdateEulas=$AcceptWindowsUpdateEulas}
  if ($EnrollmentSecret) {$options.EnrollmentSecret=$EnrollmentSecret}
  if ($CertificateThumbprint) {$options.CertificateThumbprint=$CertificateThumbprint}
  Install-LocalChannel $options $dest
  if (!(Test-Path $config)) {Write-Local $config $cfg}
 } else {
  $count=0
  foreach ($name in 'Windows Update','WinGet System') {
   $dir="C:\Program Files\PatchplanAgent - $name"
   if (!(Test-Path "$dir\runner.json")) {continue}
   if ((Test-Path "$dir\pending.json") -or (Test-Path "$dir\pending-go.json")) {throw 'Maintenance pending'}
   if ($name -eq 'Windows Update') {Install-LocalChannel @{Update=$true;Channel='windows-update'} $dest}
   else {Install-LocalChannel @{Update=$true;Channel='winget';WinGetSystem=$true} $dest}
   $count++
  }
  if (!$count) {throw 'No machine channels installed'}
  Write-Local $state $approved
 }
} finally {
 $lock.Dispose()
 if (Test-Path $tmp) {Remove-Item -Recurse -LiteralPath $tmp -Force}
}
if ($register) {
 $path=Join-Path $base 'Native.ps1'
 Assert-Publisher $path
 $exe="$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
 $launch=New-ScheduledTaskAction -Execute $exe -Argument ('-NoProfile -NonInteractive -ExecutionPolicy AllSigned -File "'+$path+'" -Action Timer')
 $periodic=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Minutes 15)
 $system=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
 Register-ScheduledTask -TaskName 'Patchplan Local Release Check' -Action $launch -Principal $system -Trigger @($periodic,(New-ScheduledTaskTrigger -AtStartup)) -Force | Out-Null
}
