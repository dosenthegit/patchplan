#Requires -Version 5.1
# Local deployment authority only. Do not fetch or invoke from a Patchplan job.
[CmdletBinding(SupportsShouldProcess=$true,ConfirmImpact='High')]
param(
 [Parameter(Mandatory)][ValidateSet('windows-update','winget')][string]$Channel,
 [switch]$WinGetSystem
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2
if ($WinGetSystem -and $Channel -ne 'winget') {throw 'WinGetSystem is for the winget channel.'}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$machine=($Channel -eq 'windows-update' -or $WinGetSystem)
$base='C:\Program Files\PatchplanTrust'
if ($machine) {
 if (-not [Environment]::Is64BitProcess -or -not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {throw 'Run elevated 64-bit PowerShell.'}
 $name=if ($Channel -eq 'windows-update') {'Windows Update'} else {'WinGet System'}
 $dir=Join-Path $env:ProgramFiles ('PatchplanAgent - '+$name)
 $taskName='Patchplan Agent - '+$name
} else {
 if ($identity.IsSystem) {throw 'Run as the original WinGet user.'}
 $dir=Join-Path $env:LOCALAPPDATA 'PatchplanAgent'
 $taskName='Patchplan Agent - WinGet - '+$identity.User.Value
}
function Assert-PlainPath([string]$Path) {
 $current=$Path
 while ($current) {
  if ((Test-Path -LiteralPath $current) -and ((Get-Item -LiteralPath $current -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {throw ('Reparse point: '+$current)}
  $current=Split-Path -Parent $current
 }
}
function Assert-NoReparseTree([string]$Path) {
 Assert-PlainPath $Path
 foreach ($item in Get-ChildItem -LiteralPath $Path -Force) {
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {throw ('Reparse point: '+$item.FullName)}
  if ($item.PSIsContainer) {Assert-NoReparseTree $item.FullName}
 }
}
function Disable-IdleTask([string]$Name) {
 $task=Get-ScheduledTask -TaskName $Name -TaskPath '\' -ErrorAction SilentlyContinue
 if ($task) {
  if ($task.State -eq 'Running') {throw ('A task is running: '+$Name+'; retry when it is idle.')}
  Disable-ScheduledTask -InputObject $task | Out-Null
  if ((Get-ScheduledTask -TaskName $Name -TaskPath '\').State -eq 'Running') {throw 'Task became active; retry when idle.'}
 }
}
if (-not $PSCmdlet.ShouldProcess($dir,'Remove local Patchplan agent and enrollment credentials')) {return}
Assert-PlainPath $dir
if (Test-Path -LiteralPath $dir) {Assert-NoReparseTree $dir}
$controller=$null
$runner=$null
$goJob=$null
$lastMachine=$false
try {
 if ($machine -and (Test-Path -LiteralPath $base)) {
  Assert-PlainPath (Join-Path $base 'controller.lock')
  $controller=[IO.File]::Open((Join-Path $base 'controller.lock'),'OpenOrCreate','ReadWrite','None')
  $other=if ($Channel -eq 'windows-update') {'WinGet System'} else {'Windows Update'}
  $lastMachine=-not (Test-Path -LiteralPath (Join-Path $env:ProgramFiles ('PatchplanAgent - '+$other))) -and -not (Get-ScheduledTask -TaskName ('Patchplan Agent - '+$other) -TaskPath '\' -ErrorAction SilentlyContinue)
  if ($lastMachine) {Disable-IdleTask 'Patchplan Local Release Check'}
 }
 Disable-IdleTask $taskName
 if (Test-Path -LiteralPath $dir) {
  $runner=[IO.File]::Open((Join-Path $dir 'runner.lock'),'OpenOrCreate','ReadWrite','None')
  $goJob=[IO.File]::Open((Join-Path $dir 'go-job.lock'),'OpenOrCreate','ReadWrite','None')
  foreach ($name in 'pending.json','pending-go.json') {
   if (Test-Path -LiteralPath (Join-Path $dir $name)) {throw 'Pending job journal: reconcile before removing the agent.'}
  }
  $config=Join-Path $dir 'runner.json'
  if (Test-Path -LiteralPath $config) {
   $settings=Get-Content -LiteralPath $config -Raw | ConvertFrom-Json
   if ($settings.channel -cne $Channel) {throw 'Installed channel does not match the requested removal.'}
  }
  # Delete only the dedicated runtime after both local worker locks are held.
  $task=Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
  if ($task) {Unregister-ScheduledTask -InputObject $task -Confirm:$false}
  $goJob.Dispose();$goJob=$null
  $runner.Dispose();$runner=$null
  Remove-Item -LiteralPath $dir -Recurse -Force
 } else {
  $task=Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
  if ($task) {Unregister-ScheduledTask -InputObject $task -Confirm:$false}
 }
 if ($lastMachine) {
  $task=Get-ScheduledTask -TaskName 'Patchplan Local Release Check' -TaskPath '\' -ErrorAction SilentlyContinue
  if ($task) {Unregister-ScheduledTask -InputObject $task -Confirm:$false}
  foreach ($name in 'native.json','last-check.json') {
   $path=Join-Path $base $name;Assert-PlainPath $path
   if (Test-Path -LiteralPath $path) {Remove-Item -LiteralPath $path -Force}
  }
 }
} finally {
 if ($goJob) {$goJob.Dispose()}
 if ($runner) {$runner.Dispose()}
 if ($controller) {$controller.Dispose()}
}
if ((Test-Path -LiteralPath $dir) -or (Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue)) {throw 'Agent components remain.'}
Write-Output 'Local channel removed. Guard, TUF pins/state and independent certificates were not removed.'
Write-Output 'Confirm local removal in Patchplan or issue a new enrollment code. Repeat for other installed channels.'
