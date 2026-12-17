[CmdletBinding(DefaultParameterSetName='Install')]
param(
    [Parameter(Mandatory)][ValidateSet('windows-update','winget')][string]$Channel,
    [Parameter(Mandatory, ParameterSetName='Install')][uri]$Server,
    [Parameter(Mandatory, ParameterSetName='Update')][switch]$Update,
    [Parameter(ParameterSetName='Install')][switch]$AcceptWindowsUpdateEulas,
    [switch]$WinGetSystem,
    [switch]$UseSystemExecutionPolicy,
    [switch]$DeferStart,
    [Parameter(ParameterSetName='Install')][switch]$AcceptWinGetAgreements,
    [Parameter(ParameterSetName='Install')][string]$CertificateThumbprint,
    [Parameter(ParameterSetName='Install')][SecureString]$EnrollmentSecret,
    [ValidateSet('Tls12','Tls13','SystemDefault')][string]$TlsPolicy = 'SystemDefault',
    [Parameter(ParameterSetName='Install')][Alias('Profile')][ValidateSet('Inventory','Managed','Restricted')][string]$AgentProfile='Inventory',
    [Parameter(ParameterSetName='Install')][switch]$AllowPatchAll,
    [Parameter(ParameterSetName='Install')][switch]$AllowReboot
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
. (Join-Path $PSScriptRoot 'Transport.ps1')

$helper = Join-Path $PSScriptRoot 'patchplan-windows-inventory.exe'
if (-not (Test-Path -LiteralPath $helper -PathType Leaf)) { throw 'Verified local helper missing.' }
$runnerText = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Runner.ps1') -Raw
$expected = [regex]::Match($runnerText,'(?m)^\$script:inventoryHash = ''([a-f0-9]{64})''')
if (-not $expected.Success -or (Get-FileHash -LiteralPath $helper -Algorithm SHA256).Hash -ne $expected.Groups[1].Value) { throw 'Local Windows helper is not bound to the verified runner.' }

function Get-AgentExecutionPolicyArgument([string]$AgentChannel, [bool]$UseExistingPolicy) {
    if ($AgentChannel -eq 'windows-update' -and -not $UseExistingPolicy -and
        (Get-ExecutionPolicy -Scope MachinePolicy) -eq 'Undefined' -and
        (Get-ExecutionPolicy -Scope UserPolicy) -eq 'Undefined' -and
        (Get-ExecutionPolicy -Scope LocalMachine) -in 'Undefined','RemoteSigned' -and
        (Get-ExecutionPolicy -Scope CurrentUser) -notin 'AllSigned','Restricted') {
        return ' -ExecutionPolicy RemoteSigned'
    }
    return ''
}

if (-not $Update -and ($Server.Scheme -ne 'https' -or
    $Server.AbsolutePath -ne '/' -or $Server.Query -or $Server.Fragment -or $Server.UserInfo)) {
    throw 'Enter an HTTPS origin without a path.'
}

if ($WinGetSystem -and ($Channel -ne 'winget' -or (-not $Update -and -not $AcceptWinGetAgreements))) {
    throw 'WinGetSystem requires the winget channel and local agreement acceptance via AcceptWinGetAgreements.'
}
$current = [Security.Principal.WindowsIdentity]::GetCurrent()
$settingsName = 'Windows Update'
$powerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$systemRunner = $Channel -eq 'windows-update' -or $WinGetSystem
if (-not $Update) {
    if ($AgentProfile -ne 'Inventory' -and -not $systemRunner) { throw 'Per-user WinGet is inventory-only. Use -WinGetSystem for maintenance.' }
    if (($AllowPatchAll -or $AllowReboot) -and $AgentProfile -eq 'Inventory') { throw 'Select Managed or Restricted before granting maintenance.' }
    if ($AllowReboot -and $Channel -ne 'windows-update') { throw 'Only the Windows Update channel can restart the machine.' }
}
if ($systemRunner) {
    $principal = [Security.Principal.WindowsPrincipal]::new($current)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Install the system agent from an elevated PowerShell session.'
    }
    if ($WinGetSystem) {
        $settingsName = 'WinGet System'
        $powerShell = Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
        $modulesRoot = Join-Path $env:ProgramFiles 'PowerShell\Modules\Microsoft.WinGet.Client'
        if (-not (Test-Path -LiteralPath $powerShell) -or -not (Test-Path -LiteralPath $modulesRoot)) {
            throw 'PowerShell 7 and Microsoft.WinGet.Client installed for AllUsers are required.'
        }
    }
    $directory = Join-Path $env:ProgramFiles ('PatchplanAgent - ' + $settingsName)
    $taskName = 'Patchplan Agent - ' + $settingsName
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $initialTrigger = New-ScheduledTaskTrigger -AtStartup
} else {
    if ($current.IsSystem) { throw 'Install the WinGet agent as the user who will run WinGet.' }
    $directory = Join-Path $env:LOCALAPPDATA 'PatchplanAgent'
    $taskName = 'Patchplan Agent - WinGet - ' + $current.User.Value
    $principal = New-ScheduledTaskPrincipal -UserId $current.Name -LogonType Interactive -RunLevel Limited
    $initialTrigger = New-ScheduledTaskTrigger -AtLogOn -User $current.Name
    if (-not (Get-Command winget.exe -ErrorAction SilentlyContinue)) { throw 'WinGet is unavailable to this user.' }
}

# Avoid two copies of the previous and current runner claiming jobs with one token.
$legacyTaskName = $taskName.Replace('Patchplan Agent - ', 'PatchMon Rollout - ')
$legacyTask = Get-ScheduledTask -TaskName $legacyTaskName -ErrorAction SilentlyContinue
if ($legacyTask -and $legacyTask.State -ne 'Disabled') {
    throw ('After its running job finishes, disable the legacy scheduled task: ' + $legacyTaskName)
}

$existing = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if ($existing -and $existing.State -eq 'Running') { throw 'Wait for the current agent run to finish before upgrading.' }
if ($Update -and -not $existing) { throw 'Existing agent task not found. Run a fresh installation first.' }
if (-not $Update -and ($existing -or (Test-Path -LiteralPath (Join-Path $directory 'runner.json')))) { throw 'Agent already installed. Use -Update or the local uninstaller before re-enrolling.' }
if ((Test-Path -LiteralPath $directory) -and ((Get-Item -LiteralPath $directory).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'The agent directory cannot be a reparse point.'
}
$null = New-Item -ItemType Directory -Path $directory -Force
if ($systemRunner) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-18','S-1-5-32-544') {
        $identity = [Security.Principal.SecurityIdentifier]::new($sid)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    Set-Acl -LiteralPath $directory -AclObject $acl
}
foreach ($file in 'Launch-Agent.js','Launch-Agent.js.new','Runner.ps1','Runner.ps1.new','Transport.ps1','Transport.ps1.new','Inventory.ps1','Inventory.ps1.new','runner.json','runner.json.new','runner.lock','patchplan-windows-inventory.exe','patchplan-windows-inventory.exe.new') {
    $target = Join-Path $directory $file
    if ((Test-Path -LiteralPath $target) -and ((Get-Item -LiteralPath $target).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Agent files cannot be reparse points.'
    }
}
$script = Join-Path $directory 'Runner.ps1'
$config = Join-Path $directory 'runner.json'
$changeSettings = -not $Update -or $PSBoundParameters.ContainsKey('TlsPolicy')
if ($Update) {
    $settings = Get-Content -LiteralPath $config -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($settings.channel -ne $Channel -or $settings.token -cnotmatch '^[a-f0-9]{64}$') {
        throw 'The installed credentials do not match the selected agent channel.'
    }
    $installedSystemMode = [bool]($settings.PSObject.Properties['wingetSystem'] -and $settings.wingetSystem)
    if ($Channel -eq 'winget' -and [bool]$WinGetSystem -ne $installedSystemMode) {
        throw 'Select the same WinGet execution mode as the installed agent.'
    }
    if ($changeSettings) { $settings | Add-Member -NotePropertyName tlsPolicy -NotePropertyValue $TlsPolicy -Force }
} else {
    $secret = if ($EnrollmentSecret) { $EnrollmentSecret } else { Read-Host 'One-time enrollment code' -AsSecureString }
    $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
    try { $token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
    if ($token -cnotmatch '^enroll-[a-f0-9]{64}$') { throw 'Invalid agent token.' }

    $certPath = ''
    if ($token.StartsWith('enroll-')) {
        if ($Server.Scheme -ne 'https') { throw 'Enrollment requires HTTPS.' }
        $store = if ($systemRunner) { 'LocalMachine' } else { 'CurrentUser' }
        if (-not $CertificateThumbprint) {
            $now = Get-Date
            $candidates = @(Get-ChildItem "Cert:\$store\My" | Where-Object {
                $_.HasPrivateKey -and $_.NotBefore -le $now -and $_.NotAfter -gt $now -and
                ($_.EnhancedKeyUsageList.ObjectId -contains '1.3.6.1.5.5.7.3.2')
            })
            if ($candidates.Count -ne 1) {
                $candidates | Format-Table Subject, Issuer, Thumbprint, NotAfter | Out-Host
                throw 'Expected one valid client authentication certificate. Provision a trusted device certificate or specify -CertificateThumbprint.'
            }
            $CertificateThumbprint = $candidates[0].Thumbprint
        }
        if (($CertificateThumbprint -replace '\s','') -notmatch '^[a-f0-9A-F]{40}$') { throw 'Invalid certificate store thumbprint.' }
        $certPath = "Cert:\$store\My\" + ($CertificateThumbprint -replace '\s','')
        $certificate = Get-Item -LiteralPath $certPath
        if (-not $certificate.HasPrivateKey) { throw 'The device certificate must have an accessible private key.' }
    }
    if ($token.StartsWith('enroll-')) {
        if ($Server.Scheme -ne 'https') { throw 'Enrollment requires HTTPS.' }
        $credentials = Invoke-PatchplanRequest -Server $Server -Operation enroll -Payload @{channel=$Channel} `
            -Token $token -TlsPolicy $TlsPolicy -CertPath $certPath
        if ($credentials.channel -ne $Channel -or $credentials.token -cnotmatch '^[a-f0-9]{64}$') {
            throw 'Enrollment returned incompatible credentials.'
        }
        $token = $credentials.token
    }
    $settings = @{profile=$AgentProfile.ToLowerInvariant();allowPatch=($systemRunner -and $AgentProfile -ne 'Inventory');allowPatchAll=[bool]$AllowPatchAll;allowReboot=[bool]$AllowReboot;url=$Server.GetLeftPart([UriPartial]::Authority);token=$token;channel=$Channel;acceptEulas=[bool]$AcceptWindowsUpdateEulas
        wingetSystem=[bool]$WinGetSystem;acceptWinget=[bool]$AcceptWinGetAgreements;certPath=$certPath;tlsPolicy=$TlsPolicy}
    Remove-Variable token
}

$policy = Get-AgentExecutionPolicyArgument $Channel ([bool]$UseSystemExecutionPolicy)
$taskArguments = '-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden{0} -File "{1}" -Config "{2}"' -f $policy,$script,$config
$taskExecutable = $powerShell
if (-not $systemRunner) {
    $launcher = Join-Path $directory 'Launch-Agent.js'
    $taskExecutable = Join-Path $env:SystemRoot 'System32\wscript.exe'
    if (-not (Test-Path -LiteralPath $taskExecutable) -or $directory.Contains('%') -or $powerShell.Contains('%')) {
        throw 'A compatible Windows Script Host installation and agent path are required for silent interactive WinGet.'
    }
    $taskArguments = '//B //NoLogo //E:JScript "{0}" "{1}" {2}' -f $launcher,$powerShell,$taskArguments
}
$action = New-ScheduledTaskAction -Execute $taskExecutable -WorkingDirectory $directory -Argument $taskArguments

$wasEnabled = $existing -and $existing.Settings.Enabled
$paused = $false
$lock = $null
try {
    if ($wasEnabled) {
        Disable-ScheduledTask -TaskName $taskName | Out-Null
        $paused = $true
    }
    if ($existing -and (Get-ScheduledTask -TaskName $taskName).State -eq 'Running') {
        throw 'Wait for the current agent run to finish before upgrading.'
    }
    $lock = [IO.File]::Open((Join-Path $directory 'runner.lock'),[IO.FileMode]::OpenOrCreate,
        [IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    if ($Update) {
        foreach ($pending in 'pending.json','pending-go.json') {
            if (Test-Path -LiteralPath (Join-Path $directory $pending)) { throw 'Resolve the pending journal before upgrading.' }
        }
    }
    if (-not $systemRunner) {
        # Use the GUI script host so Task Scheduler never starts a console executable directly.
        $launcherSource = @'
if (WScript.Arguments.length === 1 && WScript.Arguments.Item(0) === "--check") {
    WScript.Quit(73);
}
var args = [];
for (var index = 0; index < WScript.Arguments.length; index++) {
    var value = String(WScript.Arguments.Item(index));
    if (/["%\r\n]/.test(value)) {
        WScript.Quit(2);
    }
    args.push('"' + value + '"');
}
var shell = new ActiveXObject("WScript.Shell");
WScript.Quit(shell.Run(args.join(" "), 0, true));
'@
        try {
            [IO.File]::WriteAllText(($launcher + '.new'),$launcherSource,[Text.Encoding]::ASCII)
            $probe = Start-Process -FilePath $taskExecutable -ArgumentList ('//B //NoLogo //E:JScript "{0}" --check' -f ($launcher + '.new')) -Wait -PassThru
            if ($probe.ExitCode -ne 73) { throw 'Windows Script Host could not run the silent WinGet launcher. Check the local Windows policy.' }
            Move-Item -LiteralPath ($launcher + '.new') -Destination $launcher -Force
        } finally { Remove-Item -LiteralPath ($launcher + '.new') -ErrorAction SilentlyContinue }
    }
    foreach ($file in 'Transport.ps1','Inventory.ps1','Runner.ps1') {
        $target = Join-Path $directory $file
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination ($target + '.new') -Force
        Move-Item -LiteralPath ($target + '.new') -Destination $target -Force
    }
    if (Test-Path -LiteralPath $helper -PathType Leaf) {
        $target = Join-Path $directory 'patchplan-windows-inventory.exe'
        Copy-Item -LiteralPath $helper -Destination ($target + '.new') -Force
        Move-Item -LiteralPath ($target + '.new') -Destination $target -Force
    }
    if ($changeSettings) {
        $settings | ConvertTo-Json | Set-Content -LiteralPath ($config + '.new') -Encoding UTF8
        Move-Item -LiteralPath ($config + '.new') -Destination $config -Force
    }
    if ($Update) {
        Set-ScheduledTask -TaskName $taskName -Action $action | Out-Null
    } else {
        $repetition = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
        $taskSettings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 12) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        if ($DeferStart) { $taskSettings.Enabled = $false }
        Register-ScheduledTask -TaskName $taskName -Action $action -Trigger @($initialTrigger,$repetition) -Settings $taskSettings -Principal $principal -Force | Out-Null
        if ($DeferStart -or ($existing -and -not $wasEnabled)) { Disable-ScheduledTask -TaskName $taskName | Out-Null }
    }
} finally {
    if ($lock) { $lock.Dispose() }
    if ($paused -and -not $DeferStart) { Enable-ScheduledTask -TaskName $taskName | Out-Null }
}
if (-not $DeferStart -and (-not $existing -or $wasEnabled)) { Start-ScheduledTask -TaskName $taskName }
Write-Output ("Agent task: {0}" -f $taskName)
Write-Output ("Local diagnostic log: {0}" -f (Join-Path $directory 'runner.log'))
Write-Output 'Check Last contact in Patchplan to confirm registration and agent connectivity.'
