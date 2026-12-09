param([Parameter(Mandatory)][string]$Config, [switch]$InventoryOnly)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$agentVersion = '2.0.98'
$script:runnerLog = $null
$script:runnerStage = 'startup'

function Write-RunnerLog([string]$Event, [System.Collections.IDictionary]$Details = @{}) {
    if (-not $script:runnerLog) { return }
    try {
        $path = $script:runnerLog
        if ([IO.File]::Exists($path) -and ([IO.FileInfo]::new($path)).Length -ge 65536) {
            Move-Item -LiteralPath $path -Destination ($path + '.1') -Force
        }
        $record = [ordered]@{time=[DateTimeOffset]::UtcNow.ToString('o');event=$Event;stage=$script:runnerStage}
        foreach ($key in $Details.Keys) { $record[$key] = $Details[$key] }
        [IO.File]::AppendAllText($path, ($record | ConvertTo-Json -Compress) + [Environment]::NewLine,
            [Text.UTF8Encoding]::new($false))
    } catch { <# Logging must not interrupt an agent run. #> }
}

function Write-RunnerFailure([System.Management.Automation.ErrorRecord]$Failure) {
    try {
        $exception = $Failure.Exception
        $details = [ordered]@{line=$Failure.InvocationInfo.ScriptLineNumber;type=$exception.GetType().FullName;code=$exception.HResult}
        while ($exception) {
            if ($exception.Data.Contains('patchplanCurlExit')) { $details['curlExit'] = $exception.Data['patchplanCurlExit'] }
            if ($exception.Data.Contains('patchplanHttpStatus')) { $details['httpStatus'] = $exception.Data['patchplanHttpStatus'] }
            if ($exception -is [Net.WebException]) { $details['networkStatus'] = [string]$exception.Status }
            if ($exception.PSObject.Properties['Response'] -and $exception.Response -and
                $exception.Response.PSObject.Properties['StatusCode']) {
                $details['httpStatus'] = [int]$exception.Response.StatusCode
            }
            $exception = $exception.InnerException
        }
        Write-RunnerLog 'error' $details
    } catch { <# Keep the original error visible to Task Scheduler. #> }
}

function New-Result([string]$State, [string]$Message, [string]$Installed='', [bool]$Reboot=$false, [string]$PackageOutput='') {
    return @{state=$State; message=$Message; installed=$Installed; reboot=$Reboot; packageOutput=$PackageOutput}
}

function Invoke-JobApi([string]$Operation, [hashtable]$Payload) {
    $script:runnerStage = 'api-' + $Operation
    $certificate = if ($settings.PSObject.Properties['certPath']) { $settings.certPath } else { '' }
    $result = Invoke-PatchplanRequest -Server $uri -Operation $Operation -Payload $Payload `
        -Token $settings.token -TlsPolicy $tls -CertPath $certificate -AllowHttp:($allowHttp -or $uri.IsLoopback)
    Write-RunnerLog 'api-success'
    return $result
}

function Update-AgentRuntime {
    if ($uri.Scheme -ne 'https' -or (Get-ExecutionPolicy) -notin 'RemoteSigned','Unrestricted','Bypass') { return $false }
    if ($PSCommandPath -ne (Join-Path $directory 'Runner.ps1') -or
        (Get-Item -LiteralPath $directory).Attributes -band [IO.FileAttributes]::ReparsePoint -or
        (Get-AuthenticodeSignature -LiteralPath $PSCommandPath).Status -ne 'NotSigned') { return $false }
    $reply = Invoke-JobApi 'poll' @{agentVersion=$agentVersion;checkAgentUpdate=$true}
    if (-not $reply.update) { return $false }
    $release = $reply.update
    if ($release.channel -ne $settings.channel -or [string]$release.version -notmatch '^\d{1,6}\.\d{1,6}\.\d{1,6}$' -or
        [version]$release.version -le [version]$agentVersion) { throw 'Invalid agent runtime release.' }
    $bytes = [Convert]::FromBase64String($release.files.'Runner.ps1')
    $source = [Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xfeff)
    $tokens = $null
    $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseInput($source,[ref]$tokens,[ref]$errors)
    if ($errors.Count) { throw 'Agent runtime has invalid PowerShell syntax.' }
    $stage = $PSCommandPath + '.new'
    try {
        [IO.File]::WriteAllBytes($stage,$bytes)
        [IO.File]::Replace($stage,$PSCommandPath,($PSCommandPath + '.previous'))
    } finally {
        if ([IO.File]::Exists($stage)) { [IO.File]::Delete($stage) }
        if ([IO.File]::Exists($PSCommandPath + '.previous')) { [IO.File]::Delete($PSCommandPath + '.previous') }
    }
    Write-RunnerLog 'runtime-updated' @{version=$release.version}
    return $true
}

function Remove-LocalAgent([string]$RequestId) {
    $ok = $false
    $detail = ''
    $phase = 'validate installation'
    try {
        $systemWinGet = $settings.PSObject.Properties['wingetSystem'] -and $settings.wingetSystem
        if ($settings.channel -eq 'windows-update') {
            $taskName = 'Patchplan Agent - Windows Update'
            $expected = Join-Path $env:ProgramFiles 'PatchplanAgent - Windows Update'
        } elseif ($systemWinGet) {
            $taskName = 'Patchplan Agent - WinGet System'
            $expected = Join-Path $env:ProgramFiles 'PatchplanAgent - WinGet System'
        } else {
            $taskName = 'Patchplan Agent - WinGet - ' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            $expected = Join-Path $env:LOCALAPPDATA 'PatchplanAgent'
        }
        if ($directory -ne $expected -or $Config -ne (Join-Path $expected 'runner.json') -or
            ($PSCommandPath -ne (Join-Path $expected 'Runner.ps1'))) {
            throw 'Unexpected installation path.'
        }
        if ((Get-Item -LiteralPath $expected).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'The agent directory cannot be a reparse point.'
        }
        $phase = 'release the working directory'
        # Task Scheduler starts the runner in its own install directory.
        Set-Location -LiteralPath $env:SystemRoot
        [Environment]::CurrentDirectory = $env:SystemRoot

        $phase = 'unregister the scheduled task'
        $installedTask = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        if ($installedTask) {
            if (-not ($installedTask.Actions.Arguments -join ' ').Contains((Join-Path $expected 'Runner.ps1'))) {
                throw 'The scheduled task does not use this Patchplan agent.'
            }
            & (Join-Path $env:SystemRoot 'System32\schtasks.exe') /Delete /TN ('\' + $taskName) /F
            if ($LASTEXITCODE -ne 0) { throw 'Could not remove the agent scheduled task.' }
        }
        $phase = 'remove agent files'
        $lock.Dispose()
        $names = 'Launch-Agent.js','Launch-Agent.js.new','Runner.ps1','Inventory.ps1','Transport.ps1','Transport.ps1.new','runner.log','runner.log.1','runner.lock','pending.json','pending.json.tmp',
            'Runner.ps1.new','Runner.ps1.previous','Inventory.ps1.new','runner.json.new'
        foreach ($name in $names) {
            $path = Join-Path $expected $name
            if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
        }
        Get-ChildItem -LiteralPath $expected -File | Where-Object {
            $_.Name -match '^(pending\.json\.[a-f0-9]{32}\.bak|rejected-[a-f0-9-]{36}\.json)$'
        } | Remove-Item -Force
        # Keep the credential on disk until the other owned files have been removed.
        Remove-Item -LiteralPath $Config -Force
        $phase = 'remove the empty installation directory'
        if (-not (Get-ChildItem -LiteralPath $expected -Force | Select-Object -First 1)) {
            [IO.Directory]::Delete($expected)
        }
        $ok = $true
    } catch {
        $script:runnerStage = 'agent-removal'
        Write-RunnerLog 'removal-error' @{phase=$phase;type=$_.Exception.GetType().Name;code=$_.Exception.HResult}
        $detail = 'Local uninstall could not '+$phase+' ('+$_.Exception.GetType().Name+').'
    }
    # Keep an error log if cleanup failed. On success do not recreate the deleted log.
    if ($ok) { $script:runnerLog = $null }
    for ($attempt=0; $attempt -lt 3; $attempt++) {
        try {
            $null = Invoke-JobApi 'poll' @{removalResult=@{id=$RequestId;ok=$ok;detail=$detail}}
            return
        } catch {
            if ($attempt -eq 2) { throw }
            Start-Sleep -Seconds 2
        }
    }
}

function Save-Journal([hashtable]$Entry) {
    $script:runnerStage = 'journal-' + $Entry.phase
    $temp = $journal + '.tmp'
    $bytes = [Text.Encoding]::UTF8.GetBytes(($Entry | ConvertTo-Json -Depth 8 -Compress))
    $stream = [IO.File]::Open($temp, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) }
    finally { $stream.Dispose() }
    if ([IO.File]::Exists($journal)) {
        $backup = $journal + '.' + [Guid]::NewGuid().ToString('N') + '.bak'
        [IO.File]::Replace($temp, $journal, $backup)
        Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue
    } else { [IO.File]::Move($temp, $journal) }
}

function Get-BootTime {
    $boot = (Get-CimInstance Win32_OperatingSystem -Property LastBootUpTime).LastBootUpTime
    return $boot.ToUniversalTime().ToString('o')
}

function Publish-Result([hashtable]$Entry) {
    $payload = $Entry.result
    $payload.id = $Entry.id
    try {
        $null = Invoke-JobApi 'report' $payload
    } catch {
        $exception = $_.Exception
        if ($exception.PSObject.Properties['Response'] -and $exception.Response -and
            [int]$exception.Response.StatusCode -in 400,404) {
            $destination = Join-Path (Split-Path $journal) ('rejected-' + $Entry.id + '.json')
            Move-Item -LiteralPath $journal -Destination $destination -Force
            throw 'The server rejected the result. The local journal was retained.'
        }
        throw
    }
    Remove-Item -LiteralPath $journal
}

function Invoke-WindowsUpdates([string[]]$Packages, [string[]]$Excluded = @()) {
    if (@($Packages | Where-Object { $_ -notmatch '^KB\d{4,10}$' }).Count -gt 0) {
        return New-Result 'failed' 'Invalid KB number.'
    }
    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'Patchplan'
    $searcher = $session.CreateUpdateSearcher()
    $search = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    if ([int]$search.ResultCode -ne 2) {
        return New-Result 'failed' ("Windows Update search returned code {0}." -f $search.ResultCode)
    }
    $selected = [Collections.Generic.List[object]]::new()
    $matchesKb = @{}
    for ($i=0; $i -lt $search.Updates.Count; $i++) {
        $update = $search.Updates.Item($i)
        $ids = @(foreach ($number in $update.KBArticleIDs) { 'KB' + $number })
        if (@($ids | Where-Object { $_ -in $Excluded }).Count) { continue }
        if (@($Packages).Count -eq 0 -or @($ids | Where-Object { $_ -in $Packages }).Count -gt 0) {
            $selected.Add(@{update=$update; label=("$($ids -join ', ') $($update.Title)").Trim()})
            foreach ($kb in $ids) { $matchesKb[$kb] = $true }
        }
    }
    $missing = @($Packages | Where-Object { -not $matchesKb.ContainsKey($_) })
    if ($missing.Count -gt 0) {
        $existing = @{}
        $installedSearch = $searcher.Search("IsInstalled=1 and Type='Software'")
        if ([int]$installedSearch.ResultCode -eq 2) {
            for ($i=0; $i -lt $installedSearch.Updates.Count; $i++) {
                foreach ($number in $installedSearch.Updates.Item($i).KBArticleIDs) { $existing['KB' + $number] = $true }
            }
        }
        $missing = @($missing | Where-Object { -not $existing.ContainsKey($_) })
    }
    $notes = [Collections.Generic.List[string]]::new()
    if ($missing.Count -gt 0) { $notes.Add('KB missing from both offered and installed updates: ' + ($missing -join ', ')) }
    $installed = [Collections.Generic.List[string]]::new()
    $systemInfo = New-Object -ComObject Microsoft.Update.SystemInfo
    $requiresReboot = [bool]$systemInfo.RebootRequired
    $errors = 0
    foreach ($row in $selected) {
        if ($requiresReboot) { $notes.Add('A restart is required before installing more updates.'); break }
        $update = $row.update
        try {
            if ($update.InstallationBehavior.CanRequestUserInput) {
                $notes.Add('Skipped interactive update: ' + $row.label)
                continue
            }
            if (-not $update.EulaAccepted) {
                if ($settings.PSObject.Properties['acceptEulas'] -and $settings.acceptEulas -eq $true) { $update.AcceptEula() }
                else { $notes.Add('License terms require local acceptance: ' + $row.label); continue }
            }
            $collection = New-Object -ComObject Microsoft.Update.UpdateColl
            $null = $collection.Add($update)
            if (-not $update.IsDownloaded) {
                $downloader = $session.CreateUpdateDownloader()
                $downloader.Updates = $collection
                $download = $downloader.Download()
                if ([int]$download.GetUpdateResult(0).ResultCode -ne 2) {
                    throw ('Download failed, HRESULT 0x{0:X8}' -f $download.GetUpdateResult(0).HResult)
                }
            }
            $installer = $session.CreateUpdateInstaller()
            $installer.Updates = $collection
            $installer.AllowSourcePrompts = $false
            if ($installer.RebootRequiredBeforeInstallation) {
                $requiresReboot = $true
                $notes.Add('Windows Update requires a restart before it can continue.')
                break
            }
            $install = $installer.Install()
            $detail = $install.GetUpdateResult(0)
            $requiresReboot = [bool]$install.RebootRequired
            if ([int]$detail.ResultCode -ne 2) { throw ('Installation failed, HRESULT 0x{0:X8}' -f $detail.HResult) }
            $installed.Add($row.label)
        } catch {
            $errors++
            $notes.Add($row.label + ': ' + $_.Exception.Message)
        }
    }
    $state = if ($errors -and -not $installed.Count) {'failed'} elseif ($notes.Count) {'action'} elseif ($installed.Count) {'installed'} else {'noop'}
    $message = if ($notes.Count) {$notes -join "`n"} elseif ($installed.Count) {'Windows Update reported a successful installation.'} else {'None of the selected Windows updates needed installation.'}
    return New-Result $state $message ($installed -join "`n") $requiresReboot
}

function Invoke-HiddenProcess([string]$Path, [string[]]$Arguments, [int]$TimeoutMs = -1) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $Path
    $start.Arguments = ($Arguments | ForEach-Object {
        '"' + ($_ -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1') + '"'
    }) -join ' '
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = [Text.Encoding]::UTF8
    $start.StandardErrorEncoding = [Text.Encoding]::UTF8
    $process = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutMs)) {
            try { $process.Kill() } catch [InvalidOperationException] { }
            throw 'The agent subprocess timed out.'
        }
        @{code=$process.ExitCode;out=$stdout.GetAwaiter().GetResult();err=$stderr.GetAwaiter().GetResult()}
    } finally { $process.Dispose() }
}

function Invoke-WinGet([string[]]$Arguments, [switch]$FullOutput) {
    $timeout = if ($FullOutput -or $Arguments[0] -eq 'export') { 35000 } else { -1 }
    $result = Invoke-HiddenProcess $winget.Source $Arguments $timeout
    $log = ($result.out + "`n" + $result.err).Trim()
    if (-not $FullOutput -and $log.Length -gt 5200) { $log = $log.Substring($log.Length - 5200) }
    return @{code=$result.code; log=$log}
}

function Get-WinGetInventory {
    $file = Join-Path (Split-Path $journal) ('winget-' + [Guid]::NewGuid().ToString('N') + '.json')
    try {
        $export = Invoke-WinGet @('export','--output',$file,'--include-versions','--disable-interactivity')
        if ($export.code -ne 0 -or -not (Test-Path -LiteralPath $file)) {
            throw ('WinGet could not read installed versions. ' + $export.log)
        }
        $data = Get-Content -LiteralPath $file -Encoding UTF8 -Raw | ConvertFrom-Json
        $result = @{}
        foreach ($source in $data.Sources) {
            foreach ($pkg in $source.Packages) {
                if ($pkg.PackageIdentifier -and $pkg.PSObject.Properties['Version']) { $result[$pkg.PackageIdentifier] = $pkg.Version }
            }
        }
        return $result
    } finally { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue }
}

function Update-WinGetPackages([string[]]$Packages, [string[]]$Excluded = @()) {
    if ([Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) {
        return New-Result 'failed' 'Run WinGet CLI in a user session.'
    }
    if (@($Packages | Where-Object { $_ -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,149}$' }).Count -gt 0) {
        return New-Result 'failed' 'Invalid WinGet package ID.'
    }
    $winget = Get-Command winget.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $winget) { return New-Result 'failed' 'WinGet is unavailable to the user. Install App Installer and try winget --version.' }
    $before = Get-WinGetInventory
    $requests = if (@($Packages).Count -gt 0) { $Packages } elseif (@($Excluded | Where-Object { $_ }).Count) { @($before.Keys | Where-Object { $_ -notin $Excluded }) } else { '*' }
    $notes = [Collections.Generic.List[string]]::new()
    $packageOutput = ''
    $attempts = 0
    $failures = 0
    $success = 0
    foreach ($pkg in $requests) {
        if ($pkg -in $Excluded) { continue }
        $argsForWinGet = @('upgrade','--silent','--disable-interactivity')
        if ($pkg -eq '*') { $argsForWinGet += '--all' }
        else { $argsForWinGet += @('--id',$pkg,'--exact') }
        $attempts++
        $attempt = Invoke-WinGet $argsForWinGet
        $hex = '{0:X8}' -f ([int32]$attempt.code)
        $packageOutput += "WinGet $pkg (0x$hex)`n$($attempt.log)`n"
        if ($packageOutput.Length -gt 15000) {
            $packageOutput = "[Earlier output omitted]`n" + $packageOutput.Substring($packageOutput.Length - 14970)
        }
        if ($attempt.code -eq 0) { $success++; $notes.Add("WinGet $pkg reported success.") }
        elseif ($hex -eq '8A15002B') { $notes.Add("WinGet $pkg found no applicable upgrade.") }
        else { $failures++; $notes.Add("WinGet $pkg exited with 0x$hex.") }
    }
    try { $after = Get-WinGetInventory }
    catch {
        $notes.Add($_.Exception.Message)
        return New-Result 'action' ($notes -join "`n") -PackageOutput $packageOutput
    }
    $changes = @(foreach ($pkg in ($after.Keys | Sort-Object)) {
        if (($Packages.Count -eq 0 -or $pkg -in $Packages) -and $before[$pkg] -ne $after[$pkg]) {
            "$pkg $($before[$pkg]) -> $($after[$pkg])"
        }
    })
    $state = if ($failures -eq $attempts -and -not $changes.Count) {'failed'}
        elseif ($failures) {'action'} elseif ($changes.Count) {'installed'}
        elseif ($success) {'action'} else {'noop'}
    if ($success -and -not $changes.Count) { $notes.Add('The WinGet export could not confirm any version changes.') }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
        return New-Result $state ($notes -join "`n") ($changes -join "`n") $true $packageOutput
    }
    return New-Result $state ($notes -join "`n") ($changes -join "`n") -PackageOutput $packageOutput
}

function Import-PatchplanWinGetModule {
    $modulesRoot = Join-Path $env:ProgramFiles 'PowerShell\Modules\Microsoft.WinGet.Client'
    $manifest = Get-ChildItem -LiteralPath $modulesRoot -Filter 'Microsoft.WinGet.Client.psd1' -Recurse -File |
        Where-Object { $_.Directory.Name -match '^\d+\.\d+\.\d+(\.\d+)?$' } |
        Sort-Object -Property { [version]$_.Directory.Name } -Descending | Select-Object -First 1
    if (-not $manifest) { throw 'Microsoft.WinGet.Client is missing from the machine-wide module directory.' }
    Import-Module -Name $manifest.FullName -Global -ErrorAction Stop
}

function Update-SystemWinGetPackages([string[]]$Packages, [string[]]$Excluded = @()) {
    if (-not [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem -or
        -not $settings.PSObject.Properties['acceptWinget'] -or $settings.acceptWinget -ne $true) {
        return New-Result 'failed' 'SYSTEM and locally accepted WinGet agreements are required.'
    }
    if (@($Packages | Where-Object { $_ -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,149}$' }).Count -gt 0) {
        return New-Result 'failed' 'Invalid WinGet package ID.'
    }
    Import-PatchplanWinGetModule
    $before = @(Get-WinGetPackage -AcceptSourceAgreements)
    $candidates = @($before | Where-Object { $_.IsUpdateAvailable -and $_.Id -notin $Excluded -and (@($Packages).Count -eq 0 -or $_.Id -in $Packages) })
    $notes = [Collections.Generic.List[string]]::new()
    $changed = [Collections.Generic.List[string]]::new()
    foreach ($pkg in $Packages) {
        if (-not @($before | Where-Object { $_.Id -eq $pkg }).Count) { $notes.Add("Package $pkg was not found among installed system applications.") }
    }
    $needsReboot = $false
    $failures = 0
    foreach ($pkg in $candidates) {
        try {
            $update = Update-WinGetPackage -PSCatalogPackage $pkg -Mode Silent -Scope System -AcceptPackageAgreements -Confirm:$false
            if ($null -ne $update -and $update.PSObject.Properties['RebootRequired'] -and $update.RebootRequired) { $needsReboot = $true }
            if ($null -ne $update -and $update.PSObject.Properties['Status'] -and [string]$update.Status -ne 'Ok') {
                $notes.Add("$($pkg.Id) returned status $($update.Status).")
            }
            $after = @(Get-WinGetPackage -Id $pkg.Id -MatchOption EqualsCaseInsensitive -AcceptSourceAgreements |
                Where-Object { $_.Source -eq $pkg.Source })
            if ($after.Count -eq 1 -and $after[0].InstalledVersion -and $after[0].InstalledVersion -ne $pkg.InstalledVersion) {
                $changed.Add("$($pkg.Id) $($pkg.InstalledVersion) -> $($after[0].InstalledVersion)")
            } else { $notes.Add("Could not confirm a version change for $($pkg.Id).") }
        } catch { $failures++; $notes.Add("$($pkg.Id): " + $_.Exception.Message) }
    }
    $state = if ($failures -and -not $changed.Count) {'failed'} elseif ($notes.Count) {'action'} elseif ($changed.Count) {'installed'} else {'noop'}
    $message = if ($notes.Count) {$notes -join "`n"} elseif ($changed.Count) {'WinGet reported version changes for system-installed applications.'} else {'No applicable system-wide upgrades were found.'}
    return New-Result $state $message ($changed -join "`n") $needsReboot
}

$Config = [IO.Path]::GetFullPath($Config)
$directory = Split-Path -Parent $Config
if (-not $InventoryOnly) { $script:runnerLog = Join-Path $directory 'runner.log' }
try {
    $settings = Get-Content -LiteralPath $Config -Raw -Encoding UTF8 | ConvertFrom-Json
    $tls = if ($settings.PSObject.Properties['tlsPolicy']) { [string]$settings.tlsPolicy } else { 'SystemDefault' }
    if ($tls -notin 'Tls12','Tls13','SystemDefault') { throw 'Invalid agent TLS policy.' }
    $uri = [Uri]$settings.url
    $allowHttp = $settings.PSObject.Properties['allowHttp'] -and
        ($settings.allowHttp -is [bool]) -and $settings.allowHttp
    if ((($uri.Scheme -ne 'https') -and -not ($uri.Scheme -eq 'http' -and ($uri.IsLoopback -or $allowHttp))) -or
        $uri.AbsolutePath -ne '/' -or $uri.Query -or $uri.Fragment -or $uri.UserInfo) { throw 'Enter an HTTPS origin without a path. LAN HTTP requires explicit test mode.' }
    if ($settings.token -cnotmatch '^[a-f0-9]{64}$') { throw 'Invalid agent token.' }
    if ($settings.channel -notin 'windows-update','winget') { throw 'Invalid agent channel.' }
    . (Join-Path $PSScriptRoot 'Transport.ps1')
    $journal = Join-Path $directory 'pending.json'
    if ($InventoryOnly) {
        . (Join-Path $PSScriptRoot 'Inventory.ps1')
        Get-PatchplanInventory
        return
    }
} catch {
    Write-RunnerFailure $_
    throw
}
$lockPath = Join-Path $directory 'runner.lock'
try { $lock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None) }
catch [IO.IOException] {
    if (($_.Exception.HResult -band 0xffff) -in 32,33) { Write-RunnerLog 'lock-busy'; exit 0 }
    Write-RunnerFailure $_
    throw
} catch {
    Write-RunnerFailure $_
    throw
}
try {
    $transport = if (Get-PatchplanCurl) { 'curl' } else { 'dotnet' }
    Write-RunnerLog 'started' @{transport=$transport;system=[Security.Principal.WindowsIdentity]::GetCurrent().IsSystem;tls=$tls;channel=$settings.channel}
    $raw = $null
    if (Test-Path -LiteralPath $journal) {
        $raw = Get-Content -LiteralPath $journal -Encoding UTF8 -Raw | ConvertFrom-Json
    }
    if ($raw -and $raw.phase -ne 'claiming') {
        Write-RunnerLog 'recovering' @{phase=$raw.phase}
        $entry = @{id=$raw.id;phase=$raw.phase}
        if ($raw.phase -eq 'reboot') {
            if ((Get-BootTime) -ne $raw.boot) { $entry.result = New-Result 'verified' ('A new boot time was observed: ' + (Get-BootTime)) }
            elseif ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - [long]$raw.started -lt 600) { return }
            else { $entry.result = New-Result 'unknown' 'No new boot time was observed within ten minutes. Verify the restart before releasing the host.' }
        } elseif ($raw.phase -eq 'executing') {
            $entry.result = New-Result 'unknown' 'The run was interrupted. Check update status manually before releasing the host.'
        } else {
            $entry.result = New-Result $raw.result.state $raw.result.message $raw.result.installed $raw.result.reboot
            if ($raw.result.PSObject.Properties['packageOutput']) {
                $entry.result.packageOutput = $raw.result.packageOutput
            }
        }
        $entry.phase = 'result'
        Save-Journal $entry
        Publish-Result $entry
        return
    }

    if ($raw) {
        $job = $raw.job
    } else {
        $reply = Invoke-JobApi 'poll' @{agentVersion=$agentVersion;inventoryAttemptProtocol=$true;packageExceptions=$true;wantInstalledPackages=$true;reserveJob=$true;supportsRemoval=$true}
        if ($reply.PSObject.Properties['agentUpdateAvailable'] -and $reply.agentUpdateAvailable) {
            try { if (Update-AgentRuntime) { return } } catch { Write-RunnerFailure $_ }
        }
        if ($null -eq $reply.job -and -not $reply.PSObject.Properties['removal'] -and $reply.PSObject.Properties['inventoryDue'] -and $reply.inventoryDue) {
            $attempt = if ($reply.PSObject.Properties['inventoryAttempt']) { $reply.inventoryAttempt } else { $null }
            if ($attempt) {
                $start = Invoke-JobApi 'poll' @{inventoryStart=$attempt}
                if (-not $start.inventoryStartAccepted) { return }
            }
            $scanFailure = $null
            try {
                $executable = (Get-Process -Id $PID).Path
                $configLiteral = $Config.Replace("'","''")
                $runnerLiteral = $PSCommandPath.Replace("'","''")
                $command = "[Console]::OutputEncoding = [Text.Encoding]::UTF8; " +
                    "`$ErrorActionPreference = 'Stop'; & '$runnerLiteral' -Config '$configLiteral' -InventoryOnly | ConvertTo-Json -Depth 15 -Compress"
                $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
                $scan = Invoke-HiddenProcess $executable @('-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',$encoded) 120000
                if ($scan.code -ne 0 -or -not $scan.out.Trim()) { throw 'The agent received no inventory results.' }
                $snapshot = ConvertFrom-Json -InputObject $scan.out
            } catch {
                $scanFailure = [string]$_.Exception.Message
                if (-not $scanFailure) { $scanFailure = 'The inventory scan failed or timed out.' }
                if ($scanFailure.Length -gt 900) { $scanFailure = $scanFailure.Substring(0,900) }
                Write-RunnerLog 'inventory-failed' @{message=$scanFailure}
            }
            $inventoryPayload = @{packageExceptions=$true;wantInstalledPackages=$true;reserveJob=$true;supportsRemoval=$true}
            if ($attempt) { $inventoryPayload.inventoryAttempt = $attempt }
            if ($scanFailure) { $inventoryPayload.inventoryFailure = $scanFailure }
            else { $inventoryPayload.inventory = $snapshot }
            $reply = Invoke-JobApi 'poll' $inventoryPayload
            if (-not $reply.PSObject.Properties['inventorySuperseded'] -and $null -eq $scanFailure -and $reply.PSObject.Properties['inventoryAccepted'] -and $reply.inventoryAccepted -eq $false) {
                Write-Warning 'Patchplan rejected the inventory report.'
            }
        }
        if ($reply.PSObject.Properties['removal'] -and $reply.removal) {
            if ([string]$reply.removal.id -cnotmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$') { throw 'Invalid host removal identifier.' }
            Remove-LocalAgent $reply.removal.id
            return
        }
        $job = $reply.job
        if ($null -eq $job) { return }
    }
    if ([string]$job.id -cnotmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$') { throw 'Invalid job identifier.' }
    if ($job.PSObject.Properties['reservation']) {
        if (-not $raw) { Save-Journal @{id=$job.id;phase='claiming';job=$job} }
        $reply = Invoke-JobApi 'poll' @{claim=@{id=$job.id;reservation=$job.reservation}}
        if (-not $reply.PSObject.Properties['accepted'] -or $reply.accepted -isnot [bool]) {
            throw 'The server did not confirm the job reservation.'
        }
        if (-not $reply.accepted) {
            Remove-Item -LiteralPath $journal
            return
        }
    } elseif ($raw) { throw 'The job journal does not contain its reservation.' }
    $entry = @{id=$job.id;phase='executing'}
    Save-Journal $entry
    try {
        if ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() -ge [long]$job.deadline) {
            $entry.result = New-Result 'action' 'The start window expired before the job could start.'
        } elseif ($job.action -eq 'reboot' -and $settings.channel -eq 'windows-update') {
            $entry.phase = 'reboot'
            $entry.boot = Get-BootTime
            $entry.started = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
            Save-Journal $entry
            $script:runnerStage = 'request-restart'
            Write-RunnerLog 'restart-requested'
            & "$env:SystemRoot\System32\shutdown.exe" /r /t 0
            Write-RunnerLog 'restart-command-result' @{exitCode=$LASTEXITCODE}
            if ($LASTEXITCODE -eq 0) { return }
            $entry.result = New-Result 'failed' ('shutdown.exe returned code ' + $LASTEXITCODE)
        } elseif ($job.action -eq 'windows-update' -and $settings.channel -eq 'windows-update') {
            $entry.result = Invoke-WindowsUpdates -Packages ([string[]]@($job.packages)) -Excluded $(if ($job.PSObject.Properties['excluded']) { $job.excluded })
        } elseif ($job.action -eq 'winget' -and $settings.channel -eq 'winget') {
            if ($settings.PSObject.Properties['wingetSystem'] -and $settings.wingetSystem) {
                $entry.result = Update-SystemWinGetPackages -Packages ([string[]]@($job.packages)) -Excluded $(if ($job.PSObject.Properties['excluded']) { $job.excluded })
            } else {
                $entry.result = Update-WinGetPackages -Packages ([string[]]@($job.packages)) -Excluded $(if ($job.PSObject.Properties['excluded']) { $job.excluded })
            }
        } else { $entry.result = New-Result 'failed' 'This agent channel does not support the action.' }
    } catch {
        Write-RunnerFailure $_
        $entry.result = New-Result 'failed' $_.Exception.Message
    }
    $entry.phase = 'result'
    Save-Journal $entry
    Publish-Result $entry
} catch {
    Write-RunnerFailure $_
    throw
} finally { $lock.Dispose() }
