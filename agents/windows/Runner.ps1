param([Parameter(Mandatory)][string]$Config, [switch]$InventoryOnly,
    [ValidateSet('claim','report','execute','boot','reboot')][string]$GoWorker, [switch]$UpgradeProbe, [switch]$InventoryJson)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$agentVersion = '3.0.0'
$script:runnerLog = $null
$script:runnerStage = 'startup'
$script:inventoryHash = ''
$script:goReady = $false
# PATCHPLAN_WINDOWS_INVENTORY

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
        if ($GoWorker) { $details['workerOperation'] = $GoWorker }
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

function New-Result([string]$State, [string]$Message, [string]$Installed='', [bool]$Reboot=$false, [string]$PackageOutput='', [string]$Code='') {
    return @{state=$State; message=$Message; installed=$Installed; reboot=$Reboot; packageOutput=$PackageOutput; code=$Code}
}

function Invoke-JobApi([string]$Operation, [hashtable]$Payload) {
    if ($Operation -eq 'report') {
        # Persist local diagnostics before the report is redacted and the journal acknowledged.
        $detail = @{state=$Payload.state; id=$Payload.id; message=[string]$Payload.message}
        if ($Payload.ContainsKey('code')) { $detail.code = $Payload.code }
        if ($Payload.ContainsKey('packageOutput')) { $detail.packageOutput = [string]$Payload.packageOutput }
        foreach ($field in 'message','packageOutput') {
            if ($detail.ContainsKey($field) -and $detail[$field].Length -gt 8192) { $detail[$field] = $detail[$field].Substring(0,8192) }
        }
        Save-LastResult $detail
        Write-RunnerLog 'job-result' $detail
        if ($Payload.state -eq 'failed' -and (-not $Payload.ContainsKey('code') -or -not $Payload.code)) { $Payload.code = 'LOCAL_OPERATION_FAILED' }
        $Payload.packageOutput = ''
        $Payload.message = 'Local result: ' + $Payload.state + ' (see protected host logs for details)' 
    }
    if ($Operation -eq 'poll' -and $Payload.ContainsKey('agentVersion')) {
        $account = if ([Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) { 'SYSTEM' } else { 'user' }
        $Payload.agentProfile = if ($settings.PSObject.Properties['profile'] -and $settings.profile -cin 'managed','restricted') { $settings.profile } else { 'inventory' }
        $Payload.guardProfile = 'inventory'
        if ($Payload.agentProfile -ne 'inventory') {
            $denial = Get-GuardDenial 'integrity' $null
            if ($denial -eq '') { $Payload.guardProfile = $Payload.agentProfile } else { $Payload.guardStatus = $denial }
        }
        $Payload.permissions = @{
            account=$account
            patch=((Test-LocalAction $settings.channel) -and (Test-Guard 'patch'))
            bulk=((Test-Guard 'bulk') -and (Test-LocalJob ([pscustomobject]@{action=$settings.channel;packages=@()})))
            reboot=($settings.channel -eq 'windows-update' -and (Test-LocalAction 'reboot') -and (Test-Guard 'restart'))
            remove=(Test-LocalAction 'removal')
            update=(Test-LocalAction 'agent-update')
            tuf=(Test-TufReady)
        }
    }
    $script:runnerStage = 'api-' + $Operation
    $certificate = if ($settings.PSObject.Properties['certPath']) { $settings.certPath } else { '' }
    $request = @{Server=$uri;Operation=$Operation;Payload=$Payload;Token=$settings.token
        TlsPolicy=$tls;CertPath=$certificate}
    $result = Invoke-PatchplanRequest @request -UseDotNet:($GoWorker -in 'claim','report')
    Write-RunnerLog 'api-success'
    return $result
}

# The machine administrator provisions this policy separately from Patchplan.
function Get-ReleasePolicy {
    $key = 'HKLM:\SOFTWARE\Patchplan\Signing'
    if (-not (Test-Path -LiteralPath $key -ErrorAction Stop)) { return @{Mode='disabled';Strict=$false} }
    $p = Get-ItemProperty -LiteralPath $key -ErrorAction Stop
    if ($p.Mode -notin 'audit','transition','enforced' -or -not $p.Publishers) { throw 'Invalid local signing policy.' }
    $strict = $p.Mode -eq 'enforced' -or ($p.Mode -eq 'transition' -and [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -ge [long]$p.Deadline)
    return @{Mode=$p.Mode.ToLowerInvariant();Strict=$strict;Publishers=@($p.Publishers);Approved=@($p.Approved)}
}
# Independently deployed by machine administration, never by the agent.
function Get-TufPaths {
    return @{Policy=(Join-Path $env:ProgramData 'PatchplanTrust\policy.json');
             Verifier=(Join-Path $env:ProgramFiles 'PatchplanTrust\patchplan-tuf.exe')}
}
function Test-TufReady {
    $paths = Get-TufPaths
    return [bool]((Test-Path -LiteralPath $paths.Policy -PathType Leaf) -and (Test-Path -LiteralPath $paths.Verifier -PathType Leaf))
}
function Assert-TufTrustPath([string]$Path) {
    $trusted = @('S-1-5-18','S-1-5-32-544')
    foreach ($item in @($Path,(Split-Path -Parent $Path))) {
        if ((Get-Item -LiteralPath $item -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'TUF trust reparse point.' }
        $acl = Get-Acl -LiteralPath $item
        if ($trusted -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) { throw 'TUF trust owner must be SYSTEM or Administrators.' }
        foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -eq 'Allow' -and -not ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
                ($rule.FileSystemRights.value__ -band 0x500d0156) -and $trusted -notcontains $rule.IdentityReference.Value) { throw 'TUF trust path is writable by an untrusted principal.' }
        }
    }
}
function Assert-TufArtifact([string]$Path,[string]$Name,[string]$Version) {
    $paths = Get-TufPaths
    if (-not (Test-Path -LiteralPath $paths.Policy -ErrorAction Stop)) { return }
    if (-not (Test-TufReady)) { throw 'TUF trust verifier missing.' }
    Assert-TufTrustPath $paths.Policy
    Assert-TufTrustPath $paths.Verifier
    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    $result = Invoke-HiddenProcess $paths.Verifier @('verify',$paths.Policy,$Version,($Name+'='+$hash)) 105000
    if ($result.code -ne 0) { Write-RunnerLog 'tuf-rejected' @{version=$Version;artifact=$Name}; throw 'TUF rejected agent artifact.' }
    Write-RunnerLog 'tuf-verified' @{version=$Version;artifact=$Name}
}

function Assert-ReleaseFile([string]$Path, [switch]$Runner) {
    $policy = Get-ReleasePolicy
    if ($policy.Mode -eq 'disabled') { return }
    $result = Get-AuthenticodeSignature -LiteralPath $Path
    $valid = $result.Status -eq 'Valid' -and $result.TimeStamperCertificate
    if ($valid) {
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $pin = [BitConverter]::ToString($sha.ComputeHash($result.SignerCertificate.RawData)).Replace('-','') }
        finally { $sha.Dispose() }
        $valid = $policy.Publishers -contains $pin
    }
    if ($Runner -and $valid) { $valid = $policy.Approved -contains (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash }
    if (-not $valid) {
        Write-RunnerLog 'signing-warning' @{mode=$policy.Mode;status=[string]$result.Status}
        if ($policy.Strict -or $result.Status -ne 'NotSigned') { throw 'Unapproved agent release.' }
    }
}

# Only an administrator/user in the installed local execution context can set
# these flags in runner.json. The server cannot modify these values.
function Test-LocalAction([string]$Action) {
    if ($uri.Scheme -ne 'https' -or -not $settings.PSObject.Properties['profile'] -or $settings.profile -cnotin 'managed','restricted') { return $false }
    $field = switch ($Action) {
        'windows-update' { 'allowPatch' }
        'winget' { 'allowPatch' }
        'reboot' { 'allowReboot' }
        default { return $false }
    }
    if ($settings.PSObject.Properties[$field]) {
        return ($settings.$field -is [bool] -and $settings.$field)
    }
    return $false
}
function Test-LocalJob($Offer) {
    if (-not (Test-JobPackages $Offer) -or -not (Test-LocalAction $Offer.action)) { return $false }
    if ($Offer.action -eq 'reboot' -or $Offer.packages.Count -gt 0) { return $true }
    if (-not $settings.PSObject.Properties['allowPatchAll']) { return $false }
    return ($settings.allowPatchAll -is [bool] -and $settings.allowPatchAll)
}
function Test-JobPackages($Offer) {
    if ($Offer.action -isnot [string]) { return $false }
    if ($Offer.action -eq 'reboot') {
        if ($settings.channel -ne 'windows-update') { return $false }
        return ((-not $Offer.PSObject.Properties['packages'] -or ($Offer.packages -is [array] -and $Offer.packages.Count -eq 0)) -and (-not $Offer.PSObject.Properties['excluded'] -or $null -eq $Offer.excluded -or @($Offer.excluded).Count -eq 0))
    }
    if ($Offer.action -ne $settings.channel -or -not $Offer.PSObject.Properties['packages'] -or $Offer.packages -isnot [array]) { return $false }
    $pattern = if ($settings.channel -eq 'windows-update') { '^KB[0-9]{4,10}\z' } else { '^[A-Za-z0-9][A-Za-z0-9._-]{0,149}\z' }
    $excluded = @()
    if ($Offer.PSObject.Properties['excluded'] -and $null -ne $Offer.excluded) {
        if ($Offer.excluded -isnot [array]) { return $false }
        $excluded = $Offer.excluded
    }
    if ($Offer.packages.Count -gt 50 -or @($excluded).Count -gt 2500) { return $false }
    foreach ($value in @($Offer.packages)+@($excluded)) {
        if ($value -isnot [string] -or $value -notmatch $pattern) { return $false }
    }
    return $true
}
function Get-ReportedTrustMode {
    $local = Get-ReleasePolicy
    if ($local.Mode -eq 'disabled' -and (Test-TufReady)) { return 'tuf' }
    return $local.Mode
}

function Get-GuardDenial([string]$Mode,$Offer) {
    if ($settings.channel -cnotin 'windows-update','winget') { return 'LOCAL_POLICY_DENIED' }
    try {
        $base = 'C:\Program Files\Patchplan Guard'
        $path = Join-Path $base 'patchplan-guard.exe'
        if (-not [IO.File]::Exists($path)) { return 'GUARD_NOT_INSTALLED' }
        if (-not [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) { return 'LOCAL_POLICY_DENIED' }
        if (-not $settings.PSObject.Properties['profile'] -or $settings.profile -isnot [string] -or $settings.profile -cnotin 'managed','restricted') { return 'LOCAL_POLICY_DENIED' }
        # Never execute a Guard or trust a policy writable by an ordinary user.
        foreach ($item in @($path,(Join-Path $base ($settings.channel+'.json')),(Join-Path $base ($settings.channel+'.manifest.json')),(Join-Path $base $settings.channel))) {
            Assert-TufTrustPath $item
        }
        & $path $settings.channel $settings.profile | Out-Null
        $status = $LASTEXITCODE
        if ($status -eq 0) {
            if ($Mode -eq 'admit') {
                $body = $Offer | Select-Object id,action,deadline,packages,excluded,@{Name="profile";Expression={$settings.profile}}
                ($body | ConvertTo-Json -Compress -Depth 5) | & $path $settings.channel admit | Out-Null
            } else { & $path $settings.channel $Mode | Out-Null }
            $status = $LASTEXITCODE
        }
        switch ($status) {
            0 { return '' }
            10 { return 'GUARD_POLICY_INVALID' }
            11 { return 'INTEGRITY_CHECK_FAILED' }
            12 { return 'OUTSIDE_MAINTENANCE_WINDOW' }
            13 { return 'START_WINDOW_EXPIRED' }
            14 { return 'PATCH_NOT_ALLOWED' }
            15 { return 'BULK_PATCH_NOT_ALLOWED' }
            16 { return 'REBOOT_NOT_ALLOWED' }
            17 { return 'APPROVAL_REQUIRED' }
            18 { return 'GUARD_REPLAY_OR_RATE_LIMIT' }
            19 { return 'GUARD_PROFILE_MISMATCH' }
            default { return 'GUARD_DENIED' }
        }
    } catch { return 'GUARD_POLICY_INVALID' }
}
function Test-Guard([string]$Mode,$Offer) { return ((Get-GuardDenial $Mode $Offer) -eq '') }
function Get-MaintenanceDenial($Offer) {
    if (-not (Test-JobPackages $Offer)) { return 'LOCAL_POLICY_DENIED' }
    if ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() -ge [long]$Offer.deadline) { return 'START_WINDOW_EXPIRED' }
    if ($uri.Scheme -ne 'https' -or -not $settings.PSObject.Properties['profile'] -or $settings.profile -cnotin 'managed','restricted') { return 'LOCAL_POLICY_DENIED' }
    if (-not (Test-LocalAction $Offer.action)) {
        if ($Offer.action -eq 'reboot') { return 'REBOOT_NOT_ALLOWED' }
        return 'PATCH_NOT_ALLOWED'
    }
    if (-not (Test-LocalJob $Offer)) { return 'BULK_PATCH_NOT_ALLOWED' }
    return (Get-GuardDenial 'admit' $Offer)
}

function Save-LastResult([hashtable]$Detail) {
    $path = Join-Path $directory 'last-result.json'
    if ([IO.File]::Exists($path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected result path.' }
    $tmp = Join-Path $directory ([guid]::NewGuid().ToString('N')+'.result.tmp')
    $Detail.time = [DateTimeOffset]::UtcNow.ToString('o')
    $bytes = [Text.Encoding]::UTF8.GetBytes(($Detail | ConvertTo-Json -Depth 8 -Compress))
    try {
        $stream = [IO.File]::Open($tmp,'CreateNew','Write','None')
        try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
        if ([IO.File]::Exists($path)) { [IO.File]::Replace($tmp,$path,$null) } else { [IO.File]::Move($tmp,$path) }
    } finally { if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) } }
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
    if (@($Packages).Count -gt 50 -or @($Excluded).Count -gt 2500 -or @(@($Packages)+@($Excluded) | Where-Object { $null -ne $_ -and $_ -notmatch '^KB[0-9]{4,10}\z' }).Count -gt 0) {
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

function Get-GoExecutable {
    $binary = Join-Path $directory 'patchplan-windows-inventory.exe'
    foreach ($path in @($directory,$binary)) {
        if ((Get-Item -LiteralPath $path -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected reparse point.' }
    }
    if (-not $script:inventoryHash -or (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash -ne $script:inventoryHash) { throw 'Install the verified local helper.' }
    Assert-ReleaseFile $binary
    return $binary
}

function Test-GoRuntime {
    if (-not $script:inventoryHash -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { return $false }
    $script:goRuntimeStep = 'resolve-runtime'
    $binary = Get-GoExecutable
    try {
        $script:goRuntimeStep = 'launch-runtime-check'
        $probe = Invoke-HiddenProcess $binary @('--check-runtime') 15000
        $script:goRuntimeStep = 'validate-runtime-check'
        if ($probe.code -ne 0 -or $probe.out.Trim() -ne 'patchplan-windows-go:1') {
            throw 'The Go executable failed its runtime check.'
        }
        return $true
    } finally {
        # The local executable is immutable.
    }
}

function Initialize-GoRuntime([string]$RunnerPath) {
    try { $script:goReady = Test-GoRuntime }
    catch {
        Write-RunnerLog 'go-runtime-failed' @{version=$agentVersion}
        $script:goReady = $false
        return $false
    }
    return $script:goReady
}

function Invoke-CentralWindowsScan {
    $claim = Invoke-JobApi 'poll' @{trivy=@{action='claim'}}
    if (-not $claim.id) { return }
    try {
        $scan = Invoke-HiddenProcess (Get-GoExecutable) @('--evidence') 90000
        if ($scan.code -ne 0 -or -not $scan.out.Trim() -or [Text.Encoding]::UTF8.GetByteCount($scan.out) -gt 750000) { throw 'Windows registry inventory failed or exceeded the request limit.' }
        $evidence = ConvertFrom-Json -InputObject $scan.out
    } catch {
        Write-RunnerFailure $_
        $evidence = @{platform='windows';failed=$true}
    }
    $null = Invoke-JobApi 'poll' @{trivy=@{action='evidence';id=$claim.id;evidence=$evidence}}
}

function Invoke-GoJob($Offer) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = Get-GoExecutable
    # Win32 filenames cannot contain quotes. These are resolved file paths.
    $start.Arguments = '--run-job "{0}" "{1}" "{2}" "{3}"' -f (Get-Process -Id $PID).Path,$PSCommandPath,$Config,$settings.channel
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardError = $true
    $start.StandardErrorEncoding = [Text.Encoding]::UTF8
    $process = [Diagnostics.Process]::Start($start)
    try {
        $stderr = $process.StandardError.ReadToEndAsync()
        $json = if ($null -eq $Offer) { 'null' } else { ConvertTo-Json -InputObject $Offer -Depth 10 -Compress }
        $bytes = [Text.Encoding]::UTF8.GetBytes($json)
        $process.StandardInput.BaseStream.Write($bytes,0,$bytes.Length)
        $process.StandardInput.Close()
        $process.WaitForExit()
        if ($process.ExitCode -ne 0) {
            $diagnostic = $stderr.GetAwaiter().GetResult().Trim()
            if ($diagnostic -match 'Windows adapter operation (claim|report|execute|boot|reboot) (failed|timed out|returned invalid JSON)(: exit status -?[0-9]+)?') {
                Write-RunnerLog 'go-job-process-failed' @{exitCode=$process.ExitCode;detail=$Matches[0]}
            } else {
                Write-RunnerLog 'go-job-process-failed' @{exitCode=$process.ExitCode}
            }
            throw 'The Windows Go job process failed. Its job journal has been retained.'
        }
    } finally { $process.Dispose() }
}

function Invoke-GoWorker([string]$Operation) {
    [Console]::InputEncoding = [Text.Encoding]::UTF8
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    $ProgressPreference = 'SilentlyContinue'
    $WarningPreference = 'SilentlyContinue'
    $requestJson = [Console]::In.ReadToEnd()
    $request = if ($requestJson -ne 'null') { ConvertFrom-Json -InputObject $requestJson }
    switch ($Operation) {
        'claim' { Invoke-JobApi 'poll' @{claim=@{id=$request.id;reservation=$request.reservation}} }
        'report' {
            $payload = @{}
            foreach ($property in $request.PSObject.Properties) { $payload[$property.Name] = $property.Value }
            Invoke-JobApi 'report' $payload
        }
        'boot' { Get-BootTime }
        'reboot' { throw 'Restart requires the complete local job context.' }
        'execute' {
            if ($request.action -ne $settings.channel -or -not (Test-JobPackages $request)) { throw 'Invalid job action or package list.' }
            $denial = Get-MaintenanceDenial $request
            if ($denial) { return New-Result 'action' ('Local maintenance denied: '+$denial) -Code $denial }
            if ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() -ge [long]$request.deadline) {
                return New-Result 'action' 'The start window expired before the job could start.' -Code 'START_WINDOW_EXPIRED'
            }
            $packages = [string[]]@($request.packages)
            $excluded = @()
            if ($request.PSObject.Properties['excluded'] -and $null -ne $request.excluded) { $excluded = [string[]]@($request.excluded) }
            if ($settings.channel -eq 'windows-update') {
                Invoke-WindowsUpdates -Packages $packages -Excluded $excluded
            } elseif ($settings.PSObject.Properties['wingetSystem'] -and $settings.wingetSystem) {
                Update-SystemWinGetPackages -Packages $packages -Excluded $excluded
            } else {
                Update-WinGetPackages -Packages $packages -Excluded $excluded
            }
        }
    }
}

function Invoke-WinGet([string[]]$Arguments, [switch]$FullOutput) {
    $joined = $Arguments -join ' '
    $valid = $joined -in 'source list --disable-interactivity','upgrade --disable-interactivity','upgrade --silent --disable-interactivity --all'
    if ($Arguments.Count -eq 6 -and ($Arguments[0..3] -join ' ') -eq 'upgrade --silent --disable-interactivity --id' -and $Arguments[3] -eq '--id' -and $Arguments[5] -eq '--exact') {
        $valid = $Arguments[4] -match '^[A-Za-z0-9][A-Za-z0-9._-]{0,149}\z'
    }
    if ($Arguments.Count -eq 5 -and $Arguments[0] -eq 'export' -and $Arguments[1] -eq '--output' -and $Arguments[3] -eq '--include-versions' -and $Arguments[4] -eq '--disable-interactivity') {
        $valid = (Split-Path -Parent $Arguments[2]) -eq $directory -and (Split-Path -Leaf $Arguments[2]) -match '^winget-[a-f0-9]{32}\.json$'
    }
    if (-not $valid) { throw 'WinGet command rejected by local allowlist.' }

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
    if (@($Packages).Count -gt 50 -or @($Excluded).Count -gt 2500 -or @(@($Packages)+@($Excluded) | Where-Object { $null -ne $_ -and $_ -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,149}\z' }).Count -gt 0) {
        return New-Result 'failed' 'Invalid WinGet package ID.'
    }
    $winget = Get-Command winget.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $winget) { return New-Result 'failed' 'WinGet is unavailable to the user. Install App Installer and try winget --version.' }
    $before = Get-WinGetInventory
    foreach ($id in $Packages) { if (-not $before.ContainsKey($id)) { return New-Result 'action' 'Selected application is not present in the local WinGet inventory.' } }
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
    if (@($Packages).Count -gt 50 -or @($Excluded).Count -gt 2500 -or @(@($Packages)+@($Excluded) | Where-Object { $null -ne $_ -and $_ -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,149}\z' }).Count -gt 0) {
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
if (-not $InventoryOnly -and -not $UpgradeProbe) { $script:runnerLog = Join-Path $directory 'runner.log' }
try {
    if ((Get-ReleasePolicy).Strict) { Assert-ReleaseFile $PSCommandPath -Runner }
    $settings = Get-Content -LiteralPath $Config -Raw -Encoding UTF8 | ConvertFrom-Json
    $tls = if ($settings.PSObject.Properties['tlsPolicy']) { [string]$settings.tlsPolicy } else { 'SystemDefault' }
    if ($tls -notin 'Tls12','Tls13','SystemDefault') { throw 'Invalid agent TLS policy.' }
    $uri = [Uri]$settings.url
    if ($uri.Scheme -ne 'https' -or
        $uri.AbsolutePath -ne '/' -or $uri.Query -or $uri.Fragment -or $uri.UserInfo) { throw 'Enter an HTTPS origin without a path.' }
    if ($settings.token -cnotmatch '^[a-f0-9]{64}$') { throw 'Invalid agent token.' }
    if ($settings.channel -notin 'windows-update','winget') { throw 'Invalid agent channel.' }
    . (Join-Path $PSScriptRoot 'Transport.ps1')
    $journal = Join-Path $directory 'pending.json'
    if ($UpgradeProbe) {
        $null = Test-GoRuntime
        $probe = Invoke-HiddenProcess (Get-Process -Id $PID).Path @('-NoLogo','-NoProfile','-NonInteractive',
            '-File',$PSCommandPath,'-Config',$Config,'-InventoryOnly','-InventoryJson') 120000
        # The candidate must start its inventory subprocess and return a structured snapshot.
        if ($probe.code -ne 0 -or -not $probe.out.Trim()) { throw 'Candidate inventory process failed.' }
        $snapshot = ConvertFrom-Json -InputObject $probe.out
        if (-not $snapshot -or -not $snapshot.PSObject.Properties['updateState'] -or $snapshot.updateState -cne 'ok') {
            throw 'Candidate inventory did not complete successfully.'
        }
        $ready = Invoke-JobApi 'poll' @{windowsRuntimeProbe=$true}
        if (-not $ready.PSObject.Properties['ok'] -or $ready.ok -ne $true) {
            throw 'The server did not confirm the Windows runtime probe.'
        }
        Write-Output ('ready:' + $agentVersion)
        return
    }
    if ($GoWorker) {
        $result = Invoke-GoWorker $GoWorker
        ConvertTo-Json -InputObject $result -Depth 10 -Compress
        return
    }
    if ($InventoryOnly) {
        . (Join-Path $PSScriptRoot 'Inventory.ps1')
        if ($InventoryJson) {
            [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
            $snapshot = Get-PatchplanInventory
            ConvertTo-Json -InputObject $snapshot -Depth 15 -Compress
        } else {
            Get-PatchplanInventory
        }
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
    $journalIssue = ''
    $goJournal = Join-Path $directory 'pending-go.json'
    if (Test-Path -LiteralPath $journal) {
        try {
            $raw = Get-Content -LiteralPath $journal -Encoding UTF8 -Raw | ConvertFrom-Json
            if (-not $raw -or $raw.phase -cnotin 'claiming','executing','reboot','result' -or
                [string]$raw.id -cnotmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$') {
                throw 'Invalid Windows job journal.'
            }
            if (($raw.phase -eq 'claiming' -and -not $raw.job) -or
                ($raw.phase -eq 'result' -and -not $raw.result) -or
                ($raw.phase -eq 'reboot' -and (-not $raw.boot -or [long]$raw.started -le 0))) {
                throw 'Incomplete Windows job journal.'
            }
        } catch {
            $journalIssue = 'unreadable'
            Write-RunnerFailure $_
        }
        if (Test-Path -LiteralPath $goJournal) { $journalIssue = 'conflict' }
    }
    if ($journalIssue) {
        Write-RunnerLog 'job-journal-blocked' @{reason=$journalIssue}
        $null = Invoke-JobApi 'poll' @{agentVersion=$agentVersion;windowsJournalBlocked=$journalIssue}
        return
    }
    if (Test-Path -LiteralPath $goJournal) {
        try { Invoke-GoJob $null }
        catch {
            Write-RunnerFailure $_

            throw
        }
        return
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
            if ($raw.result.PSObject.Properties['code']) { $entry.result.code = $raw.result.code }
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
        if (-not (Initialize-GoRuntime $PSCommandPath)) { return }
        $windowsEvidence = $settings.channel -eq 'windows-update' -and $script:goReady
        $nativeCheck = $windowsEvidence -and [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem -and (Test-Path -LiteralPath 'C:\Program Files\PatchplanTrust\native.json')
        $reply = Invoke-JobApi 'poll' @{localReleaseCheck=$nativeCheck;agentVersion=$agentVersion;signingMode=(Get-ReportedTrustMode);tufReady=(Test-TufReady);trivyEvidence=$windowsEvidence;inventoryAttemptProtocol=$true;packageExceptions=$true;wantInstalledPackages=$true;reserveJob=$true;supportsRemoval=$false}
        if ($nativeCheck -and $reply.PSObject.Properties['checkLocalRelease'] -and $reply.checkLocalRelease -is [bool] -and $reply.checkLocalRelease -and $null -eq $reply.job) {
            try { [IO.File]::Open((Join-Path $directory 'release-check.request'),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write).Dispose() } catch [IO.IOException] {}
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
                $scan = Invoke-HiddenProcess $executable @('-NoLogo','-NoProfile','-NonInteractive',
                    '-File',$PSCommandPath,'-Config',$Config,'-InventoryOnly','-InventoryJson') 120000
                if ($scan.code -ne 0 -or -not $scan.out.Trim()) {
                    Write-RunnerLog 'inventory-process-failed' @{exitCode=$scan.code;stdoutLength=$scan.out.Length;stderrLength=$scan.err.Length}
                    throw ('The Windows inventory process returned no usable results (exit code {0}).' -f $scan.code)
                }
                $snapshot = ConvertFrom-Json -InputObject $scan.out
            } catch {
                $scanFailure = [string]$_.Exception.Message
                if (-not $scanFailure) { $scanFailure = 'The inventory scan failed or timed out.' }
                if ($scanFailure.Length -gt 900) { $scanFailure = $scanFailure.Substring(0,900) }
                Write-RunnerLog 'inventory-failed' @{message=$scanFailure}
            }
            $inventoryPayload = @{packageExceptions=$true;wantInstalledPackages=$true;reserveJob=$true;supportsRemoval=$false;trivyEvidence=$windowsEvidence}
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
            throw 'Remote removal disabled.'
            return
        }
        if ($windowsEvidence -and $reply.PSObject.Properties['trivyDue'] -and $reply.trivyDue) {
            Invoke-CentralWindowsScan
            return
        }
        $job = $reply.job
        if ($null -eq $job) { return }
    }
    if (($job.deadline -isnot [long] -and $job.deadline -isnot [int]) -or $job.deadline -le 0) { throw 'Invalid job deadline.' }
    if (-not (Test-JobPackages $job)) { throw 'Invalid job action or package list.' }
    if (-not $raw -and $job.action -ne 'reboot' -and $script:goReady -and
            $job.PSObject.Properties['reservation']) {
        Invoke-GoJob $job
        return
    }
    if ([string]$job.id -cnotmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$') { throw 'Invalid job identifier.' }
    if ($job.PSObject.Properties['reservation'] -and [string]$job.reservation -cmatch '^[a-f0-9]{32}$') {
        if (-not $raw) { Save-Journal @{id=$job.id;phase='claiming';job=$job} }
        $reply = Invoke-JobApi 'poll' @{claim=@{id=$job.id;reservation=$job.reservation}}
        if (-not $reply.PSObject.Properties['accepted'] -or $reply.accepted -isnot [bool]) {
            throw 'The server did not confirm the job reservation.'
        }
        if (-not $reply.accepted) {
            Remove-Item -LiteralPath $journal
            return
        }
    } else { throw 'The job offer does not contain a valid reservation.' }
    $entry = @{id=$job.id;phase='executing'}
    Save-Journal $entry
    try {
        $denial = Get-MaintenanceDenial $job
        if ($denial) {
            $entry.result = New-Result 'action' ('Local maintenance denied: '+$denial) -Code $denial
        } elseif ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() -ge [long]$job.deadline) {
            $entry.result = New-Result 'action' 'The start window expired before the job could start.' -Code 'START_WINDOW_EXPIRED'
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
            $entry.result = New-Result 'failed' ('shutdown.exe returned code ' + $LASTEXITCODE) -Code 'RESTART_FAILED'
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
