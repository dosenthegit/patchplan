#Requires -Version 5.1
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
foreach ($name in 'agents/windows/Install-Runner.ps1','agents/windows/Runner.ps1','deployment/native/Configure-Guard.ps1','deployment/native/Uninstall-Runner.ps1','deployment/native/Native.ps1') {
 $errors=$null;$tokens=$null
 $null=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root $name),[ref]$tokens,[ref]$errors)
 if ($errors.Count) {throw ($name+': '+($errors -join '; '))}
}
Write-Output 'Deployment scripts parse successfully. Live install/removal still requires disposable Windows hosts.'
