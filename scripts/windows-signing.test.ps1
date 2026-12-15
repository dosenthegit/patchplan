# Exercise the real validation function with controlled certificate results on Windows.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$source = Join-Path $PSScriptRoot '..\agents\windows\Runner.ps1'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
$fn = $ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-ReleaseFile'},$true)
. ([scriptblock]::Create($fn.Extent.Text))
function Write-RunnerLog($Event,$Details) {}
function Get-ReleasePolicy { return $script:testPolicy }
function Get-AuthenticodeSignature($LiteralPath) { return $script:result }
$sha = [Security.Cryptography.SHA256]::Create()
try { $pin = [BitConverter]::ToString($sha.ComputeHash([byte[]](1,2,3))).Replace('-','') } finally { $sha.Dispose() }
$script:testPolicy = @{Strict=$true;Mode='enforced';Approved=@((Get-FileHash $source).Hash);Publishers=@($pin)}
$script:result = @{Status='Valid';SignerCertificate=@{RawData=[byte[]](1,2,3)};TimeStamperCertificate=$true}
Assert-ReleaseFile $source -Runner
function Expect-Denial {
    try { Assert-ReleaseFile $source -Runner } catch { if ($_.Exception.Message -eq 'Unapproved agent release.') { return }; throw }
    throw 'An untrusted candidate was accepted.'
}
$script:result.Status='NotSigned'
Expect-Denial
$script:result.Status='Valid'
$script:result.TimeStamperCertificate=$false
Expect-Denial
$script:result.TimeStamperCertificate=$true
$script:testPolicy.Publishers=@('wrong')
Expect-Denial
$script:testPolicy.Publishers=@($pin)
$script:testPolicy.Approved=@('wrong')
Expect-Denial
