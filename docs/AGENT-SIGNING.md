> **2.2.0 pilot** — [Current deployment rules](LOCKED.md) supersede earlier installation instructions below. Runtime downloads, server-triggered upgrades, rollback and remote uninstall are retired. Strict TUF and independent approval are required by the external updater.

# Agent signing pilot

> **2.2.0 pilot:** [Official Trust](OFFICIAL-TRUST.md) is now the default. These advanced Organization Trust procedures remain available. Server-side unsigned bootstrap and distribution are blocked even for older Disabled/Audit profiles. First install via an independently verified local package; do not lower or remove endpoint trust to recover an update.

Use a test instance and one disposable host per platform. Keep production on its previously verified baseline until your installation, upgrade and recovery tests pass. No external signing service, signing key or credentials are bundled. Do not copy a private key into the Patchplan tree, container or API.

## Trust boundaries

Patchplan manages a release catalog. An independent administrator provisions host policy. The server verifies Ed25519 over the exact UTF-8 manifest string, file hashes, profile, platform, version and expiration. Linux uploads must match the running server build byte for byte. Windows binaries change during Authenticode signing. The server checks the signed manifest, script markers, runner version and embedded helper digest. Only Windows verifies Authenticode. Review the Windows build independently before signing. Neither a catalog entry nor a heartbeat attests to the installed code.

The release catalog uses a custom signed manifest. The optional [TUF trust layer](TUF.md) in agent release 2.2.0 adds independently threshold-signed root and targets metadata, signed snapshot/timestamp metadata and signed target withdrawal; it does not provide remote attestation or automatic certificate renewal. Two-person approval in the server workflow remains distinct from TUF key thresholds. A compromised server can still schedule administrative jobs. Restrict its access. Protect the initial installation, system clock, registry and local files independently. User-context WinGet runs under the user and cannot defend against that user replacing their own launcher.

## 1. Create a test profile

On a separate signing machine use a reviewed source checkout, Node 24 or 26 and OpenSSL 3. Run npm ci --ignore-scripts in the project directory first. Example for an isolated lab only, using an ephemeral unencrypted key outside the checkout. Use your own controlled signing tooling for real keys.

```sh
umask 077
keys=$(mktemp -d)
openssl genpkey -algorithm ED25519 -out "$keys/release.pem"
openssl pkey -in "$keys/release.pem" -pubout -out "$keys/public.pem"
node scripts/sign-release.mjs policy "$keys/public.pem" pilot > "$keys/policy.json"
```

Transfer only policy.json to the server using a trusted route. Ensure the container user can read this public file. Start from the release source with the existing environment and persistent volume. Preserve any integration overrides already in use.

```sh
export PATCHPLAN_SIGNING_PUBLIC_POLICY=/etc/patchplan/policy.json
docker compose -f compose.yaml -f compose.signing.yaml up -d --build --force-recreate
```

Alternatively mount a read-only public JSON file and set PATCHPLAN_SIGNING_POLICY_FILE to its container path. Restart after policy edits. Never mount a key directory.

| Mode | Server behavior |
|---|---|
| disabled | Default distribution. No release import. |
| audit | Prefer approved releases. Standard fallback remains available. |
| transition | Audit until deadline (Unix seconds), then enforced. |
| enforced | Managed first installation only. No ordinary unsigned runtime offers. |

Agent policy is separate. Start in audit. Older clients do not enforce policy. An enforced server setting alone cannot secure them. For two-person approval use Enterprise with two distinct, trusted identities.

Optional public policy example. Replace the placeholder with the generated base64 raw public key. The top-level profile is the default. Overrides use immutable host IDs from the JSON report. IDs cannot repeat. Profiles organize releases and do not provide tenant isolation.

```json
{
  "profile":"default","keys":[],"mode":"disabled",
  "profiles":[{
    "profile":"pilot","mode":"audit","keys":["REPLACE_WITH_RAW_PUBLIC_KEY_BASE64"],
    "hosts":["REPLACE_WITH_HOST_ID"],"dual":true,
    "importers":["release-manager"],"approvers":["release-approver"],"deny":[]
  }]
}
```

All signing actions require admin. The optional lists further restrict export/import and publish/revoke. Review the gateway's identity mapping. Use a single top-level pilot profile for first testing.

## 2. Export, sign and publish

Open Administration → Agent signing. Select the profile and target, then Export signing package. Keep the downloaded JSON outside Git. Transfer it to the signing workstation. Verify source revision and build independently. Extracting a file does not establish trust. The CLI will sign the contents of the directory, so never automate blind signing of server downloads.

```sh
node scripts/sign-release.mjs extract "$keys/export.json" "$keys/review"
# Stop and review all files. On Windows complete the Authenticode steps below first.
node scripts/sign-release.mjs sign "$keys/export.json" "$keys/review" "$keys/release.pem" > "$keys/signed.json"
node scripts/sign-release.mjs verify "$keys/signed.json" "$keys/policy.json"
node scripts/sign-release.mjs unpack "$keys/signed.json" "$keys/policy.json" "$keys/verified"
```

Use a single profile policy for offline verification. Unpack creates a new directory only. Keep verified files protected. Do not execute unsigned bootstrap downloaders to install a verified bundle. Import signed JSON → Verify → Publish. Publishing makes a version eligible under existing update settings. It does not force reinstall the same version. The manifest lifetime is 30 days. Renew before expiration. Use a newer agent version to exercise a full signed upgrade from the current release. For a TUF-required profile first follow the independently trusted bootstrap in [TUF deployment](TUF.md); existing local signature pins and approval requirements remain in effect.

## 3. Linux

Provision a single profile at /etc/patchplan-agent/signing.json via configuration management, root-owned mode 0600 under a root-owned 0700 directory. Keep only the relevant profile, mode, public keys, optional deadline and deny list. The file must contain the same profile name and raw keys as the release. Removing it disables verification. Use a trusted initial deployment of the verified bundle for the current release. Run the existing install.sh from that directory with the usual enrollment arguments. The Python bridge requires /usr/bin/openssl with Ed25519 support for signed migration. It validates the binary and all service and rollback files before executing the candidate. A local policy disables ordinary Python self-updates. Use Agent status → Migrate to Go when idle. Existing Go agents need a trusted first upgrade before enforcing signatures. Never run two timers concurrently.

Check journalctl -u patchplan-agent-go.service and the last contact, inventory and policy report. Go checks the version, architecture, digest, signature and expiration before staging a new executable. The existing binary is retained by hard link on the same filesystem for check-in recovery. Recovery is not a guarantee against power loss or a compromised prior installation.

## 4. Windows

Use a Windows signing workstation and a trusted code-signing certificate. In the extracted directory sign patchplan-windows-inventory.exe first. Use a trusted timestamp service. Bind its final digest before signing the PowerShell files. Example from a reviewed checkout, with a certificate from the current user's personal store and a configured RFC 3161 timestamp endpoint.

```powershell
$cert = Get-Item "Cert:\CurrentUser\My\$env:SIGNING_THUMBPRINT"
$dir = 'C:\Signing\review'
$exe = Join-Path $dir 'patchplan-windows-inventory.exe'
signtool.exe sign /sha1 $cert.Thumbprint /fd SHA256 /tr $env:TIMESTAMP_URL /td SHA256 $exe
if ($LASTEXITCODE -ne 0) { throw 'EXE signing failed' }
node scripts/sign-release.mjs bind C:\Signing\export.json $dir
if ($LASTEXITCODE -ne 0) { throw 'Cannot bind helper' }
Get-ChildItem -LiteralPath $dir -Filter *.ps1 | ForEach-Object {
    signtool.exe sign /sha1 $cert.Thumbprint /fd SHA256 /tr $env:TIMESTAMP_URL /td SHA256 $_.FullName
    if ($LASTEXITCODE -ne 0) { throw 'Script signing failed' }
}
Get-ChildItem -LiteralPath $dir | ForEach-Object {
    $s = Get-AuthenticodeSignature -LiteralPath $_.FullName
    if ($s.Status -ne 'Valid' -or !$s.TimeStamperCertificate -or $s.SignerCertificate.Thumbprint -ne $cert.Thumbprint) { throw $_.Name }
}
$sha = [Security.Cryptography.SHA256]::Create()
try { $publisher = [BitConverter]::ToString($sha.ComputeHash($cert.RawData)).Replace('-','') } finally { $sha.Dispose() }
$approved = (Get-FileHash -LiteralPath (Join-Path $dir 'Runner.ps1') -Algorithm SHA256).Hash
$publisher
$approved
```

Complete the Ed25519 sign and verify steps above. Independently validate the expected publisher and file digests on the deployment system. Provision HKLM\SOFTWARE\Patchplan\Signing through GPO in the agent's registry view. Mode is REG_SZ audit, transition or enforced. Publishers is REG_MULTI_SZ of SHA-256 certificate fingerprints. Approved is REG_MULTI_SZ of approved signed Runner.ps1 SHA-256 hashes. Deadline is REG_QWORD Unix seconds for transition. Include both current and next approved hashes for upgrades and rollback. Never derive the approved list from a live download without independent review. An invalid enforced policy can prevent the runner from starting. Keep local recovery access.

Publish before installation so the helper can be retrieved. Use Install-Runner.ps1 from the verified directory with the normal enrollment arguments and -UseSystemExecutionPolicy. Enroll Windows Update and WinGet separately. Check the trusted publisher and certificate chain in the actual task contexts. Test AllSigned in a pilot. Examine runner.log for signing-warning and rollback errors. The local pin list must be maintained externally. Windows uses local Authenticode and digest approvals, not direct Ed25519 verification.

## 5. API and recovery

GET /api/schedule/signing?profile=pilot returns status. POST to the same route with application/json, your normal authenticated administrator session or authenticated gateway and matching Origin. Actions are export (target), import (packet object), verify, download, publish and revoke (id). The server limits JSON to 48 MiB. Configure your proxy accordingly. No additional unauthenticated agent or signing endpoint is exposed.

Export JSON reports local modes and timestamps. Unknown means no evidence. With signing set to true in an integration policy, scoped health rows include signingMode and the existing health.changed webhook includes changes. This is separate from signing release events. Security audit records administrative actions.

To rotate keys, distribute overlapping public keys and pins first, import and approve a new release, verify rollout, then remove old trust. Revoke stops server publication of that record. For compromised keys remove trust locally and centrally, deny affected SHA-256 values on Linux, and remove Windows approvals. A disconnected host cannot learn about a new revocation until policy is delivered. Revoking a release does not uninstall it. Do not enable automatic rollout before testing recovery.
