# Patchplan 3.0.0 · Local update candidate

**Current candidate:** see [3.0.0 implementation and verification](3.0-IMPLEMENTATION.md) for updated Guard provisioning, removal, credential rotation and outstanding acceptance tests.

This is source for a pilot. Do not roll out to production. Use disposable machines. Keep an independent backup and recovery path. Never execute instructions copied from a compromised console without checking against trusted deployment code.

## Trust boundaries

Patchplan receives inventory and may send a Boolean hint at an idle poll. A host administrator controls the release project, route, verification material, application approval and controller installation. The agent creates an empty request file. The local controller ignores its contents. An operator cannot select a URL, command, package name, key, version or release through the check API. Checks are best effort and expire on the server after 24 hours. Delivery is not proof of installation. Confirm the installed version locally.

The controller compares the locally approved version with its last activated version. Unchanged approvals do not cause network downloads. The normal timer checks every 15 minutes, with a one-day retry interval for changed approvals and a one-hour interval when requested. A local self-update bypasses the interval. Independently staged Linux package changes can activate on service start. No code change is authorized by a server image upgrade alone.

Use independent configuration management for strict TUF policy, trusted roots, controller, signer identity, approval.json, Guard and its new manifest pin. See [Independent deployment](LOCKED.md), sections 1–4. Never give these deployment credentials to Patchplan. Keep server containers read-only apart from designated data paths. A compromised process can still change its own writable data and display misleading status. Use Restricted for independently authorized maintenance or Inventory for reporting. Native package managers and their trusted repositories can install privileged code. Protect those separately. A local administrator can override local controls.

The native packages hold the agent binaries and scripts inside a signed packet. They deliberately have no installation script that starts newly downloaded code. Install the separate controller once from a reviewed source. Do not combine with the old refresh timer. Existing registered machines must use their current external deployment until migrated independently. Do not delete runner.json or change the route to get around a failed verification.

## Protected builds

Use a reviewed protected tag matching package.json, initially v3.0.0. Configure the GitHub environment agent-release with an independent reviewer, protected tag rules and disposable, isolated self-hosted runners with label patchplan-release and the platform label. Never use these runners for pull requests. The workflow .github/workflows/native-agents.yml is manually dispatched. Use Node 24, npm, Go 1.27.5, Python 3 and a preinstalled patchplan-sign adapter. This adapter accepts a manifest filename and an output filename. It must sign the exact manifest bytes with the independently authorized Ed25519 signer, emitting exactly 64 raw signature bytes. Deny signing before independent approval. Keep the private key off the runner. Set RELEASE_PROFILE, POLICY_LINUX and POLICY_WINDOWS to the organization profile and absolute public policy paths. Use scripts/sign-release.mjs policy with a public PEM and the matching profile to generate the public verification policy. CI handles the detached signature with prepare and attach.

- Linux needs Bash, GPG with access to the authorized signing identity, gpgv, dpkg-deb and nFPM. Set GPG_SIGNING_KEY to one full trusted fingerprint. The job builds amd64 and arm64 binaries, signs packets and emits DEB, RPM and APK with detached signatures. Have the repository service perform native package and index signing as required.
- Windows needs PowerShell 7.4+, WiX 4, Windows SDK SignTool, WinGet and an accessible trusted signing certificate. Set RELEASE_CERT to its thumbprint and TIMESTAMP_URL to the HTTPS timestamp service. Set WINGET_ID to the intended identifier. The build signs the Go helper, binds its hash into the runner, signs scripts and signs the enclosing MSI. It emits the WinGet manifest with PPORIGIN=winget and a signed Native.ps1. Both platform builds also emit separately signed Guard, TUF and local deployment utilities under trust-tools.
- The default outputs are workflow artifacts. Explicit publish uses IMPORT_LINUX and IMPORT_WINDOWS for HTTPS import gateways with secrets IMPORT_TOKEN_LINUX and IMPORT_TOKEN_WINDOWS. The gateway must support authenticated PUT per filename with If-None-Match *, stage files until complete, verify them and publish signed repository metadata. This is not a universal repository API. Adapt deployment/native/publish.py to the repository service if needed. The generated WinGet URL points to the GitHub release. Set MSI_PUBLIC_BASE to the actual downloadable directory in a custom pipeline.
- For GitLab or another CI call deployment/native/build-linux.sh and deployment/native/build-windows.ps1 on separate isolated workers after npm ci --ignore-scripts. Set RELEASE_TAG, RELEASE_PROFILE and RELEASE_POLICY directly along with the applicable platform variables above. On Windows set MSI_PUBLIC_BASE. Collect dist-native only. Never publish signing-out or CI secrets. The signed trust-tools subdirectory is for separate, independent provisioning and is deliberately excluded from automatic repository imports.

For GitHub downloads publish linux-amd64.packet.json and its .asc, the arm64 equivalents and patchplan-agent-release-3.0.0.msi as assets under v3.0.0. The workflow does not modify a GitHub release. Publish matching TUF metadata independently. Check the final signed packet and pin Version, ManifestSHA256 and ReleaseKey in approval.json as described in LOCKED.md. The signature must still be valid at activation. Never take the approval or MSI digest solely from the download location.

## New Linux host

Install the native package from a previously authenticated source. Verify the detached package signature with a separately trusted key before installation. For repository mode configure the signed source and keys through host management first. The URL option checks an existing repository, it never adds keys or sources. Install Python 3.9+, Bash, gpgv, curl, flock, shadow tools, a supported package manager and systemd or Alpine OpenRC. Install patchplan-tuf at /usr/local/lib/patchplan-trust/patchplan-tuf. Provision /etc/patchplan-agent/tuf.json and approval.json under root ownership. Use an independently verified checkout for this command.

```bash
sudo bash deployment/native/install-controller.sh
sudo /usr/local/sbin/patchplan-agent register --auto --server https://patchplan.example.org --cert /etc/device.pem --key /etc/device.key
```

Enter the one-use code at the prompt or provide it on standard input through a secure secret manager. Inventory is the default. Choose --profile restricted when Guard and independent approvals are ready. Replace --auto with exactly one of the following options as needed.

- --github-release uses public GitHub packets only. Override the project with --project owner/repository. The updater validates using the key copied from the independently trusted bootstrap package. A subsequent package cannot silently rotate that key. Distribute replacement keys independently.
- --package-repository https://pkg.example.org requires one matching package source. No fallback on a missing or conflicting source. APT uses madison, DNF uses package locations and APK uses policy. Use HTTPS base URLs without credentials. Mirrors and nonstandard output may require local configuration.
- --auto queries registered repositories first. A successful empty result selects GitHub. Repository errors stop the check. For GitHub-only hosts exclude patchplan-agent-release from general OS upgrades if staging of unused packets is undesirable.

The native package must already be installed. The controller only upgrades that package. The package manager may also upgrade it during normal maintenance. A systemd pre-start unit or OpenRC startup hook checks staged updates. Active installation takes the agent lock and preserves credentials. Review /etc/patchplan-agent/native.json and native-installed.json. For an explicit local check run sudo /usr/local/sbin/patchplan-agent self-update.

## New Windows machine

Use Windows x64. Independently verify the MSI digest and Authenticode publisher before first installation. Install the MSI manually for GitHub or via the generated WinGet manifest for WinGet. The machine registry marker is an installation convention, not attestation of the invoking program. The MSI refuses an ordinary cross-route upgrade. Native.ps1 also checks the retained local route. For WinGet ensure the trusted source, agreements and signed Desktop App Installer are available in SYSTEM context. Configure Microsoft.WinGet.Client for all users and PowerShell 7 for the WinGet system channel.

Use a protected C:\Program Files\PatchplanTrust directory writable only by trusted administrators and SYSTEM. Provision the verified signed Native.ps1, patchplan-tuf.exe, approval.json and publisher.txt containing the trusted code-signing certificate thumbprint. Provision C:\ProgramData\PatchplanTrust\policy.json and protected TUF state. Supply approved-msi.sha256 containing just the independently approved SHA-256 digest for each manual-route upgrade. Trust the approved publisher in the machine certificate stores. In elevated 64-bit Windows PowerShell run the appropriate commands. Use a separate enrollment code for each channel.

```powershell
Set-Location 'C:\Program Files\PatchplanTrust'
.\Native.ps1 -Action Register -Server https://patchplan.example.org -Channel windows-update
.\Native.ps1 -Action Register -Server https://patchplan.example.org -Channel winget -AcceptWinGetAgreements
```

Set -Project owner/repository or -Source and -PackageId at first registration for a fork. Both machine channels share one persisted distribution route. The WinGet inventory channel and WinGet distribution route are separate concepts. Per-user channels remain outside this SYSTEM controller. The Windows Update channel receives the optional server hint. A startup and periodic SYSTEM task handles both installed machine channels. Check the task result and applied.json. Run .\Native.ps1 -Action SelfUpdate from the approved deployment context. The first check after registration reconciles the machine channels. Interrupted updates can leave channels at different versions until retry. Do not enable maintenance until both are verified.

## Acceptance checks

On disposable hosts try valid registration, reboot, same-version check, independently approved upgrade, failed repository refresh, unavailable source, changed package, expired TUF metadata, changed signer, cross-route MSI and downgrade. Verify a busy agent or pending job defers activation. Confirm credentials, selected source and configuration survive. Update Guard pins independently. Inspect Agent status → Request local check and compare the reported version against local evidence. No automated publication, production signing, live upgrade, or Windows execution has been verified by the source pilot tests.
