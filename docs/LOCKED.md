# Patchplan 3.0.0 development candidate · independent deployment

**Current candidate:** see [3.0.0 implementation and verification](3.0-IMPLEMENTATION.md) for updated Guard provisioning, removal, credential rotation and outstanding acceptance tests.

This is a source pilot. Complete the platform checks below before enabling production jobs. Keep a database backup and independently authenticated previous release. Never paste an installation command from a possibly compromised web console without comparing it to your trusted deployment instructions.

## Trust boundaries

A release reviewer controls the source revision, audited build inputs and immutable image digest. An external signer authenticates exact manifest bytes. Separate TUF root and targets authorities authorize metadata. A deployment administrator pins the release key, manifest and route locally. The Patchplan service receives no keys, host administrative credentials, Kubernetes service account token or access to the release worker. Run signing, deployment and build workers under separate identities.

Use **Inventory** by default. **Managed** allows a compromised scheduler to request legitimate local updates within policy. **Restricted** additionally needs an independent signature for every maintenance job. Use Restricted when a hostile server is in scope. All profiles permit reporting. Neither network authentication nor the GUI proves the integrity of a running process. For independent audit use the local Guard integrity command and forward results to a separate monitoring system.

## 1. Build on a clean protected worker

Use Node 24 or newer, Go 1.27.5, Docker, Python 3, OpenSSL and Trivy. Pin your build images, dependencies and worker identities. Review the source and verify the checked-out commit independently. Never attach a signing secret to a job that runs untrusted project code.

```bash
npm ci --ignore-scripts
node scripts/patchplan-release.mjs test
node scripts/patchplan-release.mjs build candidates
```

The build exports Linux amd64, Linux arm64 and Windows amd64 candidates from the same local image ID, plus separate Guard and TUF executables, an image CycloneDX SBOM and build identification. Build identification is not a signed build attestation. Test that exact image and Windows binaries on your runners. Verify build provenance independently before promotion. Reject a dirty tree, untrusted runner, unexpected source revision or changed inputs. For GitLab use deployment/locked/gitlab-ci.yml on a dedicated worker. GitHub Actions also tests Guard. For Jenkins, Azure Pipelines, TeamCity, Argo, Tekton or Bitbucket call deployment/locked/ci.sh in a protected Linux job. These are command-line entry points, not hosted service connectors.

## 2. Review and sign

Example for a protected copy of the official Linux candidate. Use a fresh directory per platform. Compare the files against the separately authenticated build, review executable changes and record approvals outside Patchplan. Compute the manifest digest independently. Do not have a signer accept an expected digest from the same untrusted request that supplies the file.

```bash
cli=scripts/patchplan-release.mjs
file=candidates/linux-amd64.candidate.json
node "$cli" manifest "$file" linux.manifest.json
sha256sum linux.manifest.json
# Run only on a separate signer with an independently reviewed copy of the CLI
node "$cli" sign linux.manifest.json "$APPROVED_SHA256" /secure/release.pem signature.raw
# Return the raw 64-byte Ed25519 signature to the release worker
node "$cli" attach "$file" signature.raw /trusted/release.pub linux-amd64.packet.json
node "$cli" verify linux-amd64.packet.json /trusted/release.pub "$APPROVED_SHA256" approval.json
node "$cli" publish linux-amd64.packet.json /trusted/release.pub "$APPROVED_SHA256" registry
```

The CLI publishes a create-only local artifact under version/target. Replicate it to a protected registry with immutable retention. Publish the exact packet as linux-amd64.packet.json under tag v3.0.0 for the GitHub route. Use matching names for the other targets. The example uses a PEM Ed25519 key. An external signer can instead sign the exact manifest without changing encoding or newline and supply the raw signature. Never transfer its private key to the build worker.

For Organization Trust use scripts/sign-release.mjs with the organization's independently checked export. On Windows, after extraction, run deployment/locked/sign-windows.ps1 with -Export, -Directory, -Thumbprint and -Timestamp. It signs the helper, rebinds its hash and signs the scripts. Use an AD CS or other trusted code-signing certificate available to SignTool. Recreate the final manifest after signing. The official CLI expects profile official. For organization deployments provision approval.json independently using the exact Version, ManifestSHA256 and ReleaseKey (raw 32-byte Ed25519 public key in base64) of the signed organization manifest. Do not substitute an unsigned official candidate.

Follow docs/TUF.md for root creation and repository publication. Use strict policy with separate keys and at least two independent root and targets signatures. Publish the descriptor for the final packet. Do not reuse the Guard job signing key. Sign and verify Guard and the TUF verifier separately through your endpoint deployment authority. They must be installed before enrolling a host. Never obtain a trust root, approval or verifier from the Patchplan server.

Cosign may add independent image and blob signatures. deployment/locked/verify-image.sh takes an image digest reference and an absolute public-key path. verify-source.sh takes a public key, Cosign bundle and packet. For key services (Azure Key Vault, AWS KMS, Google Cloud KMS, Vault, HSM or internal signing service) use the organization's compatible signing provider and verify its output independently. A Cosign or Authenticode signature does not substitute for the Ed25519 signature required by stage. Verify algorithm compatibility before choosing a service.

## 3. Stage and install

Provision local policy, root, protected state and approval using independent configuration management. Ensure only root or SYSTEM and trusted deployment admins can modify them or their ancestors. Use a unique persistent state directory per profile and platform. Keep it across upgrades. Do not use shared writable temporary directories. The local verifier must match the host architecture.

```bash
sudo /usr/local/lib/patchplan-trust/patchplan-tuf stage /etc/patchplan-agent/tuf.json /root/linux-amd64.packet.json /etc/patchplan-agent/approval.json /root/verified-220
cd /root/verified-220
sudo bash install.sh --profile inventory --cert /etc/device/client.pem --key /etc/device/client.key https://patchplan.example.com
```

On Linux run the directory change from a root shell. For Windows run an elevated shell. Use a protected, new staging directory.

```powershell
$trust = 'C:\Program Files\PatchplanTrust'
& "$trust\patchplan-tuf.exe" stage 'C:\ProgramData\PatchplanTrust\policy.json' "$trust\windows-amd64.packet.json" "$trust\approval.json" "$trust\Verified220"
if ($LASTEXITCODE -ne 0) { throw 'Staging failed' }
Set-Location "$trust\Verified220"
.\Install-Runner.ps1 -Channel windows-update -Profile Inventory -Server https://patchplan.example.com
.\Install-Runner.ps1 -Channel winget -WinGetSystem -AcceptWinGetAgreements -Profile Inventory -Server https://patchplan.example.com
```

Only after staging, create a five-minute code in Agent status → Manage token. Use a separate code per channel. Paste it at the private prompt. Enterprise keeps the certificate binding and requires the device SHA-256 during registration. Re-enrollment rotates credentials at redemption. Store credentials outside the package. Existing installations use --update or -Update from an independently verified directory while idle. Keep -Channel and -WinGetSystem consistent. Upgrading preserves existing configuration. Older installations without a profile remain inventory-only until a local administrator explicitly configures them. Avoid upgrading with a pending journal. Replace old agents locally even when their reported version looks valid.

## 4. Authorize jobs locally

For Managed or Restricted set the corresponding installer profile, or configure runner.json independently with profile (lowercase), allowPatch, allowPatchAll and allowReboot. Use literal booleans. Missing permissions deny. Per-user WinGet stays inventory-only. No action may grant new privileges through Patchplan.

Install the verified Guard as /usr/local/libexec/patchplan-guard or C:\Program Files\Patchplan Guard\patchplan-guard.exe. The policy base is /etc/patchplan-guard on Linux and C:\Program Files\Patchplan Guard on Windows. Copy deployment/locked/guard.example.json to CHANNEL.json there. Replace CHANNEL with linux, windows-update or winget. Assign a unique local device UUID. Match profile and channel, review the booleans and set startUTC/endUTC in minutes since midnight (half-open, no midnight wrap). Use 0 and 1440 for a full day. For Managed omit approvalKey. Keep the approved exact manifest bytes at CHANNEL.manifest.json with their SHA-256 in manifestSHA256. Create a protected subdirectory CHANNEL for local signatures and replay state. On Linux use root-only mode 0700 for both directories. On Windows restrict modification to SYSTEM and deployment administrators. Use a protected system drive C: and default Program Files paths. Update the Guard manifest and pin after every release via the independent authority.

Run patchplan-guard linux integrity (or the matching Windows channel). Exit zero confirms matching files and a valid profile at the time checked. Guard checks the Linux binary and, on Windows, the helper, runner, transport and inventory scripts. This does not measure live memory, OS permissions, systemd units or the Guard executable itself. Independently validate startup definitions, Guard and configuration. Guard creates durable used-ID markers and limits starts to one per UTC minute per channel and one restart per UTC day. Preserve markers. A failed operation may consume its authorization. A retry needs a new approved job.

For Restricted, authorize the precise job on an independent workstation. Use an independent change record, local device UUID, exact run UUID, channel, action, deadline (epoch milliseconds), packages and excluded arrays in order. Never approve a request from the scheduler alone. A restart uses action reboot and two empty arrays. An empty package list for a patch means all updates and requires explicit bulk permission. Deadlines must be within 24 hours.

```bash
node scripts/patchplan-release.mjs job reviewed-job.json job.bin
openssl pkeyutl -sign -rawin -inkey /secure/jobs.pem -in job.bin -out "$RUN_ID.sig"
```

Deliver the binary signature independently to CHANNEL/RUN_ID.sig before the first attempt. Put the matching raw Ed25519 public key in approvalKey. The signed message binds package IDs, not repository snapshots or candidate versions. Use trusted OS repositories and independent version controls. There is no interactive approval queue in this pilot.

## 5. External packet deployment

For the new machine controller follow [Native updates](NATIVE.md) instead of this section. Use only one controller per host.

Copy route.example.json to /etc/patchplan-agent/route.json or C:\Program Files\PatchplanTrust\route.json. Set Route to repository, github, auto or Windows winget. Set GitHub to the approved owner/repo for public releases. The server cannot set the route. Auto reads the packet installed by native tools first and falls back to GitHub only if absent. A bad or stale packet stops the update. Private repositories need an independently populated local packet. Registry authentication is external.

After packet verification use deployment/locked/package-linux.sh PACKET NEW_OUTPUT_DIRECTORY with GPG_SIGNING_KEY set, dpkg-deb and nfpm installed. It creates data-only DEB, RPM and APK files and detached OpenPGP signatures. Also apply the native trust and index signing required by your repository. On Windows run package-windows.ps1 -Packet FILE -Thumbprint CERT -Timestamp HTTPS_URL with WiX 4 and SignTool. Sign and publish repository metadata externally. The packages deliver only a packet. They contain no root installation hooks or credentials. Verify the package publisher before native installation. WinGet delivery requires your own source and manifest.

Use an independent maintenance timer or deployment platform to invoke refresh-linux.sh or refresh-windows.ps1 -Channel windows-update (or winget). These wrappers require a prior installation. Each runs the independently installed TUF verifier with refresh, then the staged local installer. Use SYSTEM for Windows. Refresh the locally pinned approval before rotation. Update the independent Guard pin after installation. No server job invokes the updater. No automatic native repository publishing or unattended bootstrap is enabled.

## 6. Server and acceptance

Use deployment/locked/kubernetes.yaml as a template. Supply verified image digest, gateway secret, ConfigMap, PVC, trusted gateway and matching ingress labels. Require signature verification in cluster admission separately. A NetworkPolicy-capable CNI is required. Egress is closed including DNS, SMTP, Trivy database downloads and webhooks until specific network rules are configured. Preserve one SQLite writer. Protect the backup location and export audit evidence to a system outside Patchplan.

For a pilot use one disposable Linux VM and one Windows VM. Test enrollment replay, wrong channel, missing policy, changed executable, missing approval, wrong device, stale deadline, repeated ID, outside window, interrupted installation, reboot and recovery. Confirm that credentials survive a separately approved upgrade. Test that a server request cannot replace code or change policy. Verify restored state in an isolated environment. Do not deploy a signature fixture as a real agent.

Residual risks include incorrect local privileges, compromised package sources or trusted signers, malicious native package scripts, memory corruption and denial of service. A compromised server can forge its database, change schedules and suppress reports. This release does not provide remote attestation or protection against a local root/SYSTEM attacker.
