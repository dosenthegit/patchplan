> **3.0.0 change:** `stage` emits `verified-manifest.json` alongside the independently verified local artifacts. Only metadata/descriptors may be served by the metadata service; the scheduler is not an executable distribution origin. See [3.0.0 status](3.0-IMPLEMENTATION.md).

> **2.2.0 pilot** — [Current deployment rules](LOCKED.md) supersede earlier installation instructions below. Runtime downloads, server-triggered upgrades, rollback and remote uninstall are retired. Strict TUF and independent approval are required by the external updater.

# The Update Framework — Patchplan 2.2.0 pilot

> **2.2.0 pilot:** [Official Trust](OFFICIAL-TRUST.md) is now the default. These advanced Organization Trust procedures remain available. Server-side unsigned bootstrap and distribution are blocked even for older Disabled/Audit profiles. First install via an independently verified local package; do not lower or remove endpoint trust to recover an update.

TUF is a second, independent authorization layer for **agent releases**, not for OS/application patches. Patchplan approvals, maintenance windows, Authenticode and Linux manifest signatures still apply. The actual TUF protocol and metadata verification use go-tuf/v2 2.6.0 (Apache-2.0). TUF signs a small descriptor of the release, which contains exact SHA-256 values of its artifacts. This avoids transferring the complete agent payload twice: the independently distributed release packet is checked against the independently authenticated descriptor before it is staged or executed.

## Architecture and trust boundary

* Each signing profile has its own TUF repository, root of trust, local cache and key roles. Never use Patchplan database or the same key for the TUF root and the existing release signature.
* Root: offline threshold (recommended 2-of-3); rotation requires old and new root thresholds. Targets: independent release authorization (recommended 2-of-3). Snapshot: signed versions, lengths and SHA-256 of targets. Timestamp: signed versions, lengths and SHA-256 of snapshot; short expiration limits freeze attacks. Root and targets thresholds of at least two are enforced when the local policy has Strict=true. All four roles must have distinct keys.
* No private key, external signing credential or mutable signing endpoint is needed on Patchplan. The optional mounted repository is public metadata only, read-only to Patchplan. Alternatively a separate HTTPS static origin can host metadata. An attacker controlling Patchplan alone cannot authorize different bytes on an already provisioned enforcing agent.
* All client verification uses a locally pinned root and persisted metadata cache, consistent snapshot paths, HTTPS with certificate validation, no redirect and no ambient HTTP proxy. Machines need correct time, working HTTPS and access to the metadata origin. Failure does **not** disable ordinary reporting or authorize an unsigned replacement.
* TUF does not make an already compromised endpoint trustworthy. A SYSTEM/root administrator can modify trust policy, reset cached metadata or replace binaries. A user-context WinGet task cannot be protected against that same user changing their task, agent or cache. Prefer SYSTEM WinGet with hardened ACLs and application control where feasible. Protect the cache against unauthorized writes and restore it from an appropriate trusted backup; deleting cache is not a routine recovery step.
* The verifier itself is independently deployed and updated by the organization's trusted configuration management (GPO/Intune/Ansible, etc.), not trusted merely because Patchplan delivered it. Native Windows installer signing/WDAC and Linux OS trust controls are still required.
* This pilot implements the four top-level roles (separate root per profile), without delegated targets roles, multi-repository TAP, a hosted HSM connector or automatic signing-key custody in Patchplan. Adapters permit an externally controlled signing system. No CAs/keys are shipped.

## 1. Build or obtain the verifier

Build using Go 1.27.5 or later supported patched Go release:

```sh
cd tuf
go mod verify
go test ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o patchplan-tuf .
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o patchplan-tuf-arm64 .
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -o patchplan-tuf.exe .
```

Authenticate the verifier independently (reviewed source and organization-controlled build/signing). Do not use a binary copied from an unverified repository.

## 2. Prepare role keys and root

Generate the actual role keys in independent controlled systems. The following **lab-only** OpenSSL example produces a test key pair; repeat for each of the role keys, never share the keys. Use protected storage and encrypted/offline backup in production. `repo sign` accepts unencrypted PKCS#8 private key files for offline tests; never use them on the Patchplan host.

```sh
umask 077
openssl genpkey -algorithm ED25519 -out root1.key
openssl pkey -in root1.key -pubout -out root1.pub
```

Example root specification (public PEM paths; expiry is an example, choose an appropriate future UTC date):

```json
{
  "Version": 1,
  "Expires": "2027-12-01T00:00:00Z",
  "Strict": true,
  "Roles": {
    "root": {"Threshold": 2, "Keys": ["root1.pub","root2.pub","root3.pub"]},
    "targets": {"Threshold": 2, "Keys": ["targets1.pub","targets2.pub","targets3.pub"]},
    "snapshot": {"Threshold": 1, "Keys": ["snapshot.pub"]},
    "timestamp": {"Threshold": 1, "Keys": ["timestamp.pub"]}
  }
}
```

Keep the working drafts/keys OUTSIDE the served repository. The repository directory basename must match the signing profile, for example `/srv/tuf/corp`.

```sh
patchplan-tuf repo root-draft root-spec.json root-draft.json
patchplan-tuf repo sign root-draft.json root1.key
patchplan-tuf repo sign root-draft.json root2.key
patchplan-tuf repo publish /srv/tuf/corp root-draft.json
```

Transfer `/srv/tuf/corp/metadata/1.root.json` through an independently authenticated channel and verify its fingerprint out of band before installing on agents. Do not fetch the initial root via an unauthenticated first-use process.

## 3. Prepare and authorize releases

Use the existing signing/approval workflow to produce the signed JSON packet (manifest, signature and base64 files). Export the final **signed** packet, not its unsigned precursor: subsequent Authenticode signing changes hashes. A descriptor must be generated from the same signed packet approved for the exact profile, target and version.

```sh
mkdir -p descriptors
patchplan-tuf repo descriptor signed-linux-amd64.json descriptors/linux-amd64.json
patchplan-tuf repo descriptor signed-linux-arm64.json descriptors/linux-arm64.json
patchplan-tuf repo descriptor signed-windows-amd64.json descriptors/windows-amd64.json
patchplan-tuf repo targets-draft /srv/tuf/corp descriptors targets-draft.json 720
# Independent targets reviewers verify every descriptor and sign the same draft.
patchplan-tuf repo sign targets-draft.json targets1.key
patchplan-tuf repo sign targets-draft.json targets2.key
patchplan-tuf repo publish /srv/tuf/corp targets-draft.json
patchplan-tuf repo snapshot-draft /srv/tuf/corp snapshot-draft.json 72
patchplan-tuf repo sign snapshot-draft.json snapshot.key
patchplan-tuf repo publish /srv/tuf/corp snapshot-draft.json
patchplan-tuf repo timestamp-draft /srv/tuf/corp timestamp-draft.json 24
patchplan-tuf repo sign timestamp-draft.json timestamp.key
patchplan-tuf repo publish /srv/tuf/corp timestamp-draft.json
```

Targets drafts are complete: omitting a descriptor revokes that target for future installations. Every metadata version increments by exactly one. Publication validates signatures, content and metadata links. Hash-prefixed target files and versioned metadata are immutable; timestamp is the final atomically replaced file. Serialize the entire publication pipeline in your CI via a profile-specific concurrency lock. Keep all versioned root metadata available for offline clients (do not prune root history). A single signed target descriptor per platform authorizes the current agent release only. Assume clean HTTPS repository and cache for first enrollment.

The timestamp role can be refreshed without resigning targets; regenerate/sign/publish snapshot before its expiry, then timestamp. Schedule timestamp renewal substantially before expiration (e.g. every 6 hours for 24-hour validity), independently alert on failures, and similarly schedule targets and root renewal. Never extend targets without targets-review authorization. No update occurs after metadata expiry. Root rotation: increment root version, update public role entries as needed, sign the same draft with enough old AND new root keys and publish; keep the original local pinned root and cache unchanged. If old and new roots share a key its single signature may count under each root threshold. Do not replace an agent's original root file merely because root rotates.

### External key provider

```sh
patchplan-tuf repo sign-external targets-draft.json targets1.pub /opt/trusted-signing/sign-targets1
```

The absolute adapter executable receives the exact message bytes on standard input and returns the raw signature on stdout. It must use the algorithm pinned by the public key's TUF scheme (Ed25519 raw message, P-256 ECDSA SHA-256 with DER signature, RSA-PSS SHA-256). No shell is invoked by Patchplan TUF. The adapter may call the organization's PKCS#11/HSM, Azure Key Vault, AD CS-compatible signing system, CI identity or separate signer if the mechanism supports the required TUF signature. Authenticode certificate signing is separate; an AD CS-issued certificate alone is not a TUF role implementation. Test real provider integration and key ceremony outside production. The publisher independently verifies the threshold before accepting metadata.

## 4. Serve the repository

External HTTPS static host: expose only the profile subdirectories' versioned root, targets and snapshot metadata, timestamp.json, and SHA-256-prefixed target descriptors. For Patchplan's optional mirror, set `PATCHPLAN_TUF_PUBLIC_REPOSITORY=/srv/tuf` in the Compose environment and add `-f compose.tuf.yaml` alongside your normal Compose files. It mounts metadata read-only and serves `https://patchplan.example/tuf/corp/metadata/1.root.json`. Gateway must permit anonymous GET/HEAD to this exact public path without bypassing authorization for any other path; no credentials, uploads or keys. Use an independently managed publishing process, never mount its private working directory. Mirror failure does not invalidate already installed agents, but prevents new updates.

## 5. Trusted bootstrap and local policy

Migrate existing agents using a trusted administrator-assisted installation of the **2.2.0** agent; agent 2.0.158 does not understand TUF and its earlier automatic update paths cannot enforce it. Do not enable automatic upgrades until this is complete. Preserve enrollment, agent config and pending maintenance jobs; only change agent files when tasks are idle. Verify installers *before running* them.

Example Linux policy `/etc/patchplan-agent/tuf.json`:

```json
{
  "Profile": "corp",
  "Target": "linux-amd64",
  "URL": "https://patchplan.example/tuf/corp",
  "Root": "/etc/patchplan-agent/tuf-root.json",
  "State": "/var/lib/patchplan-agent/tuf",
  "Strict": true
}
```

Use linux-arm64 for arm64. Deploy verifier as `/usr/local/lib/patchplan-trust/patchplan-tuf`, root and policy files root-owned mode 0644 or 0600, verifier root-owned 0755, all ancestors root-owned without group/other write. State must be root-owned 0700. Install the local policy only with an authenticated root and verifier. With a local policy present, any failing verification blocks a candidate; no automatic unsigned fallback.

Windows: install the verifier to `%ProgramFiles%\PatchplanTrust\patchplan-tuf.exe` and policy to `%ProgramData%\PatchplanTrust\policy.json`. Use `Target: windows-amd64`, absolute Windows Root and State paths with JSON-escaped backslashes, e.g.:

```json
{
  "Profile":"corp",
  "Target":"windows-amd64",
  "URL":"https://patchplan.example/tuf/corp",
  "Root":"C:\\ProgramData\\PatchplanTrust\\root.json",
  "State":"C:\\ProgramData\\PatchplanTrust\\state",
  "Strict":true
}
```

Machine administrator must restrict ownership and write/delete permissions for Program Files and ProgramData trust directories, files and SYSTEM cache to SYSTEM and Administrators; ordinary users read/execute only. Audit effective ACLs, including parent delete-child rights. Verifier rejects reparse points. Interactive WinGet uses an independent per-user cache under LOCALAPPDATA, which must not be trusted as SYSTEM state. This pilot checks trust-directory and file owner/write ACLs but does not introspect all Windows effective ACLs; administrators must deploy and audit them.

On machine, test:
```sh
patchplan-tuf status /etc/patchplan-agent/tuf.json
patchplan-tuf unpack /etc/patchplan-agent/tuf.json signed-linux-amd64.json /root/verified-release
```
For Windows use the independently installed executable, machine policy and a fresh administrator-protected output folder. `unpack` verifies every file before writing to the fresh directory. On Linux set executable modes on verified shell installers/binaries as needed. Run only the extracted code, not the original untrusted export. Windows installation remains subject to approved Authenticode/publisher and local signing policy.

Then change the public signing policy for that profile to include `"tufRequired": true` together with `"mode":"enforced"`. Restart Patchplan with the public policy mounted. Existing profiles are not silently changed. The GUI is a view of self-reported local verifier configuration, not remote attestation; client-side verification is the security boundary. Existing signed release, approvals and wave controls still govern server distribution. A host without TUF configuration cannot receive an automated offer from a TUF-required profile until trusted bootstrap. Do not remove the local policy merely to unblock an update.

## 6. Pilot / expected behavior

1. Test `status` on Linux and Windows, check the exact profile, platform and version. In Agent signing verify both channels report TUF configured.
2. Approve an updated exact-byte signed release and independently publish its TUF descriptor. Request agent update. Review agent version, contact, inventory and maintenance history. Windows logs tuf-verified on new files; failed verification produces tuf-rejected. Linux rejects with a TUF runtime error.
3. Repeat with signed but unlisted candidate, invalid hash, threshold shortfall, replayed timestamp, expired metadata, wrong profile and a revoked target. Installed known-good agent remains available; no unauthorized candidate is executed.
4. Existing local transaction rollback protects against a failed Go self-check. New Windows automatic rollback is refused under local TUF policy: preserve the rollback file, investigate, and use an independently authorized, administrator-controlled recovery. Never distribute an older version through ordinary update. For recovery from a bad deployed release publish a higher-version repaired release, or isolate and rebuild from an independently trusted package according to incident procedure.
5. Test root rotation, independent online timestamp renewal and mirror outage. Keep trusted root and accepted cache protected and retained.

TUF is not an unlimited guarantee: expiry depends on reliable clocks, and an attacker controlling enough signing keys can authorize malicious changes. Maintain separate operator identities, offline threshold keys, build evidence, least privilege, backups, logs, revocation procedures and explicit monitoring.

## Optional signer automation

Configure `TUFVerifier` (absolute executable path) and `TUFOutbox` (absolute existing dedicated directory) in the outbound signer JSON. The signer generates a descriptor from its exact final signed packet before attempting API import; `-validate` does not write an outbox entry. An outbox entry is **not** a publication or human approval. It may represent a packet whose import subsequently failed. The independent targets-review pipeline must check the corresponding approved manifest ID and build evidence, then copy reviewed descriptors into the targets draft directory, using the platform filename. The signer receives no TUF role credentials. This permits automating preparation while preserving separation between release, TUF targets and operational online keys.

For Windows trust setup, provision dedicated directories and explicit ACLs before copying trust files; for example on a fresh pilot machine in an elevated PowerShell session:
```powershell
$dirs = @("$env:ProgramFiles\PatchplanTrust", "$env:ProgramData\PatchplanTrust")
foreach ($dir in $dirs) {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    icacls $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX'
    if ($LASTEXITCODE -ne 0) { throw 'Trust directory ACL failed.' }
    icacls $dir /setowner '*S-1-5-32-544'
    if ($LASTEXITCODE -ne 0) { throw 'Trust directory owner failed.' }
}
```
Copy verified root, policy and verifier into these directories, set their owners to BUILTIN Administrators, and audit their ACLs. Pre-create the SYSTEM state directory with explicit SYSTEM and Administrators full access only. The client rejects unfamiliar/permissive ACLs and checks protected owner and write access on the root/policy and dedicated parent, and checks state directory ACL; the agent checks the verifier before executing it. Parent effective permissions and Windows application control remain administrator responsibilities. Apply user cache protections independently.
