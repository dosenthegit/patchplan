# Official Trust — Patchplan 2.2.0 pilot

## Security model

Official Trust separates source review, the tested build, release authorization and distribution. The Patchplan server is a distributor, not a signer. The default installation is fail-closed for agent distribution until the maintainer supplies a public key and signed release metadata. Existing agents can still report and operate under their installed policy. No production trust root or private key ships in this pilot.

Organization Trust remains available via the existing `PATCHPLAN_SIGNING_POLICY_FILE`, including optional manual review, external signer, Authenticode and staged releases. Do not configure both trust providers.

A compromised server alone must not be able to change the executable delivered to an already enforcing agent. TUF validates versioned, expiring, threshold-signed metadata and exact file digests; the initial verifier and trusted root must themselves be delivered independently. The GUI shows reported configuration, not remote code attestation. Privileged local administrators, trusted signing systems, and native package managers and installers remain within the trust boundary.

## 1. Release maintainer (once per controlled release)

1. Review the protected source revision and dependency changes. Build and test both Linux architectures and Windows. Scan dependencies and the final binaries/image, and verify CI build provenance independently before authorizing a release.
2. Collect `unsigned-official-agent-candidates` from the exact successful build workflow. It includes the source commit, local image ID and SHA256SUMS for transport checks. These are **not** signed build attestations. Never sign arbitrary bytes merely because these checksums match.
3. On a separate authorization system, extract the exact manifest from each candidate. Have the authorized Ed25519 signer sign that manifest. This example assumes an existing protected signing key (lab example; prefer isolated HSM/CI signing in production):

```bash
node scripts/official-release.mjs manifest linux-amd64.candidate.json manifest.json
openssl pkeyutl -sign -rawin -inkey /secure/release-key.pem -in manifest.json -out signature.raw
node scripts/official-release.mjs attach linux-amd64.candidate.json signature.raw official-policy.json approved-amd64
```

Repeat for all supported targets using fresh paths. Never put signing keys on Patchplan or in Git. Attach validates the Ed25519 signature and the exact file set. The manifest expires in at most 30 days. Reissue authorized metadata before expiry; never sign a different binary under the same release version.

4. Publish each `TARGET.json` (manifest/signature only) under `releaseDir/2.2.0/`. Retain the full `TARGET.packet.json` for authenticating first installations, and generate the TUF descriptors from these exact packets, not earlier candidate files. Follow [TUF.md, sections 1–3](TUF.md); use repository basename and profile `official` with independent root/targets keys, Strict=true and at least 2-of-3 root and targets thresholds. Do not host private keys with the metadata. Renew timestamp/snapshot independently and withdraw compromised targets.

## 2. Patchplan server

Example public policy (replace the placeholder with the base64 encoding of the raw 32-byte authorized Ed25519 public key; the placeholder is not a real key):

```json
{
  "profile": "official",
  "keys": ["REPLACE_WITH_AUTHENTICATED_RAW_ED25519_PUBLIC_KEY_BASE64"],
  "releaseDir": "/run/patchplan/official-releases",
  "requireApproval": false
}
```

Deploy this policy and the release metadata outside the application tree as read-only mounts. Verify their trust out of band. For Compose:

```bash
export PATCHPLAN_OFFICIAL_POLICY=/srv/patchplan-trust/official-policy.json
export PATCHPLAN_OFFICIAL_RELEASES=/srv/patchplan-trust/releases
docker compose -f compose.yaml -f compose.official-trust.yaml up -d --force-recreate
```

Kubernetes: mount the public policy and metadata read-only and set `PATCHPLAN_OFFICIAL_TRUST_POLICY_FILE=/run/patchplan/official-policy.json`. Use a separate independently managed HTTPS TUF metadata origin. Do not grant the Pod permissions to modify that origin or to invoke signing infrastructure.

Open Administration → Agent trust. A valid current release is activated automatically after verification unless `requireApproval:true`. A release can be paused or revoked. Revocation of the current target/version blocks re-signing that same version from making it eligible again. Revoke the TUF descriptor as well; server-side revocation cannot recall code already installed.

## 3. Endpoint administrator

Use [Locked deployment](LOCKED.md) for staging, registration and maintenance. Server catalog approval does not grant endpoint installation rights. Use strict TUF, a separately provisioned manifest approval and a pinned release key. Never update from an unverified extracted directory.
