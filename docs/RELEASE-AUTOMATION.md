> **3.0.0 change:** The signing HTTP export contains metadata and hashes only; executable downloads are disabled. `scripts/release-api.mjs export` reconstructs the offline export from a separately reviewed local checkout and exact matching build artifacts. Missing or different bytes stop signing. Provision the local candidate on the signer independently, not from the scheduler. See [3.0.0 status](3.0-IMPLEMENTATION.md).

> **2.2.0 pilot** — [Current deployment rules](LOCKED.md) supersede earlier installation instructions below. Runtime downloads, server-triggered upgrades, rollback and remote uninstall are retired. Strict TUF and independent approval are required by the external updater.

# Agent release automation | 2.2.0 pilot

> **2.2.0 pilot:** [Official Trust](OFFICIAL-TRUST.md) is now the default. These advanced Organization Trust procedures remain available. Server-side unsigned bootstrap and distribution are blocked even for older Disabled/Audit profiles. First install via an independently verified local package; do not lower or remove endpoint trust to recover an update.

See [Signer setup](../signer/README.md) for managed pairing, automated approval reuse and rollout waves. This page describes the underlying API and legacy manual pilot profiles.

Use an isolated Enterprise instance and disposable endpoints. Back up the entire persistent data volume with Patchplan stopped and keep the public policy separately. Restore both into an isolated instance, reconcile revoked IDs and compare the audit checkpoint before reconnecting hosts. Use one server process per database.

The server and agent versions are independent. This server uses the 2.2.0 agent sources. Rebuilding the same agent version with a different compiler can change the bytes. Linux requires an exact match. Keep the approved build reproducible or increment agentVersion and update embedded agent versions when changing agents. Never use a server version change to force a reinstall. Earlier compatible releases remain eligible across server-only upgrades. Enforced mode blocks new offers if no valid package is available. It cannot reinstall an arbitrary historical build.

## Trust boundaries

The gateway authenticates people and workloads. Expose only the gateway over TLS, isolate the application port and strip all incoming X-Patchplan-* headers. Set X-Patchplan-Gateway on the internal hop only. For verified workloads set X-Patchplan-Role to signing and X-Patchplan-User to a fixed svc: identity. Never accept role or user headers from the caller. Restrict workload routes to GET/POST /api/schedule/signing and enforce body limits (48 MiB maximum), timeouts and throttling before forwarding. The server requires matching Origin and JSON for POST. Origin is not a credential.

For mTLS, pin the issuing CA and map a specific certificate identity. For OIDC, validate signature, issuer, audience patchplan-release, lifetime, repository/project, protected ref and workflow or environment. The example client sends X-Workload-Identity to the gateway. Strip it after verification. Provide stable unique person IDs, MFA and no shared approver identities. Optional tokenHash is SHA-256 of a random 64-character lowercase hex bearer token, excluding newline. This additional credential never replaces gateway authentication. Remove identities or rotate public policy and restart to revoke. The app allows 30 authorized actions per service and profile per minute per process.

## Public profile

Use the read-only policy mount from [Agent signing](AGENT-SIGNING.md). Replace all placeholders, expiry times and host IDs. Use the actual 64 hex digits of the image digest without its prefix. Keep the approved commit and digest under independent change control. Do not mount signing keys.

```json
{
  "profile":"prod","mode":"enforced","fourEyes":true,
  "keys":["RELEASE_ED25519_RAW_BASE64"],
  "builderKey":"INDEPENDENT_ED25519_RAW_BASE64",
  "commit":"REVIEWED_GIT_SHA","imageDigest":"APPROVED_IMAGE_DIGEST",
  "importers":["svc:signer","release-manager"],
  "approvers":["reviewer-a","reviewer-b"],
  "services":[
    {"id":"svc:deploy","role":"deployment","expires":1800000000},
    {"id":"svc:signer","role":"signer","expires":1800000000}
  ],
  "pilots":{"linux-amd64":["LINUX_HOST_ID"],"windows-amd64":["WINDOWS_HOST_ID"]}
}
```

Pilot gates apply only to listed targets. Include every target requiring a gate. Without fourEyes, dual:true retains the previous importer/publisher distinction. With fourEyes, two named admins other than the importer must approve the same manifest ID before an authorized admin publishes. A service cannot approve, restore, publish, promote, pause or revoke. The server cannot determine if two gateway accounts represent the same person. Existing releases lacking independent evidence cannot be used under fourEyes. Stage the transition before requiring enforcement. Configure Linux and Windows trust separately as described in the signing guide.

## Deployment

The examples in deployment/signing are opt-in. Run request.sh after deploying the exact reviewed image, or adapt github.yml or gitlab.yml to a protected post-deployment job. Pin actions and runner images to reviewed digests for production. The application does not monitor a container registry. Run ensure periodically for renewal. The deployment identity can call status, preview, ensure and request. The signer can call pair, status, export, validate, import and verify.

```sh
export PATCHPLAN_URL=https://patchplan.example.org SIGNING_PROFILE=prod
export CLIENT_CERT=/run/secrets/client.crt CLIENT_KEY=/run/secrets/client.key
node scripts/release-api.mjs preview linux-amd64
sh deployment/signing/request.sh linux-amd64 windows-amd64
```

Optional CLIENT_CA, GATEWAY_JWT_FILE and SERVICE_TOKEN_FILE point to protected files. Preview computes hashes without creating a request. Ensure reuses an open request or matching pending/published release with over seven days left. Non-strict Windows releases lack verified original hashes and require explicit review on repeated deployments. Requests expire in one hour and are consumed on import. Request forces a fresh review when a release already exists. The UI shows expiry warnings. No background renewal service runs in Patchplan.

## Independent signing worker

Use a separate, reviewed checkout. Do not run deployment-controlled code on the signing worker. Obtain a trusted reference from a separately verified build. It must include profile, version, target, commit, imageDigest and files (sorted filename to lowercase SHA-256 map). Do not use the server export as that reference. For Windows include finalFiles from an independent review of the signed output and timestamp. The evidence protocol is custom and does not verify SLSA attestations automatically.

```sh
umask 077
node scripts/release-api.mjs status
node scripts/release-api.mjs export "$REQUEST_ID" > export.json
node scripts/release-evidence.mjs review export.json reference.json
node scripts/release-evidence.mjs sbom export.json reference.json > input.cdx.json
```

The CycloneDX inventory covers input files only. Add dependency analysis separately. On Linux the protected signer may run deployment/signing/linux-worker.sh REQUEST_ID REFERENCE_JSON with TRUST_POLICY, PKCS11_PROVIDER, KEY_URI and BUILD_ATTESTER. Use an Ed25519-capable provider and protected PIN entry. BUILD_ATTESTER is a trusted executable accepting challenge, packet and output paths. It must call a separate authority that independently validates source, approved build, final hashes, request scope, freshness and release signature before signing the exact challenge bytes. Never implement an unconditional signing oracle.

For Windows use deployment/signing/Sign-Windows.ps1 with ExportFile, Reference, Directory, Thumbprint and Timestamp. Store uses SignTool with a code-signing certificate from AD CS or another trusted PKI. Vault uses AzureSignTool with managed identity, VAULT_URL and VAULT_CERT. Verify tool support for all file formats locally. Authenticode does not replace the two Ed25519 signatures. After preparing the reviewed directory, use these commands on a protected worker.

```sh
node scripts/sign-release.mjs prepare export.json review manifest.bin > draft.json
sh deployment/signing/sign-hsm.sh manifest.bin signature.bin
node scripts/sign-release.mjs attach draft.json signature.bin public-policy.json > packet.json
node scripts/release-evidence.mjs challenge export.json reference.json packet.json > challenge.bin
"$BUILD_ATTESTER" challenge.bin packet.json attestation.bin
node scripts/release-evidence.mjs assemble export.json reference.json packet.json attestation.bin > envelope.json
node scripts/release-api.mjs import envelope.json
```

## Operations and recovery

Review the manifest ID against independent records. Approve twice using distinct accounts, then publish. Before promoting, check inventory, job results and restart status manually. Promotion requires fresh enforced reports after publication for all pilot IDs (both channels on Windows) within five minutes. These reports do not prove which binary executed. Pause stops new distribution for a profile, including unsigned fallback. Already downloaded files and jobs are unaffected. Revoke removes a package from distribution. Restore resubmits a retired, valid same-version package for fresh approval. It cannot downgrade installed agents. Use managed endpoint recovery if needed.

Export the global signing event chain from the console. Verify with node scripts/release-api.mjs audit FILE [EXPECTED_HEAD]. Archive snapshots and heads externally. A local chain alone cannot detect a complete rewrite or truncation without an independent checkpoint. Also retain gateway and security audit logs for failed requests. Test key rotation and offline recovery before expanding beyond the pilot.
