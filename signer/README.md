# Patchplan Signer 2.1.2 | pilot

Test on a separate server with disposable hosts. Agent release 2.1.2 adds independently provisioned TUF trust. The server and signer have separate trust boundaries. Keep the signer on a hardened worker outside the Patchplan server. Protect its configuration, checkout, PATH, environment, temporary storage and signing tools. Never grant the deployment pipeline write access to them.

## Choose a policy

Under Administration → Agent signing → Setup, select a profile and export a draft. The wizard never installs keys or changes the live server configuration. Review the public draft under independent change control. Use one profile per trust domain. For several targets merge pilots and waves maps before deployment. Ensure host IDs have the right platform, architecture and profile assignment. Back up the database and current policy before changes.

* Standard retains existing built-in distribution.
* Managed requires an approved signed package. With no waves, publication is profile-wide. Configure waves for a fixed membership list.
* Enterprise Strict requires enforced endpoint policy, separate release and build public keys, two distinct named human approvers, and an explicit pilot and membership list for each permitted target. Other targets are blocked. Enforce MFA, named accounts and reviewer group membership at the identity gateway. The server cannot prove two identities belong to different people.

Configure the [gateway](../docs/RELEASE-AUTOMATION.md) and [host trust](../docs/AGENT-SIGNING.md) independently. Use the existing compose.signing.yaml override and the read-only public policy mount. The worker does not need the gateway secret. Provider selection in a draft describes intent. Only the local worker may select executables or credentials. Verify SHA-256 fingerprints of the raw Ed25519 public keys outside the console.

## Connect the outbound worker

The worker requires Node 24, a reviewed copy of this release, a single-profile public verification policy and a local Ed25519 signing adapter. It opens no listener. Keep private keys outside the repository. On a build machine run the following from the source root using Go 1.26 or newer.

```sh
(cd signer && go mod verify && go test ./... && go build -trimpath -o /tmp/patchplan-signer .)
```

Set PATCHPLAN_URL to the gateway HTTPS origin, SIGNING_PROFILE to the exact profile, and CLIENT_CERT, CLIENT_KEY and optionally CLIENT_CA to file paths for mTLS. Alternatively provision a rotating GATEWAY_JWT_FILE for a trusted OIDC gateway. Optional SERVICE_TOKEN_FILE supplies a second credential. Configure the named service and expiry independently.

For a service with pairing enabled, an approver selects Pair in the console. Transfer the invitation separately, compare fingerprints with the trusted public policy and verify its workload identity. On the authenticated worker run the following from the checkout within ten minutes. Delete the invitation after use. This only activates the preconfigured identity. It never grants new trust. Changing service configuration or policy scope can require a new pairing.

```sh
node scripts/release-api.mjs pair /secure/invitation.json
node scripts/release-api.mjs status
```

Example local config.json, with absolute paths appropriate to your signing host:

```json
{
  "Root":"/opt/patchplan",
  "Node":"/usr/local/bin/node",
  "Profile":"prod",
  "Interval":120,
  "Policy":"/etc/patchplan-signer/public.json",
  "References":{"linux-amd64":"/etc/patchplan-signer/linux-amd64.json"},
  "Sign":"/opt/patchplan/deployment/signing/sign-hsm.sh",
  "Attest":"/usr/local/bin/independent-attester"
}
```

Sign receives manifest and raw signature output paths. The example uses an Ed25519-capable OpenSSL PKCS#11 provider and requires PKCS11_PROVIDER and a non-secret KEY_URI. Use a provider with protected PIN entry. Attest receives the challenge, packet and raw signature output paths. Strict requires an external independent authority. It must validate the entire packet, commit, image, trusted build identity and final signed files against independently obtained evidence. Never give the worker unrestricted access to the attestation key.

Build the reference on an independent trusted builder from the exact release artifacts. Include profile, target, version, commit, imageDigest and files as specified in [the reference contract](../docs/RELEASE-AUTOMATION.md). Never copy the reference from the signing request. The commit and digest describe the reviewed agent build. Update references under change control. No automatic trust in a container tag or generic SLSA verification is implied.

### Windows

Use a Windows worker for Windows packages. Add windows-amd64 to References and configure PowerShell with the absolute path to powershell.exe, Provider as Store or Vault, Thumbprint and an HTTPS Timestamp URL. Ensure the reviewed script can execute under the actual service policy. Install Node and the selected signing tools on PATH. Store uses a code signing certificate available to the service account. Vault requires AzureSignTool, managed identity, VAULT_URL and VAULT_CERT. For timestamped outputs use independent finalFiles or set requireWindowsAttester to true in the trusted reference only if the independent authority validates the signed output and timestamp. Use a native executable as Sign, not a shell script. SignTool and Key Vault alone do not satisfy the Ed25519 contract.

## Validate and operate

1. Request signing in the console or run deployment/signing/request.sh linux-amd64 under the separate deployment identity after a reviewed deployment. Schedule the same ensure check daily for renewal. No background registry monitor is required.
2. Before starting the continuous worker, run patchplan-signer -config /etc/patchplan-signer/config.json -validate. This performs real signing operations and checks the result in a rolled-back database transaction. It does not import, approve or publish. Consult the signing provider's audit log for charges and events.
3. Run with -once to import or omit that flag to poll continuously. Review changed hashes, provenance and rollout scope against independently approved records. Reject any discrepancy. The file comparison is not a dependency-level SBOM diff.
4. With publishOnApproval enabled, the second strict approval publishes to pilots. Otherwise publish manually. Set PATCHPLAN_AGENT_AUTO_UPDATE=true only after pilot testing or explicitly queue eligible updates. An identical version is not forcibly reinstalled.
5. Under waves, eligible hosts must report the required version, enforced signing and complete current inventory after each batch begins. Both Windows channels are required. The server requests fresh scans. Health is sampled every ten seconds. Observation starts only after all eligible reports arrive. Missing reports block progression and halt after 24 hours or if evidence becomes stale during observation. Failed maintenance, incomplete or failed inventory and lost enforcement halt new offers. These are operational checks, not cryptographic proof of installed bytes.
6. Pause and investigate before resuming a halted profile. Two distinct strict approvers must resume. A halted wave restarts at the pilot. Pause does not recall downloaded packages, stop running jobs or undo installed changes. Revoke removes a release from server distribution. For compromised keys update trust and deny lists on endpoints separately. Manual recovery is still required for installed downgrades.

Automatic renewal is opt-in. Only an unexpired published strict release with less than seven days remaining and more than seven days of approval validity can reuse votes. The new packet requires independent verification, identical artifact hashes, signing key and policy scope. It inherits the previous approval deadline and wave position. New binaries, changed scope and expired approvals require fresh review. Windows re-timestamping normally changes bytes. Keep signed binaries for a separate offline metadata-only renewal when needed. This is a custom manifest protocol, not TUF.

## Runtime options

* Linux: install the binary in /usr/local/bin, create a restricted account, supply the environment file and review patchplan-signer.service before enabling.
* Windows: build patchplan-signer.exe, register the service name PatchplanSigner with its quoted executable path followed by -config and an absolute protected config path. Use a dedicated managed account, a restricted temp directory and service-specific credentials.
* Container: build from the repository root with docker build -f signer/Dockerfile -t patchplan-signer:2.1.2 . and add your audited provider and attestation client in a controlled derivative. No keys are included.
* Kubernetes: adapt kubernetes.yaml, pin the approved image digest, provision the ConfigMaps and credential Secret, restrict egress and protect access to change the workload. Use one worker per identity.
* CI/CD: use -once on an isolated protected signing runner. Keep deployment and signer credentials separate. The examples in deployment/signing only request releases.

Optional TUF descriptor preparation: configure absolute `TUFVerifier` and `TUFOutbox` paths. The signer writes the exact final signed packet's descriptor to an outbox before importing; this does not approve or publish it. The independent TUF targets workflow reviews the corresponding approved release and signs separate metadata. See [TUF deployment](../docs/TUF.md).
