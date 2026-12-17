# Patchplan server security and deployment

**Current candidate:** see [3.0.0 implementation and verification](3.0-IMPLEMENTATION.md) for updated Guard provisioning, removal, credential rotation and outstanding acceptance tests.

Server and active agent release 3.0.0 (development candidate). The controller and native packaging pilot have their own acceptance requirements in [NATIVE.md](NATIVE.md).

## Security boundary

The deployment operator owns the reviewed source, image, container specification, environment, immutable configuration and mounted trust material. The Patchplan process runs as UID/GID 1000 with a read-only root filesystem, all Linux capabilities dropped, no-new-privileges and the runtime seccomp filter. The built image contains an application lock marker. Startup checks fail if these controls or read-only trust paths are missing. The application files are root-owned and non-writable. The container has no Docker socket, host namespace access, signing private key or Kubernetes service account token.

The image fixes executable code, the enrollment protocol and agent command protocol. The server may request a local update check, but cannot supply an executable, update origin, trust key or command via that request. The independently deployed agent and local Guard enforce their own permissions. The server's release catalog is informational within this boundary.

The server process still needs writable operational state, including SQLite data, reports, schedules, audit records, backup files, Trivy cache and explicitly enabled export queues. It can read any secret made available to that process. Root filesystem protection does not prevent an attacker with execution inside the process from manipulating memory or writable data, exercising accessible network routes or falsifying its GUI. Export evidence and backups independently, and restrict outbound access outside the container. A compromised Docker host, cluster administrator, PKI or authorized signer is outside this boundary.

## Immutable server settings

The policy file defines contact threshold, inventory interval, reporting deadlines, team access rules, maintenance windows, backup period/retention, alert recipients and DNS enrollment. Existing operational settings in SQLite are not used to authorize jobs once the deployment policy is loaded. Changes require deployment access and a new container. The GUI displays the active policy and startup diagnostics, and rejects policy changes. Administrators can continue to manage hosts and groups, schedules, reports and individual package exceptions. These are operational records, not a local agent security boundary.

Fresh installations can use the built-in policy defaults. DNS enrollment is disabled in the default policy until the PKI owner confirms the required DNS identity guarantees. A custom policy file may be derived from [server-policy.example.json](../deployment/server-policy.example.json). Policy fields and values are validated at startup.

### Migrate an existing installation

Back up the current database outside the service. If a custom database policy or contact threshold exists, the new server refuses to start without an explicit deployment policy. This prevents silently removing a restriction. Use the same Compose project and existing data volume, as the deployment operator, to extract the old policy. An example for the base Compose deployment follows.

```bash
docker compose build workspace
docker compose run --rm --no-deps workspace node scripts/export-server-policy.mjs > server-policy.json
```

Review the file and set dnsEnrollment to true only if the device CA enforces DNS SAN ownership. No credentials are in this file. Keep it under the deployment administrator's control and readable by UID 1000. Set PATCHPLAN_SERVER_POLICY to its absolute host path in the deployment .env. The identical Compose project name and any existing signing, integration or proxy overlays must be retained.

```bash
docker compose -f compose.yaml -f compose.policy.yaml up -d --force-recreate workspace
```

Do not bind-mount mutable source or secrets from inside /data. The base Compose file already applies the startup requirements. The policy overlay mounts the reviewed policy file read-only. Environment and public trust paths are only configured outside the service. If the deployment uses Docker run directly, use the same restrictions as the Compose service. Do not mount the Docker socket or permit container runtime operations to the service.

### Kubernetes

Use deployment/locked/kubernetes.yaml as a starting point. The policy ConfigMap is immutable and is mounted read-only. Replace the placeholder image with the independently approved image digest. Use immutable, versioned ConfigMaps and Secrets for all deployment settings, create a new policy ConfigMap name for a change, and update the Deployment reference through protected GitOps. Supply a persistent volume accessible to UID/GID 1000. Grant the application no Kubernetes API identity, privileged escalation, hostPath mounts or permission to create or alter workloads.

Use a dedicated namespace with Restricted Pod Security admission, and admission controls that additionally require a read-only root filesystem, the approved image registry/digest, signature verification, constrained mounts and no service account token. Kubernetes Restricted policy alone does not impose all those requirements. Restrict permission to edit workloads, ConfigMaps, Secrets, attach, exec, ephemeral containers and port forwarding. These controls belong to the independently managed cluster and cannot be enforced by an in-container web application. The supplied NetworkPolicy defaults to no egress. Add only the required DNS, Trivy sources, SMTP and gateway destinations as applicable. Use network controls appropriate to the CNI. Validate the actual cluster admission configuration.

Use the independent image verification helper in deployment/locked/verify-image.sh before deployment and pin the approved digest. The local image startup checks are not independent attestation.

## Enrollment

Enterprise requires a one-time enrollment code and a gateway-verified device certificate. Use Add host to save the hostname and scope. Patchplan opens the registration dialog immediately. Choose the channel, issue a code, and run the local installation or registration command in the dialog from an independently verified package. Enter the code at the protected prompt. No server executable download is enabled.

For Enterprise's automatic DNS binding, the device certificate must contain the exact unique inventory FQDN as a DNS Subject Alternative Name (SAN). The gateway must verify the client chain, expiration, possession and configured revocation requirements and strip any client-supplied identity headers. Use a device CA whose issuance rules prevent clients from requesting another device's name. Common Name fallback and wildcard certificates are denied. Enable dnsEnrollment through the deployed policy only after the PKI owner approves that use. The single-use code is scoped to the saved host and agent channel; both the certificate and code must match. Redemption pins the actual certificate SHA-256. A certificate already bound to another inventory host is rejected. Codes expire in five minutes and do not replace credentials until successful redemption. Reissuing revokes the previous unused code.

For a second channel or repeat registration, Use registered certificate reuses the established certificate when there is a unique matching identity. First registrations without a trusted DNS SAN still use a verified fingerprint. Explicit fingerprint registration supports a certificate rotation. Windows may require selection of the approved certificate's local thumbprint if multiple usable certificates exist. The existing installer and offline trust and Guard provisioning remain required. These rules do not introduce a certificate issuance service.

## Acceptance

The source tests exercise kernel boundary decisions and immutable policy against hostile database and API changes, and use real public test certificates to check DNS SAN binding, wrong channel, expiry, reuse, wildcard rejection and duplicate names. A local HTTPS gateway fixture and Chromium exercise the new Add host and Settings flow. The image workflow also checks the actual mounted file is not writable and that startup refuses a writable root filesystem. Run this workflow on the CI runner and test the Kubernetes admission policy separately before deployment. No change to agent binaries, the native signing workflow, or the distribution acceptance status is implied by these server tests.
