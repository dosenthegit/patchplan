# Optional integrations · 2.0.157

This pilot supports one outbound destination and one read-only client per deployment. Both share the same explicit host scope. New installations, restarts and restores start suspended. No agent changes are needed for export. The service has no workspace database, Docker socket or agent secrets. It reads the published snapshot, stores its own queue and writes numeric delivery feedback. Treat both volumes as confidential.

## First pilot

1. Back up the existing workspace volume. Keep the existing Compose project, environment and volume. Build from the supplied source and use a local image tag. Check that PATCHPLAN_IMAGE does not point to a remote production tag.
2. Open Settings → Integrations as admin and expand Host IDs. Use one test ID. Create the files below on the Docker host. Set permissions so UID 1000 can read the policy and keys. Never commit real configuration.
3. Edit integration-config/policy.json before starting. Replace the placeholder host ID, exact HTTPS URL and IPv4 address. Remove team unless the host belongs to that exact team. Never use a secret in a URL. Restrict outbound traffic at the firewall to trusted DNS and the receiver IP and port.
4. Share the trimmed HMAC secret with the receiver over a protected channel. For a private CA set push.privateCA to true and supply keys/destination.pem. The certificate must match the configured DNS name. All returned IPv4 addresses must match the configured IP. Redirects are rejected.
5. Start with the same Compose files you normally use, adding the overlay last. The example uses the standard deployment.

```sh
umask 077
mkdir -p integration-config/keys
cp -n integrations/policy.example.json integration-config/policy.json
test -e integration-config/keys/hmac || openssl rand -hex 32 > integration-config/keys/hmac
# Edit the policy and verify permissions before continuing
docker compose -f compose.yaml -f compose.integrations.yaml config --quiet
docker compose -f compose.yaml -f compose.integrations.yaml up -d --build
docker compose -f compose.yaml -f compose.integrations.yaml logs --tail 50 integrations
```

6. Enable exports in Settings → Integrations. This sends an initial health event per selected channel immediately. Refresh and verify the channel count. Send a test event, check the receiver and refresh again. Test delivery failures only against a controlled test receiver. Select Suspend all and confirm reads are denied. A request already in flight can finish. If the main service dies, access expires within 30 seconds. Stop the integration container for immediate isolation.
7. For key, scope or receiver changes suspend, stop the worker, change the files, recreate both containers and approve again. Do the same before restoring backups. Do not restore integration volumes. Resume discards pending messages and starts with current state. Exclude these volumes and all keys from support archives.

## Delivery

The worker samples health every 15 seconds. It sends state changes, including job results, overdue counts and, if enabled, Linux finding counts. Short-lived changes between samples may be missed. This feed is unsuitable as the sole audit trail. No raw agent logs, install commands or full inventory are pushed. Host IDs are always included. Names require names=true. An optional exact team further limits the host list.

For webhook or gelf verify X-Patchplan-Signature as lowercase hex HMAC-SHA256 with the trimmed ASCII key over X-Patchplan-Time, a dot, X-Patchplan-Id, a dot and the exact request bytes. Require a recent timestamp (e.g. 5 minutes), compare in constant time and deduplicate by ID for at least 30 days. Return 2xx for already accepted events. Use a verifying gateway if the destination cannot validate signatures. GELF uses HTTPS POST with type gelf. For syslog set type syslog and use an HTTPS-form destination such as https://logs.example.org:6514 to specify host and port. The wire protocol is octet-counted RFC 5424 over TLS. Syslog has no application acknowledgement or HMAC.

Transport errors retry up to five times. Retry failed resets exhausted attempts. The worker limits queued bodies to 100 MB, 10000 entries, 64 KiB per event and 30 days. SQLite overhead is additional. Monitor dropped and failed counts, worker availability and disk usage. Delivery counters reset on worker restart. Use container logs for event IDs and attempts. Admin actions appear in the security audit. An export above 16 MB stops publication. Pilot with small groups before increasing scope.

## Optional read-only API

Use integrations/reader.example.json instead of the push example or add its reader object. Grant only the exact paths needed. Provide keys/server.pem and keys/server.key for the server and keys/clients.pem for the trusted client CA. Set reader.fingerprint to the uppercase colon-separated SHA256 client fingerprint and reader.hash to the lowercase SHA256 digest of a random bearer token. Set a short UTC expiry and the client IPv4 address seen by the worker. Use a direct connection preserving the client certificate. The default published port is loopback only. Verify NAT source addressing and restrict firewall access before exposing a private interface.

```sh
openssl x509 -in client.pem -noout -fingerprint -sha256
# On the client, protect the token and copy only its digest to the policy
umask 077
openssl rand -hex 32 > token
tr -d '\n' < token | openssl dgst -sha256
```

Use GET over HTTPS with mutual TLS and Authorization header Bearer followed by the trimmed token. The worker limits requests to 60 per minute and four connections. No write endpoints. For a compromised key stop the worker immediately and replace the key and policy.

- /v1/health returns selected channels.
- /v1/findings requires findings=true for Linux Trivy rows.
- /v1/inventory and /v1/sbom require inventory=true for package data. CycloneDX 1.6 JSON combines installed Linux packages, Windows machine applications and KB rows. Windows OS edition and build are included when registry evidence exists. Machine application publishers are included when reported. Host IDs and source are component properties. This inventory-derived BOM has no dependency graph and does not establish full coverage. Review scan age and state via inventory first.
- /metrics exposes reporting and overdue gauges.
- /v1/checkmk returns local check lines. Install integrations/checkmk-local.py on one monitoring host as a local check. Under /etc/patchplan-monitor provide client.json containing {"hostname":"patchplan.example.org","port":8443}, ca.pem, client.pem, client.key and token. Restrict access to the check account. This is a local check, not a packaged Checkmk extension.

Review the deployment's network policy independently. The separate Docker network alone does not restrict outbound destinations. Configure disk quotas and log rotation. Use encrypted storage. The integration worker is trusted with the approved snapshot. Avoid combining audiences with different permissions.


## Local SBOM and coverage

Live workspace administrators can select **Package inventory → Export SBOM** without enabling the integration service. Confirm the host selection before downloading the CycloneDX 1.6 JSON. Host, OS, distribution, site, environment, group, team and system filters apply. All reported components for those hosts are included across pages. Package search, version, security and component scope filters do not apply. If the selection exceeds 50,000 package rows, narrow the host selection. Local files contain hostnames and should be handled as confidential inventory.

With a working Go runtime, the Windows Update SYSTEM task refreshes machine applications after a regular accepted inventory, independently of WinGet sign-in and export settings. Active maintenance takes priority. A manual application refresh remains available. User-profile and loose executable scans remain excluded.

Each patchplan:coverage metadata property contains a JSON string for one host channel. The timestamp on metadata is the export time. Component patchplan:received is the source inventory time in UTC. Review application and KB status independently. Missing means no evidence, failed can retain older rows, stale means older than 12 hours, refresh-needed means newer patch inventory exists, and incomplete indicates limited evidence. Current describes the reported inventory only. A host without components may still appear in coverage. Publisher is the registry publisher, not a verified manufacturer. External API access still requires inventory=true and explicit reader permission for /v1/sbom. Update both images together.

## Linux evidence in 2.0.157

Both SBOM exports include the distribution, OS version and running kernel when reported. The kernel is the one visible to the agent and can belong to a container host. The Linux Go and Python agents report package architecture and RPM vendor or Debian/Alpine maintainer when available. The maintainer label is separate from supplier and email addresses are omitted. Package URLs use the detected package manager, distribution ID, package version and architecture. RPM epochs are separate qualifiers. Older reports can lack metadata. Update the agent and queue inventory before comparing exports.

A distribution namespace describes the host packaging context. It cannot verify the origin of third-party repositories. Missing metadata is omitted. Component identifiers do not establish vulnerability status. No additional inventory fields are sent to health webhooks. Rebuild both services if the optional integration overlay is enabled.
