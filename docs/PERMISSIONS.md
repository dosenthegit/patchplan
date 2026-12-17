> **2.2.0 pilot** — [Current deployment rules](LOCKED.md) supersede earlier installation instructions below. Runtime downloads, server-triggered upgrades, rollback and remote uninstall are retired. Strict TUF and independent approval are required by the external updater.

# Permissions in Agent status

Select **Permissions** next to Agent logs. The dialog refreshes the report on open. The header shows your Patchplan role and mode. Each enrolled channel has its own report, including Windows Update and WinGet.

- **Your role** shows request privileges for targeted scheduling on this host (including operator team restrictions), agent update and removal. Maintenance windows, approved releases, platform constraints, other job gates and the host's local policy still apply. The actual API remains authoritative.
- **Agent policy** shows the local allow switches reported on an authenticated HTTPS poll. Account is a reported category (root, SYSTEM or user). It does not enumerate OS privileges, Windows group membership, Linux capabilities or permissions of the server container. TUF readiness is a configuration signal, not proof of successful verification. An allowed update still requires independent code authorization.
- **Expected** is an optional channel-wide comparison supplied outside the UI. No automatic approval of the first observation. Differences trigger Review. Missing TUF readiness when required also triggers Review. Reported match means the supplied fields agree with the baseline.
- Unknown or stale reports do not count as matches. The server expires reports after five minutes, forgets them on restart and checks registration, version and channel. Reopen to refresh. Deploy one server process per database. Older agents need a trusted upgrade before they can report.

## Optional comparison

Copy deployment/permissions.example.json to a protected location outside the project. Have a separate administrator review the desired values. The example expects targeted updates, no general update-all jobs, remote restarts or removals, and TUF ready. This is a sample, not the agent defaults. For machine-wide WinGet set account to SYSTEM. A channel can be omitted. Within each included channel supply all fields. A single channel baseline cannot represent different policies for individual hosts. Restart after approved changes. A malformed baseline blocks startup.

For Compose, add the following overlay to your existing deployment, preserving all other compose files and environment settings.

```sh
export PATCHPLAN_PERMISSION_BASELINE=/srv/patchplan-policy/permissions.json
docker compose -f compose.yaml -f compose.permissions.yaml config --quiet
docker compose -f compose.yaml -f compose.permissions.yaml up -d
```

For Kubernetes mount the reviewed JSON as a read-only file and set PATCHPLAN_PERMISSION_BASELINE_FILE to its absolute container path. Protect the deployment and policy using separate RBAC and change review. Give the Patchplan service account no write access to them.

The expected file only compares reports. Change actual host permissions independently via protected local configuration as described in OFFICIAL-TRUST.md. The five fields correspond to allowPatch, allowPatchAll, allowReboot, allowRemoval and allowAgentUpdate. No switches are changed by this view. The UI displays no tokens, certificates or local file paths.

## Threat boundaries

The service accepts only a fixed schema and derives the host and channel from the authenticated registration. It never uses reported permissions to authorize jobs. Enterprise checks the registered certificate through the trusted gateway. A stolen identity, compromised host or dishonest agent can submit false values. A compromised Patchplan process, administrator controlling deployment or modified browser can falsify the view. For independent assurance compare against host configuration and signed agent releases through a separate management system. No hardware-backed remote attestation is implemented.
