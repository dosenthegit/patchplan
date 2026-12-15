# Patchplan

**Version 2.0.158** · Self-hosted patch management for Linux and Windows

Find which hosts need updates, schedule a pilot rollout and verify the result from a single web console. Patchplan tracks Windows Update and WinGet separately and runs Linux vulnerability scans centrally with Trivy.

[Install](#install) · [Register agents](#agents) · [Agent signing](#agent-signing) · [SBOM and integrations](#sbom-and-integrations) · [Troubleshooting](#troubleshooting)

![Overview showing update offers and inventory health for sample hosts](docs/images/patchplan-overview.png)

## Features

- Search Linux packages, Windows applications and installed KBs across hosts.
- Apply updates through APT, DNF, APK, Zypper on openSUSE Leap, Windows Update or WinGet.
- Schedule one-time or recurring maintenance with host delays, concurrency limits and managed reboots.
- Review job history, pending restarts, inventory freshness and Linux CVEs.
- Generate PDF reports by team, system, host group or selected hosts and schedule email delivery.
- Export CycloneDX SBOMs and optionally forward selected data to external systems.

![Patches showing reported updates and host selection with sample data](docs/images/patchplan-patch-management.png)

## Choose a security mode

| Capability | Home | Enterprise (default) |
|---|---|---|
| Console access | One local administrator | HTTPS gateway with SSO and workspace roles |
| Agent identity | Per-channel token | Enrollment code, device certificate and per-channel token |
| Agent downloads | Trusted HTTPS proxy and registered client address | Authenticated gateway and verified client certificate |
| Two-person release approval | Unavailable | Optional with two distinct administrators |

For Enterprise, follow the [gateway and certificate setup](deployment/SECURITY.md) before starting the service. For a private lab, configure [Home mode](#home-mode) before deployment.

## Install

You need Docker Engine and the Docker Compose plugin. Set a valid IANA time zone before the first start or upgrade. Patchplan will not start if `PATCHPLAN_TIMEZONE` is missing or invalid.

```bash
git clone https://github.com/dosenthegit/patchplan.git
cd patchplan
cp .env.example .env
```

Set the time zone in `.env`:

```dotenv
PATCHPLAN_TIMEZONE=Europe/Stockholm
```

Use a zone such as `America/New_York` or `Etc/UTC` if appropriate. When upgrading from a release that used Stockholm time, set `Europe/Stockholm` to preserve existing schedule times. Review and resave schedules if you later change the time zone.

### Home mode

Add these settings to `.env` before starting:

```dotenv
PATCHPLAN_SECURITY_MODE=home
PATCHPLAN_HOME_USERNAME=admin
PATCHPLAN_HOME_PASSWORD='use-a-unique-password-of-at-least-12-characters'
PATCHPLAN_ORIGIN=https://patchplan.example.com
```

For a local test on the Docker host, use `PATCHPLAN_LISTEN_IP=127.0.0.1`, `PATCHPLAN_PORT=8087` and `PATCHPLAN_ORIGIN=http://localhost:8087`. Open the configured origin and sign in. Home sessions end after 12 hours, when the user signs out, or when the container restarts.

### Home reverse proxy

For LAN or VPN access, preserve the external `Host` header and keep the backend private. Existing agents can poll and report without a trusted proxy list. For Home agent downloads, set the immediate proxy addresses as seen by the Patchplan container. You can mix individual addresses and IPv4 or IPv6 CIDRs.

```dotenv
PATCHPLAN_AGENT_TRUSTED_PROXIES=192.0.2.9,10.42.8.0/28,2001:db8:42::/64
```

Replace these examples with your own proxy addresses. On Kubernetes, restrict backend access to the ingress controller and use a dedicated ingress range. Avoid trusting a shared pod network. Invalid prefixes and `/0` prevent startup.

The proxy must overwrite client-supplied forwarding headers, set `X-Forwarded-Proto` to `https` and place the actual agent IP last in `X-Forwarded-For`. For Enterprise, configure gateway authentication and client certificates separately.

### Deploy

Choose the security mode and image in `.env`. Enterprise mode is the default and requires a trusted HTTPS gateway with SSO and workspace roles. Home mode provides local administrator sign-in.

For a published Docker Hub image:

```dotenv
PATCHPLAN_IMAGE=d0sn/patchplan:latest
```

For GitHub Container Registry, use `PATCHPLAN_IMAGE=ghcr.io/dosenthegit/patchplan:latest`. Then pull and start Patchplan:

```bash
docker compose pull --policy always workspace && \
  docker compose up -d --no-build --pull never --wait workspace
```

For a local source build, leave `PATCHPLAN_IMAGE` empty and run `docker compose up -d --build --wait workspace`.

The Compose service stores workspace data in the persistent `workspace-data` volume mounted at `/data`. Keep the same Compose project and volume when upgrading. Back up the volume before changing versions.

## Use

| Page | Purpose |
|---|---|
| Overview | Review OS distribution, update offers and scan evidence. |
| Host inventory | Add and group hosts, review automatic rollout status and manage inventory. |
| Agent status | Review contacts, channels, credentials and agent logs. |
| Package inventory | Search by package or KB and use **Show hosts** to find installations. |
| Administration → Agent signing | Manage signed releases and review reported signing modes. |
| Patch management → Patches | Compare installed and repository versions, inspect update offers and queue patches. |
| Scheduling | Manage patch and reboot jobs and review per-host results. |
| Vulnerabilities | Review Linux OS package findings from Trivy. |
| Reports | Generate compliance, package inventory, WinGet and vulnerability reports. |
| Operations → Rollout status | Review host checks and evidence across a rollout. |

A host is **Verified** when agents report, patch inventory is complete and current, and no pending patch, restart or unresolved run needs attention. Patchplan fills in the reported OS version when available. A required reboot remains visible until a later report confirms a newer boot.

Use **Host inventory → Bulk edit** to assign an optional **Team** and **System** to each host. Blank bulk fields preserve current values. Clear a value on the individual host card. Reports combine these filters with any selected hosts. Scheduled reports apply the filters when they run. Team and System do not change patch targets or permissions.

CSV host imports use `hostname,os,site,environment,group` with optional `team` and `system` columns. **Show sample data** opens demo hosts, patch offers and sample reports. Email delivery and schedule changes require the live workspace.

## Agents

Add the host in **Host inventory**, then open **Agent status → Manage token** and select its channel. Use the bootstrap command shown in the credential dialog. Enterprise installations also need the matching device certificate. Set `PATCHPLAN_AGENT_ORIGIN` when agents use a different HTTPS origin from the console.

| Channel | Requirements |
|---|---|
| Linux | Root installation, systemd or Alpine OpenRC, `flock`, Python 3.8+ for installation and legacy migration, and APT, DNF, APK or Zypper on openSUSE Leap. With HTTPS, enabled automatic updates or a queued agent update can migrate supported Python installs to the Go runtime. See the [Go agent notes](agents/go/README.md). |
| Windows Update | Elevated 64-bit Windows PowerShell 5.1. The scheduled task runs as SYSTEM and follows the host update policy, including WSUS. |
| WinGet | Install for the intended user. The user task runs while that account is signed in. Machine-wide mode requires PowerShell 7 and Microsoft.WinGet.Client installed for all users. |

For Home mode, register a host with its actual client IP, or a hostname/FQDN that resolves to that IP inside the Patchplan container. The signed Linux bootstrap link expires after 15 minutes. If curl or wget reports HTTP 401, use **Refresh Linux command** and copy the full command, including its download ticket.

For a Home-mode Linux installation:

```bash
cd agents/linux
sudo bash install.sh https://patchplan.example.com
```

For Windows, download the channel-specific `Get-PatchplanAgent.ps1` from **Agent status → Install agent** and run it on the registered host. This bootstrap retrieves the rendered Windows runtime from your Patchplan server; do not install or update a Windows host by running the placeholder `Runner.ps1` or `Install-Runner.ps1` directly from the source archive.

For Windows Update:

```powershell
.\Get-PatchplanAgent.ps1 -Channel windows-update
```

Use `-Channel winget` for the WinGet agent and its separate token. Use `--allow-http` on Linux or `-AllowHttp` on Windows only for a direct HTTP agent test. Agent file downloads through Patchplan require HTTPS.

In **Agent status**, **Update agent** queues a newer agent version for one channel, **Migrate to Go** queues a runtime migration for an eligible Python agent, and **Update all agents** queues every eligible registered channel. Automatic runtime updates are disabled by default. To enable them, set `PATCHPLAN_AGENT_AUTO_UPDATE=true` on the server and recreate the container. Updates wait until the channel can poll without active maintenance or an unreported result. They preserve registration and agent configuration. Supported Linux Python installs can migrate to Go through this flow; a watchdog restores Python if Go does not check in. Windows Update and WinGet remain PowerShell agents. See the [Go agent notes](agents/go/README.md) for supported hosts and current limitations.

Agents older than 2.0.29 need a one-time local update. On Linux, run `sudo bash install.sh --update`. To update Windows without changing its registration, download a fresh channel-specific `Get-PatchplanAgent.ps1` from **Agent status → Install agent** and run `Get-PatchplanAgent.ps1 -Channel windows-update -Update` in elevated PowerShell. For per-user WinGet, use `-Channel winget -Update` as the installed Windows user. Add `-WinGetSystem` for a system-wide WinGet installation. The updater retrieves the rendered runtime from Patchplan and refuses to replace files while the agent is running.

On Alpine, install bootstrap prerequisites as root with `apk add bash python3 util-linux shadow musl-utils ca-certificates`. The agent uses an OpenRC service. On openSUSE Leap it uses a systemd timer. Alpine and Leap package offers do not include security advisory classification. Tumbleweed and transactional openSUSE editions use a different update workflow.

If a Windows or Linux Go agent repeatedly fails to resume a journaled job, an administrator can queue a runtime update. The recovery update requires HTTPS and an idle host with no job in the server's running state. It preserves any unknown job and its local journal for verification. A Windows candidate also runs an inventory probe before installation, and its previous runner is retained until polling succeeds.

## Agent signing

**Optional pilot, disabled by default.** Open **Administration → Agent signing** to export a package for Linux AMD64, Linux ARM64 or Windows AMD64. Review and sign the files outside Patchplan. Keep private keys in the signing environment.

1. Provision public trust separately on the server and hosts. Start with Audit on a pilot host.
2. On Windows, sign the executable, bind its final digest and sign the PowerShell scripts with Authenticode. Sign the release manifest with Ed25519 for both platforms.
3. Import the signed JSON. With `dual: true`, a different Enterprise administrator must review and publish the release.
4. Request an update in **Agent status** or use configured automatic updates. Publishing makes a newer version eligible at an idle HTTPS poll.

Test installation, updates and recovery before enabling Enforced. See the [signing guide](docs/AGENT-SIGNING.md) for profiles, offline verification, key rotation and limitations.

## SBOM and integrations

In the live workspace, administrators can use **Package inventory → Export SBOM** to download CycloneDX 1.6 JSON without enabling external integrations. Review the selected hosts and coverage timestamps. Missing inventory can leave the component list incomplete.

The optional integration service supports signed webhooks, GELF, TLS syslog and a read API. Configure an explicit host scope and enable `inventory: true` in the JSON policy for external package and SBOM data. See [integration setup and access controls](docs/INTEGRATIONS.md).

## Operations

### Vulnerability scans

The Patchplan image includes Trivy and runs it centrally as an unprivileged user. Linux agents send installed OS package evidence and do not need a Trivy executable. Update Linux agents to 2.0.42 or later. In **Vulnerabilities**, choose **Scan now** or schedule recurring scans.

If an agent or network interruption leaves a scan queued, an operator can retry it or cancel it from the host's scan card. Retrying replaces any expired scan lease and keeps the previous report visible until a new result arrives. Cancelling invalidates the request so a late result is discarded.

Supported package families are Debian, Ubuntu, Alpine, RHEL, Rocky Linux, AlmaLinux and openSUSE Leap. Coverage depends on the OS release and Trivy's database. Reports distinguish the running kernel, other installed kernels and kernel build/support packages when inventory allows. Containers share their host kernel, so scan the container host separately to assess kernel vulnerabilities.

**Unique CVEs** counts each CVE once per host. **Package findings** counts each advisory, package and installed version combination once, so different affected packages or versions remain visible. Both counts are available in the web interface and PDF reports. Run a new scan after upgrading to 2.0.98 to get the revised counts. Existing reports retain their original results.

Allow outbound HTTPS access from the Patchplan container to Trivy's vulnerability database registries. Trivy downloads current databases during scans and caches them under `/data/trivy` on the persistent data volume. Database updates do not require a new Patchplan image. Partial evidence, unsupported OS releases and scan failures are reported in the interface.

If outbound HTTPS is intercepted by a TLS proxy, mount its public root CA as a read-only PEM file and set `PATCHPLAN_TRIVY_CA_FILE` to the path inside the container. TLS verification remains enabled.

```yaml
services:
  workspace:
    environment:
      PATCHPLAN_TRIVY_CA_FILE: /run/patchplan-ca/proxy-ca.pem
    volumes:
      - ./proxy-ca.pem:/run/patchplan-ca/proxy-ca.pem:ro
```

### Package inventory

Search the latest reported Linux packages and Windows software, including installed KBs, by package, publisher, host or version. Filter by operating system, distribution, site, environment, host group, host, scope, version status or reported security update. **Show hosts** opens matching installations across hosts. Linux package rows come from the patch inventory and include installed versions, reported candidates and repository differences.

#### Windows application inventory

Open **Package inventory**, select a host and choose **Refresh application inventory**. The Windows Update agent reads machine-wide applications from both uninstall registry views. Select **Show hosts** beside an application to see the reporting hosts, installed versions and inventory timestamps. Results reflect the latest available inventory for each host. CVE assessment is available for Linux hosts.

### Scheduling and rollouts

Schedules support one-time or recurring patching and restarts, with start windows, concurrency limits and host delays. For a staged rollout, select pilot hosts. Production hosts wait for successful pilot results and a later complete inventory on the same channel. A reported reboot requires newer boot evidence. If a job result is unconfirmed, Patchplan marks the host **Verification pending**, automatically requests a fresh inventory and keeps new maintenance blocked. The run result shows whether that scan is queued, incomplete or complete, including its time and reported update count. A complete inventory is evidence of package state, but it does not prove that an installer process or restart has stopped. Review the host, confirm it is idle and has no pending restart, then use **Release after verification** in **Run history → View host results**. Run history retains the executed target list.

**Install all updates on this host** queues eligible reported offers for the selected host. Windows Update and WinGet are separate channels and should be reviewed separately. The agent receives an inventory scan request on its next eligible poll. Patch and restart jobs can start only when their prerequisites are met and the start window is still open. Recurring jobs can start during the current open window after a server interruption. Expired windows never start maintenance.

### Reports and email

Under **Monitoring → Reports**, create and download PDF reports or configure delivery by email. Choose Patch compliance, Package inventory, WinGet or Vulnerabilities (Linux). Depending on the report type, filters include operating system, distribution, site, environment and host group. Scheduled delivery uses the workspace time zone.

Example SMTP settings:

```dotenv
PATCHPLAN_SMTP_HOST=smtp.example.com
PATCHPLAN_SMTP_PORT=587
PATCHPLAN_SMTP_MODE=starttls
PATCHPLAN_SMTP_FROM=patchplan@example.com
PATCHPLAN_SMTP_FROM_NAME=Patchplan
PATCHPLAN_SMTP_USER=patchplan@example.com
PATCHPLAN_SMTP_PASSWORD_FILE=/run/secrets/patchplan-smtp-password
```

The display name defaults to Patchplan. You can also use `PATCHPLAN_SMTP_FROM="IT Operations <patchplan@example.com>"`. A non-empty `PATCHPLAN_SMTP_FROM_NAME` overrides the inline name. Reports, alerts and test messages use the same sender.

After changing the environment, recreate the service with `docker compose up -d --force-recreate workspace`. Open **Settings → Notifications** as an administrator to inspect SMTP configuration or send one test message. The test recipient is independent of saved alert recipients. SMTP acceptance does not guarantee inbox delivery. The password file takes precedence over the password variable. Leave the file setting empty if using a password directly.

Mount the password file read-only or set `PATCHPLAN_SMTP_PASSWORD` in private deployment configuration. For an unauthenticated relay, leave both credential fields empty. Use `starttls` or `tls` for encrypted delivery. Enterprise mode requires encryption. Check **Delivery history** for acceptance, partial rejection, failure or an unconfirmed outcome.

### Inventory and rescans

**Package inventory** lists installed software and KBs. From a host card, **Queue inventory scan** requests fresh package inventory for selected registered channels; **View patches** opens reported offers for this host. The request runs when each agent next contacts Patchplan and does not install updates or restart the host. Use **Reload reports** to read the latest saved data.

Operators and administrators can choose **Queue inventory scan** for a registered channel, including a channel that has not submitted its first inventory yet. Reports older than 12 hours, or superseded by maintenance on that host and channel, require a new scan before their offers can be queued. Offline hosts receive the request when they next poll. A failed scan is reported separately from the last successful inventory, so old package data is never presented as current. A scan that does not confirm its start or return a result within 30 minutes is marked failed. Either condition releases the queued request and allows an operator to retry; agents automatically retry failed scans after one hour. Selecting **Queue inventory scan** again replaces the existing request. Agents running 2.0.96 or later confirm each scan with an attempt ID, so a late result cannot complete a newer request. Earlier agents still use the legacy scan protocol. Agents otherwise rescan every six hours. If APT reports stale indexes, repository comparisons remain unverified until a successful refresh.

### Troubleshooting

- Open **Agent status → Agent logs** to review events, the latest installation and the latest reboot. When the agent reports package manager output, it is visible under **Latest installation** and in the matching entry in **Run history**.
- Check **Last contact** in **Agent status**. On Linux with systemd, run `sudo journalctl -u patchplan-agent-go.service -n 40` for Go or `sudo journalctl -u patchplan-agent.service -n 40` for Python. For Windows Update, inspect the **Patchplan Agent - Windows Update** task and `%ProgramFiles%\\PatchplanAgent - Windows Update\\runner.log`.
- If a Home-mode agent download is denied, check the container log for `Patchplan agent download denied`. Confirm that `proxyPeer`, `clientIp` and the host record match the proxy and agent network path.
- For an uncertain maintenance result, open **Scheduling → Run history → View host results**. Patchplan requests a fresh inventory automatically. Wait for a complete scan, then verify that the host is idle and has no pending restart before using **Release after verification**. Partial or failed inventory is not enough to release the host.
- To remove an agent and host, choose **Properties → Delete host** on the host card. For a disconnected host stuck in removal, an administrator can use **Force removal**. Patchplan revokes credentials, removes schedule targets and preserves run history. Remaining agent files or tasks may need local cleanup.

Live overview, agent status, host status, patch inventory and scheduling refresh in the background every 30 seconds. Refresh pauses in a hidden tab or while editing, using a dialog or reviewing expanded run details.

## Workspace navigation

- **Overview** opens filtered views for updates, incomplete reports, overdue patches, agent contact and recent failures. Critical counts are reported Linux package findings. The same CVE can occur on several hosts or packages. Missing evidence is not proof of compliance.
- **Host inventory** opens a compact host card. **Overview** links to host-filtered patches, installed packages, schedules, agent details, Operations and Linux vulnerabilities. Use **Properties** for edits and **Operations → Rollout status → Manual rollout records** to record separate verification evidence. Use Bulk edit for team, system, group, site and environment.
- **Package inventory** lists reported software and installed KBs. **Patches** defaults to reported updates. Old host inventory and repository detail links remain available.
- **Scheduling** applies team and system filters to plans and their run history. Membership is based on current plan targets. The host filter checks actual participants for the latest 80 matching runs. Run totals describe the full job. Host results show only the selected host.
- **Operations** includes rollout verification, attention, restart and compliance views. Patch compliance lists the first 500 overdue offers ordered by deadline, before local filtering.
- **Change history** combines workspace history with the latest 200 package changes and, for administrators, up to 200 audit records. The security audit has its own searchable tab and JSON export.
- **Settings** gathers General, Agents, Patch policies, Maintenance windows, Notifications, Access control, Integrations and Backup. Administrators can set regular scans to 1–12 hours (default 6). Docker-managed settings are read-only.

Use Search in the header to find hosts, software, KBs and reported Linux CVEs. Table options applies to displayed rows. Sorting and CSV export are page-local. Column preferences stay in the current browser. Dates use the workspace time zone. Input fields for manual verification still use the device time zone.

### Health and history

Open **Operations** in the live workspace. **Health** separates contact, inventory, job, installation and restart status. Counts use agent-reported totals. A dash means no count was provided. Deadlines measure time since the first observed offer for the same package and version. Defaults are 7 days for security offers and 30 days for other offers. A stale or incomplete report cannot establish compliance.

**Limited inventory** means WinGet may not list every installed application. When the update check is current and Patchplan has received all the rows WinGet counted, this status alone requires no action.

**Change history → Package changes** starts with the first complete snapshot per channel after upgrade. Compare subsequent complete snapshots to see installations, removals and changed versions, including manual changes. A version change can also be a downgrade. Identity comes from the reported package, KB or normalized application and publisher. Renames can appear as removal and installation. The server keeps 2,000 changes per host and displays the newest 200 matches. Saved filters for hosts, agents, patches and package inventory are local to the account, mode and browser.

An interrupted reboot can be verified after a later boot and a fresh successful scan. For selected packages, recovery also requires complete package evidence, no outstanding offers and the expected version or exact KB. Recovery records that the target is present without attributing the installation to Patchplan. All-package jobs and ambiguous outcomes still require review. Recovery never replays an installation or releases a failed pilot automatically.

### Policies and backups

Administrators can configure these options in **Settings**. They start disabled.

- Maintenance windows limit when a patch or restart can start. Rules use the workspace time zone, Sunday 0 through Saturday 6. Overnight windows belong to the start day. Alternatives in the same scope are combined. Different matching scopes must overlap. Start deadlines still apply. Jobs can expire while a window is closed. Running jobs continue.
- Team restrictions apply to Enterprise operator actions. Assign exact user IDs and team names. Operators must select explicit hosts and can edit only their own eligible plans. Team membership is checked again at dispatch. Administrators remain global. Existing ownerless plans remain global, so review them before activation. These controls do not isolate read access.
- Enter recipients to enable incident email using the report SMTP settings. Every minute Patchplan checks current offline channels, failed or interrupted jobs and pending restarts. Persistent incidents are suppressed after acceptance. Partial delivery can cause retries. Check SMTP before activation.
- Choose a backup interval from 1 to 168 hours, or 0 to disable. Manual and automatic copies share retention (1 to 90). SQLite integrity and foreign keys are checked before rotation. Backups contain sensitive data. Protect the volume and keep separate off-host copies. The database excludes external configuration, certificates and secrets mounted separately.

### Restore rehearsal

Stop the service. In the directory containing compose.yaml, substitute an actual backup filename.

```sh
docker compose stop workspace
docker compose run --rm --no-deps --entrypoint node workspace backup.mjs patchplan-TIMESTAMP-UUID.sqlite
```

The command creates a separate verified restored.sqlite inside the data volume. It refuses to overwrite an existing restore. Plans and report schedules are disabled, waiting jobs cancelled, running jobs marked unknown and pending agent upgrades cleared. Keep the original database and all its SQLite sidecars together. Test the restored file in a separate isolated volume as patchplan.sqlite with no old WAL or SHM files. Review agent identities, pending removals, alert recipients, policies and schedules before reconnecting agents. Restart the original instance with `docker compose start workspace` after a rehearsal.

Run `PATCHPLAN_TIMEZONE=Europe/Stockholm node scripts/benchmark.mjs` to measure synthetic 500 and 1,000 host datasets with 100 packages per host. The process-local inventory cache retains at most eight small pages and invalidates on inventory writes. Compare first reads and repeated reads separately.

## License

Copyright (C) 2026 Dick Stenqvist (dosenthegit) and Patchplan contributors. Patchplan code and documentation are licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE). This applies to Patchplan itself, not to third-party components. Components included with the Docker image keep their own licenses and notices; for example, Trivy is under Apache License 2.0, documented in `licenses/trivy/`. Review each component’s terms before redistributing the image. Source availability requirements apply when you distribute Patchplan or make a modified version available for network use.

[Security](deployment/SECURITY.md) · [Docker Hub](https://hub.docker.com/r/d0sn/patchplan) · [GitHub](https://github.com/dosenthegit/patchplan)
