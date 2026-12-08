# Patchplan

Self-hosted patch management for Linux and Windows. Patchplan tracks host inventory and update offers, schedules controlled patching and restarts, and produces compliance and vulnerability reports.

![Patchplan overview](docs/images/patchplan-overview.png)

![Patch management](docs/images/patchplan-patch-management.png)

## At a glance

- **Linux:** APT, DNF, APK and Zypper on openSUSE Leap
- **Windows:** Windows Update and WinGet as separate agent channels
- **Controlled maintenance:** one-time or recurring schedules, pilot groups, host delays, concurrency limits and managed reboots
- **Visibility:** inventory, rollout status, agent health, reports and change history
- **Vulnerability scanning:** central Trivy scans of Linux OS packages; Trivy runs in Patchplan, so it does not need to be installed on each host
- **Deployment:** Docker Compose, persistent workspace data and Home or Enterprise security mode

## Quick start

You need Docker Engine with the Docker Compose plugin. Choose a time zone before the first start or upgrade. Patchplan requires a valid IANA time zone and will not start without it.

Download `compose.yaml` and `.env.example` from the [Patchplan repository](https://github.com/dosenthegit/patchplan), then create a private `.env` beside `compose.yaml`:

```bash
cp .env.example .env
```

Set at least the required time zone:

```dotenv
PATCHPLAN_TIMEZONE=Europe/Stockholm
```

For other locations, use an IANA name such as `America/New_York` or `Etc/UTC`. When upgrading from a release that used Stockholm time, set `Europe/Stockholm` to preserve existing schedule times. Review and resave schedules if you later change the time zone.

Choose the published image in `.env`:

```dotenv
PATCHPLAN_IMAGE=d0sn/patchplan:latest
```

You can use `ghcr.io/dosenthegit/patchplan:latest` instead. Pull and start the service:

```bash
docker compose pull --policy always workspace && \
  docker compose up -d --no-build --pull never --wait workspace
```

The Compose service keeps application data in the persistent `workspace-data` volume mounted at `/data`. Keep the same Compose project and volume when upgrading, and back up the volume before changing versions.

## Choose a security mode

Enterprise mode is the default. It expects a trusted HTTPS gateway with SSO and workspace roles. Agent enrollment uses a device certificate, a one-time enrollment code and a per-channel token. See [Enterprise security](deployment/SECURITY.md).

Home mode provides local administrator sign-in. Set a unique username and password in `.env` before starting:

```dotenv
PATCHPLAN_SECURITY_MODE=home
PATCHPLAN_HOME_USERNAME=admin
PATCHPLAN_HOME_PASSWORD='use-a-unique-password-of-at-least-12-characters'
PATCHPLAN_ORIGIN=https://patchplan.example.com
```

For a local test, use `http://localhost:8087` as the origin and bind the service to loopback. For LAN or VPN access, use an HTTPS reverse proxy, preserve the external `Host` header, and keep the backend port private. Set `PATCHPLAN_AGENT_TRUSTED_PROXIES` only when agents download files through the reverse proxy. Ordinary agent polling and reporting do not require it. See [Home mode and reverse proxy](#home-mode-and-reverse-proxy).

## Contents

- [Deployment details](#deployment-details)
- [Workspace](#workspace)
- [Agent installation and updates](#agent-installation-and-updates)
- [Vulnerability scanning](#vulnerability-scanning)
- [Scheduling and controlled rollouts](#scheduling-and-controlled-rollouts)
- [Reports and SMTP](#reports-and-smtp)
- [Inventory and rescans](#inventory-and-rescans)
- [Troubleshooting](#troubleshooting)
- [License](#license)

## Deployment details

### Published images and local builds

Use `d0sn/patchplan:latest` from Docker Hub or `ghcr.io/dosenthegit/patchplan:latest` from GitHub Container Registry. To build from source, leave `PATCHPLAN_IMAGE` empty and run:

```bash
docker compose up -d --build --wait workspace
```

When updating, keep private configuration and the existing data volume. Check startup with `docker compose logs --tail=100 workspace`. Pin a build tag or image digest when you need a fixed version. Before rolling back across schema changes, check database compatibility and use the matching backup.

### Home mode and reverse proxy

The Home console requires these settings, in addition to the time zone:

```dotenv
PATCHPLAN_SECURITY_MODE=home
PATCHPLAN_HOME_USERNAME=admin
PATCHPLAN_HOME_PASSWORD='use-a-unique-password-of-at-least-12-characters'
PATCHPLAN_ORIGIN=https://patchplan.example.com
```

To test directly on the Docker host, use `PATCHPLAN_LISTEN_IP=127.0.0.1`, `PATCHPLAN_PORT=8087` and `PATCHPLAN_ORIGIN=http://localhost:8087`. `PATCHPLAN_HOME_ALLOW_HTTP=true` is only for an intentional plaintext console test on an isolated LAN.

Behind an HTTPS reverse proxy, set `PATCHPLAN_ORIGIN` to the browser's exact external HTTPS origin. The proxy must preserve the external `Host` header. Existing agents can poll and report without trusted proxy configuration. Agent file downloads through the proxy also need `PATCHPLAN_AGENT_TRUSTED_PROXIES`, set to the immediate peer IP as seen by the Patchplan container. Forward `X-Forwarded-Proto: https` and the real agent IP at the end of `X-Forwarded-For`. These rules apply to Synology and other reverse proxies.

Home console sessions expire after 12 hours, when the user signs out, or when the container restarts. If login is not configured, console access stays closed while registered agents and background jobs continue.

## Workspace

| Area | Main use |
| --- | --- |
| Overview | Review OS distribution, update offers and scan evidence. |
| Host inventory | Add hosts, group them, review automatic rollout status and manage inventory. |
| Agent status | Review contacts, channels and agent credentials. |
| Patch management | Compare installed and repository versions, inspect offers and queue updates. |
| Scheduling | Manage patch and reboot jobs and review per-host results. |
| Vulnerabilities | Review Linux OS package findings from Trivy. |
| Reports | Generate compliance, WinGet and vulnerability reports. |
| Rollout Status | Review host checks and evidence across a rollout. |

A host is **Verified** when its agents report, patch inventory is complete and current, and no pending patch, restart or unresolved run needs attention. Patchplan fills in the reported OS version when available. A required reboot remains visible until a later report confirms a newer boot.

CSV host imports use `hostname,os,site,environment,group`. **Show sample data** opens demo hosts, patch offers and sample reports. Email delivery and schedule changes require the live workspace.

## Agent installation and updates

Add a host in **Host inventory**, then open **Agent status → Manage token** and select its channel. Use the bootstrap command shown in the credential dialog. Enterprise installations also need the matching device certificate. Set `PATCHPLAN_AGENT_ORIGIN` when agents use a different HTTPS origin from the console.

For Home mode, register the host with its actual client IP, or a hostname/FQDN that resolves to that IP inside the Patchplan container. The signed Linux bootstrap link expires after 15 minutes. If curl or wget reports HTTP 401, use **Refresh Linux command** and copy the full command, including its download ticket.

| Channel | Requirements |
| --- | --- |
| Linux | Root installation, systemd or Alpine OpenRC, `flock`, Python 3.8+, and APT, DNF, APK or Zypper on openSUSE Leap. |
| Windows Update | Elevated 64-bit Windows PowerShell 5.1. The scheduled task runs as SYSTEM and follows the host update policy, including WSUS. |
| WinGet | Install for the intended user. The user task runs while that account is signed in. Machine-wide mode requires PowerShell 7 and Microsoft.WinGet.Client installed for all users. |

The full agent files are in `agents/`. For a Home-mode Linux manual installation:

```bash
cd agents/linux
sudo bash install.sh https://patchplan.example.com
```

For Windows Update:

```powershell
Set-Location agents\windows
.\Install-Runner.ps1 -Channel windows-update -Server https://patchplan.example.com
```

Use `-Channel winget` for the WinGet agent and its separate token. Use `--allow-http` on Linux or `-AllowHttp` on Windows only for an intentional direct HTTP agent test. Agent file downloads through Patchplan require HTTPS.

In **Agent status**, **Update agent** queues an update for one channel and **Update all agents** queues every eligible registered channel. Automatic runtime updates are disabled by default. To enable them, set `PATCHPLAN_AGENT_AUTO_UPDATE=true` on the server and recreate the container. Updates wait until the channel can poll without active maintenance or an unreported result. They preserve registration and agent configuration. Changes that affect the scheduled task or timer require the local installer.

Agents older than 2.0.29 need a one-time local update from the complete agent directory. On Linux, run `sudo bash install.sh --update`. On Windows, run `Install-Runner.ps1 -Channel windows-update -Update`, or choose `winget` and the same user and mode as the existing installation.

## Vulnerability scanning

The Patchplan image includes Trivy and runs it centrally as an unprivileged user. Linux agents send installed OS package evidence; they do not need a Trivy executable. Update Linux agents to 2.0.42 or later. In **Vulnerabilities**, choose **Scan now** or schedule recurring scans.

Supported package families are Debian, Ubuntu, Alpine, RHEL, Rocky Linux, AlmaLinux and openSUSE Leap. Coverage depends on the OS release and Trivy's database. Reports distinguish the running kernel, other installed kernels and kernel build/support packages when the inventory provides enough information. Containers share their host kernel, so scan the container host separately to assess kernel vulnerabilities.

Allow outbound HTTPS access from the Patchplan container to Trivy's vulnerability database registries. Trivy downloads current databases during scans and caches them under `/data/trivy` on the persistent data volume. A running image does not need rebuilding for database updates. Partial evidence, unsupported OS releases and scan failures are reported in the interface.

The image includes Trivy's public CA bundle. If outbound HTTPS is intercepted by a TLS proxy, mount its public root CA as a read-only PEM file and set `PATCHPLAN_TRIVY_CA_FILE` to its path inside the container. TLS verification remains enabled.

```yaml
services:
  workspace:
    environment:
      PATCHPLAN_TRIVY_CA_FILE: /run/patchplan-ca/proxy-ca.pem
    volumes:
      - ./proxy-ca.pem:/run/patchplan-ca/proxy-ca.pem:ro
```

For Alpine, install the bootstrap prerequisites as root with `apk add bash python3 util-linux shadow musl-utils ca-certificates`. The agent uses an OpenRC service. On openSUSE Leap it uses a systemd timer. Alpine and Leap package offers do not include security advisory classification. Tumbleweed and transactional openSUSE editions use a different update workflow.

## Scheduling and controlled rollouts

Schedules support one-time or recurring patching and restarts, with start windows, concurrency limits and host delays. For a staged rollout, select pilot hosts. Production hosts wait for successful pilot results and a later complete inventory on the same channel. A reported reboot requires newer boot evidence. Run history retains the executed target list.

**Install all updates on this host** queues the eligible reported offers for the selected host. Windows Update and WinGet remain separate channels and should be reviewed separately.

An immediate patch or scan request is picked up on the host's next agent poll. It does not install packages or restart the host until a scheduled job is started. Recurring jobs can start during the current open window after a server interruption. Expired windows never start maintenance.

## Reports and SMTP

Under **Administration → Reports**, create and download PDF reports or configure delivery by email. Report types include compliance, WinGet and Linux vulnerability findings. Reports can be scoped by site, environment and host group. Scheduled delivery uses the workspace time zone.

Example SMTP settings:

```dotenv
PATCHPLAN_SMTP_HOST=smtp.example.com
PATCHPLAN_SMTP_PORT=587
PATCHPLAN_SMTP_MODE=starttls
PATCHPLAN_SMTP_FROM=patchplan@example.com
PATCHPLAN_SMTP_USER=patchplan@example.com
PATCHPLAN_SMTP_PASSWORD_FILE=/run/secrets/patchplan-smtp-password
```

Mount the password file read-only or set `PATCHPLAN_SMTP_PASSWORD` in private deployment configuration. For an unauthenticated relay, leave both credential fields empty. Use `starttls` or `tls` for encrypted delivery. Enterprise mode requires encryption. Check **Delivery history** for acceptance, partial rejection, failure or an unconfirmed outcome.

## Inventory and rescans

**Patch management → Hosts and installed packages** shows installed versions and repository comparisons. **View reported patches** opens the patch list for a selected host and channel. Use **Reload reports** to read the latest saved data.

Operators and administrators can choose **Request scan** for a live host with a previous scan. Reports older than 12 hours, or superseded by maintenance on that host and channel, require a new scan before their offers can be queued. The request remains until the channel submits a valid inventory. Offline hosts receive it when they next poll. Agents normally rescan every six hours and retry partial or failed update scans after one hour. If APT reports stale indexes, repository comparisons remain unverified until a successful refresh.

## Troubleshooting

- Check **Last contact** in **Agent status**. On Linux, run `sudo journalctl -u patchplan-agent.service -n 40`. For Windows Update, inspect the **Patchplan Agent - Windows Update** task and `%ProgramFiles%\PatchplanAgent - Windows Update\runner.log`.
- If a Home-mode agent download is denied, check the container log for `Patchplan agent download denied`. Confirm that `proxyPeer`, `clientIp` and the host record match the proxy and agent network path.
- For an uncertain maintenance result, open **Scheduling → Run history → View host results**. Verify that the host is idle and has no pending restart before using **Release after verification**.
- To remove an agent and host, choose **Delete host** on the host card. For a disconnected host stuck in removal, an administrator can use **Force removal**. Patchplan revokes credentials, removes schedule targets and preserves run history. Remaining agent files or tasks may need local cleanup.

Live overview, agent status, host status, patch inventory and scheduling refresh in the background every 30 seconds. Refresh pauses in a hidden tab or while editing, using a dialog or reviewing expanded run details.

## License

Patchplan source and documentation are available under the [MIT License](LICENSE). Third-party components retain their own licenses. The Docker image includes Trivy under Apache 2.0, with its license and notice in `licenses/trivy/`.
