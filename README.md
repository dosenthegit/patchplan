# Patchplan

Patchplan manages Linux and Windows patch inventory, maintenance schedules, restarts and compliance reports. It runs in Docker and stores its workspace in SQLite.


![Overview with host counts, patch status and operating system distribution](docs/images/patchplan-overview.png)

![Patch management with reported Linux and Windows updates](docs/images/patchplan-patch-management.png)

## Deploy

### Required time zone for new installations and upgrades

**Set `PATCHPLAN_TIMEZONE` before starting or recreating the container. Patchplan fails to start if the setting is missing or invalid.**

With Docker Compose, copy `.env.example` to a private `.env` next to `compose.yaml` for a new installation, or add the variable to your existing `.env` before upgrading. With Docker run or Synology Container Manager, set it in the container environment.

```dotenv
PATCHPLAN_TIMEZONE=Europe/Stockholm
```

Choose an IANA time zone such as `America/New_York` or `Etc/UTC` for your workspace. If you are upgrading from a version that used Stockholm time, set `Europe/Stockholm` to preserve the existing scheduling behavior. If you change the time zone, review and resave existing maintenance and report schedules.

Choose a security mode before deployment.

| Mode | Console access | Agent authentication |
| --- | --- | --- |
| [Enterprise](deployment/SECURITY.md) | Trusted HTTPS gateway with SSO and workspace roles | Device certificate, one-time enrollment code and per-channel token |
| [Home](#home-mode) | Local administrator sign-in | Per-host, per-channel token |

Enterprise is the default. Keep the published backend port private. The Compose service runs as a non-root user with a read-only root filesystem and stores its data in the `workspace-data` volume mounted at `/data`.

### Deploy a published image

Set `PATCHPLAN_IMAGE` in `.env` to `d0sn/patchplan:latest` for Docker Hub or `ghcr.io/dosenthegit/patchplan:latest` for GitHub Container Registry. Authenticate to a private registry with a pull-only credential on the Docker host. Then run:

```bash
docker compose pull --policy always workspace &&
  docker compose up -d --no-build --pull never --wait workspace
```

For a local source build, leave `PATCHPLAN_IMAGE` empty and run `docker compose up -d --build --wait workspace`.

When updating, keep the same Compose project, private settings and data volume. Back up the volume before upgrading. Use `docker compose logs --tail=100 workspace` to check startup. A build tag or image digest can pin a deployment. Check database compatibility and use the matching backup before rolling back across schema changes.

### Home mode

For a loopback test on the Docker host, use these settings in `.env`:

```dotenv
PATCHPLAN_SECURITY_MODE=home
PATCHPLAN_HOME_USERNAME=admin
PATCHPLAN_HOME_PASSWORD='<your unique password of at least 12 characters>'
PATCHPLAN_LISTEN_IP=127.0.0.1
PATCHPLAN_PORT=8087
PATCHPLAN_ORIGIN=http://localhost:8087
```

Open `http://localhost:8087` and sign in. To read the password from a mounted file instead, set `PATCHPLAN_HOME_PASSWORD_FILE` to its path inside the container. Console sessions end after 12 hours, on sign-out or on container restart. If login is unconfigured, console access stays closed while registered agents and background jobs continue.

For LAN or VPN use, place an HTTPS reverse proxy in front of the service and set `PATCHPLAN_ORIGIN` to the browser's exact HTTPS origin. Preserve the external Host header and keep the backend private. For Synology Container Manager, use the same Compose project settings and preserve its data volume. Use `PATCHPLAN_HOME_ALLOW_HTTP=true` only for an intentional plaintext console test on an isolated LAN. Agent-side HTTP test options are separate.

#### Home mode behind an HTTPS reverse proxy

| Use | Required settings |
| --- | --- |
| Open and sign in to the web console | Set `PATCHPLAN_ORIGIN` to the exact external HTTPS origin. Preserve the external `Host` header and keep the backend private. |
| Poll and report from an already installed agent | Configure the agent with the correct server origin and its own credential. Ordinary polling and reporting do not require `PATCHPLAN_AGENT_TRUSTED_PROXIES`. |
| Download agent files from Patchplan | Set `PATCHPLAN_AGENT_TRUSTED_PROXIES` and forward the HTTPS protocol and client address as described below. |

These rules are the same for Synology and other reverse proxies. Set `PATCHPLAN_AGENT_TRUSTED_PROXIES` to the IP of the immediate peer as seen by the Patchplan container. Depending on the Docker network, this can be the proxy container IP or a Docker bridge gateway. For multiple trusted peers, use a comma-separated list of individual IP addresses.

The proxy must set `X-Forwarded-Proto` to `https` and put the actual agent IP at the end of `X-Forwarded-For`. If a download is denied, check the container log for `Patchplan agent download denied`. The `proxyPeer` field identifies the direct peer and `clientIp` identifies the forwarded agent address when available.


## Workspace

| View | Use |
| --- | --- |
| Overview | Review OS distribution, patch offers and evidence from current scans. |
| Host inventory | Add and group hosts, review automatic rollout status and reported OS versions, and import or export CSV. |
| Agent status | Review contact and manage credentials per host and agent channel. |
| Patch management | Compare installed packages and repository versions, inspect update offers, and queue patches. |
| Scheduling | Manage one-time or recurring patch and restart jobs and review host results. |
| Administration | Document rollout checks, generate compliance reports and review change history. |

A host is **Verified** when its agents are reporting, patch inventory is complete and current, and no pending patch, restart or unresolved run requires attention. **Reboot required** appears under the hostname until a verified restart or a later inventory scan confirms a newer boot. Agent-reported OS versions fill the host card and inventory list when available. Use **Refresh** to retrieve the latest status.

CSV imports require `hostname,os,site,environment,group`. The sidebar's **Show sample data** opens demo inventory, patch offers and sample reports. Email delivery and changes to maintenance schedules require the live workspace.

## Agents

In **Host inventory**, add the host first. In **Agent status → Manage token**, select the host and channel. Use the bootstrap and command shown in the credential dialog to install over HTTPS. Patchplan prompts for the token or enrollment code. Enterprise installation also needs the matching device certificate. Set `PATCHPLAN_AGENT_ORIGIN` when the agent uses a separate HTTPS origin from the console.

For Home agent downloads, follow the [reverse proxy settings](#home-mode-behind-an-https-reverse-proxy) above. Register the host with its actual client IP or with a hostname or FQDN that resolves to that IP inside the Patchplan container. Get the Linux bootstrap command from the signed-in dialog. Its link lasts up to 15 minutes and is restricted to that bootstrap. If curl or wget reports HTTP 401, use **Refresh Linux command** in the signed-in console, then copy the entire command including the download ticket. Downloading the agent files still requires the agent credential and a matching source IP.

| Channel | Requirements and execution |
| --- | --- |
| Linux | systemd or Alpine OpenRC, `flock`, Python 3.8+ and APT, DNF, APK or Zypper on openSUSE Leap. Install as root. |
| Windows Update | Use elevated 64-bit Windows PowerShell 5.1. The task runs as SYSTEM and follows the host's update policy, including configured WSUS. |
| WinGet | Install as the intended WinGet user. The user task runs while that account is signed in. Machine-wide mode requires PowerShell 7 and Microsoft.WinGet.Client installed for all users. |

### Manual installation and maintenance

The complete agent directories are included in the repository. For Home-mode manual installs, run the applicable command from the agent directory on the target host:

```bash
cd agents/linux
sudo bash install.sh https://patchplan.example.com
```

```powershell
Set-Location agents\windows
.\Install-Runner.ps1 -Channel windows-update -Server https://patchplan.example.com
```

Use `-Channel winget` for WinGet with its own token. Use `--allow-http` on Linux or `-AllowHttp` on Windows for an intentional direct HTTP agent test. Agent downloads through Patchplan require HTTPS. If RemoteSigned blocks the browser-downloaded Windows bootstrap, verify its source and contents before using `Unblock-File -LiteralPath .\Get-PatchplanAgent.ps1`. When policy requires signatures, use packages signed by your organization.

To update an installed Windows agent with its existing registration, use the complete Windows directory and `.\Install-Runner.ps1 -Channel windows-update -Update`. Use the same channel and retain `-WinGetSystem` for SYSTEM WinGet. The default TLS policy negotiates with the server; use `-TlsPolicy SystemDefault` to change a stored explicit version to negotiation.

### Troubleshoot and recover

- Check **Last contact** in **Agent status**. On Linux, run `sudo journalctl -u patchplan-agent.service -n 40`. For Windows Update, inspect the task **Patchplan Agent - Windows Update** and `%ProgramFiles%\PatchplanAgent - Windows Update\runner.log`.
- For Home agent download errors, check the container log for `Patchplan agent download denied`. `proxyPeer` identifies the connecting proxy, and `clientIp` identifies the agent as seen through that proxy. Verify that both correspond to your configured proxy and host record.
- Maintenance uses the selected start window in the workspace time zone. After a server interruption, recurring jobs can start within the current open window. Expired windows never start maintenance. If a job's outcome is uncertain, go to **Scheduling → Run history → View host results**. Verify that the host is idle and that no maintenance restart is pending before using **Release after verification**.
- To remove an agent and its host, open the host card and choose **Delete host**. For a disconnected host stuck in removal, an administrator can use **Force removal**. Patchplan revokes its credentials, removes it from schedules and keeps run history. Remaining agent files or tasks may need local cleanup. Wait for any dispatched cleanup to finish before reinstalling.

Live overview, agent status, host status, patch inventory and scheduling refresh in the background every 30 seconds. Refresh pauses in a hidden tab or while editing, using a dialog or reading expanded run details.

### Alpine and openSUSE Leap

On Alpine, install the bootstrap prerequisites as root with `apk add bash python3 util-linux shadow musl-utils ca-certificates`. Use the Linux install command from **Agent status**. The installer enables the `patchplan-agent` OpenRC service in the default runlevel. Check it with `rc-service patchplan-agent status` and inspect `/var/log/patchplan-agent.log` for errors.

On openSUSE Leap, use the same Linux install command. The installer uses a systemd timer. Patchplan lists installable Zypper package updates for the current release and can apply selected packages or all available package updates. On Alpine it reads the APK package database and uses the configured APK repositories. Alpine and Leap package offers do not include security advisory classification. Tumbleweed and transactional openSUSE editions require a different update workflow.

## Vulnerabilities with Trivy

The Patchplan Docker image includes Trivy. Update installed Linux agents to 2.0.42 or later. Under **Vulnerabilities**, open a host and choose **Scan now** or open **Schedule scan**. The agent collects installed OS packages using its existing read-only inventory account. Trivy executes inside the Patchplan container as its unprivileged user. Earlier on-host reports remain visible and are labeled **Host scan** until replaced.

The scan input includes distribution, release, host and package architecture, installed versions with distribution revisions and epochs, and source package information from the dpkg, APK or RPM database where available. It is independent of the patch inventory display limit. The supported input families in this release are Debian, Ubuntu, Alpine, RHEL, Rocky Linux, AlmaLinux and openSUSE Leap. Actual vulnerability coverage depends on the OS release and Trivy's database. Oversized evidence and incomplete scanner results are flagged. The view retains the newest report per host, with up to 300 findings per package scope. Findings show Trivy severity separately from the vendor assessment and Ubuntu severity when available. Running kernels, other installed kernels and kernel build/support packages have separate scopes.

Allow the container outbound HTTPS access to Trivy's vulnerability database registries. Trivy downloads the database when needed during a scan and reuses the cache under `/data/trivy` on the persistent data volume. Both manual and scheduled scans use this cache. Database updates work with the running container image. Scan failures display a specific diagnostic when the scanner can identify the cause. Host evidence goes only to Patchplan. Previously installed host Trivy packages can be managed through the host's normal package process. Central scanning requires no host-side Trivy executable or installation flag.

The image includes Trivy's public CA bundle. If outbound HTTPS is intercepted by a TLS proxy, mount its public root CA certificate as a read-only PEM file and set `PATCHPLAN_TRIVY_CA_FILE` to the path inside the container. Patchplan adds the extra CA to Trivy's public roots and keeps TLS validation enabled. For example, use this Compose override:

```yaml
services:
  workspace:
    environment:
      PATCHPLAN_TRIVY_CA_FILE: /run/patchplan-ca/proxy-ca.pem
    volumes:
      - ./proxy-ca.pem:/run/patchplan-ca/proxy-ca.pem:ro
```

## Agent runtime updates

**Agent status** shows the last reported runtime version for each channel. An administrator can select **Update agent** to queue the latest release. **Update all agents** queues every eligible registered channel in the workspace. The **Channel** filter limits the host list to registered channels and keeps both Windows channels visible on matching hosts. Set `PATCHPLAN_AGENT_AUTO_UPDATE=true` on the server to offer releases automatically, then recreate the container. Automatic updates are disabled by default.

The agent downloads runtime code from its configured HTTPS origin with its existing token and, in Enterprise, its existing device certificate. Updates wait until the channel can poll without a maintenance job or pending result. The next poll confirms the installed version. Runtime updates preserve registration, configuration, journals and the existing timer or scheduled task. Update offers only move to a newer version. Use the local installer for changes that affect the timer or scheduled task.

Interactive WinGet uses the GUI Windows Script Host with JScript to launch the agent without a console window. Run the local installer once when upgrading from a release before 2.0.32 so it can update the task action. The installer checks that local policy permits the launcher. WinGet package installers may display their own interface during installation.

Agents older than 2.0.29 need a one-time local update using the agent files from this release. On Linux, run `sudo bash install.sh --update` from the full Linux agent directory. On Windows, run `.\Install-Runner.ps1 -Channel windows-update -Update` or use `-Channel winget` and the same account and WinGet mode as the original installation. Windows agents with signed scripts or an execution policy requiring signatures use the local installer with organization-signed files. HTTP test deployments use local updates.

## Inventory and rescans

Open **Patch management → Hosts and installed packages** for installed versions, source comparisons and repository details. **View reported patches** opens the patch list filtered to the selected host and channel. Use the same list to select other hosts and queue a package.

**Reload reports** reads the latest saved data. Operators and administrators can choose **Request scan** on a live host with a previous scan. Reports older than 12 hours and reports superseded by a maintenance result on the same host and channel require a new scan before their offers can be queued from the patch list. The request persists until the registered channel submits a valid inventory. An offline host picks it up when it next polls. A request does not install packages or restart the host. Agents normally rescan after six hours and retry partial or failed update scans after one hour. If APT reports stale indexes, repository comparisons remain unverified until a successful refresh.

Demo scheduling shows sample runs, their saved targets and per-host results. Live schedules are managed in the live workspace.

## Reports and SMTP

Select **WinGet** as the report type for Windows application update offers, inventory coverage and WinGet job issues. Filter by site, environment and host group. Windows hosts without a current, complete WinGet scan appear with incomplete coverage.

Under **Administration → Reports**, choose the scope and history window. Download a PDF directly, or configure a shared SMTP sender for immediate and scheduled delivery.

```dotenv
PATCHPLAN_SMTP_HOST=smtp.example.com
PATCHPLAN_SMTP_PORT=587
PATCHPLAN_SMTP_MODE=starttls
PATCHPLAN_SMTP_FROM=patchplan@example.com
PATCHPLAN_SMTP_USER=patchplan@example.com
PATCHPLAN_SMTP_PASSWORD_FILE=/run/secrets/patchplan-smtp-password
```

Mount the password file read-only, or set `PATCHPLAN_SMTP_PASSWORD` in private deployment configuration. For an unauthenticated relay, leave both credential fields empty. Use `starttls` or `tls` for encrypted delivery. Enterprise requires encryption. Home also accepts an unauthenticated `plain` relay on an isolated network. Check **Delivery history** for acceptance, partial rejection, failure or an unconfirmed outcome.

## Vulnerability reports

In **Administration → Reports → New report**, select **Vulnerabilities (Linux)**. Filter by site, environment or host group. Download the PDF, send it through configured SMTP, or schedule delivery. Each PDF uses the latest stored Trivy scan per Linux host and includes scan coverage and severity-ranked findings with installed and fixed versions when available. Tables show up to 500 records and indicate truncation.

## Scheduled Trivy scans

In **Scheduling → New schedule**, choose **Trivy vulnerability scan** and select Linux hosts or a host group. Set the local start time, recurrence, start window and concurrency limit. The Linux agent supplies package evidence and Patchplan scans it centrally. Scheduling tracks each host through completion. Open **Vulnerabilities** for findings. Existing per-host scan intervals remain active independently.

## Controlled rollouts

In **Scheduling**, choose a fixed list or use current group membership for each recurring run. For a fixed patch rollout, select pilot hosts. Production hosts wait for successful pilot results and a later complete inventory on the same channel. A reported reboot requires newer boot evidence. Unverified rollouts expire at the end of the start window. Run history retains the executed target list.

**Install all updates on this host** lets operators select each registered update channel with a current complete inventory and reported offers. On Windows, review Windows Update and WinGet separately.

In **Patch management**, open a package to defer it for a group until a specified date. Active exceptions appear below the patch list and in scoped reports. Update the agents before using exceptions. Linux agents apply the package manager’s exclusions or temporary solver locks. Targeted Alpine jobs also hold other installed packages. Windows exceptions cover the package IDs or KBs selected by Patchplan. Review dependencies managed internally by third-party installers.

Patch and WinGet reports show first observation, age, security flags and resolution. History starts when a report is processed by this version. Partial or truncated inventories do not close open observations. Patch reports also identify open Linux offers older than 14 days when the latest usable finding in the current Trivy scan matches the package and installed version at critical severity.

## License

Patchplan source and documentation are available under the [MIT License](LICENSE). Third-party components retain their own licenses. The Docker image includes the [Apache 2.0 license](licenses/trivy/LICENSE) and [notice](licenses/trivy/NOTICE) for Trivy.
