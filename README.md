# Patchplan

Self-hosted patch management for Linux and Windows. Inventory hosts, plan updates and restarts, track results, and generate PDF reports from a single Docker service.

![Patchplan overview with demo data](docs/images/patchplan-overview.png)

## What you can do

- Compare installed packages with repository versions and queue a single patch or all available updates for a host. Windows Update and WinGet are separate channels.
- Filter patches, hosts, schedules, and reports by Linux distribution or Windows edition where applicable.
- Schedule updates, restarts, and Linux vulnerability scans with a start window and concurrency limit.
- Use **Rollout Status** to review agent contact, inventory gaps, pending patches, restart requirements, and verification evidence.
- Download patch, WinGet, and Linux vulnerability reports as PDFs or deliver them through SMTP.

![Reported Linux and Windows patches in demo mode](docs/images/patchplan-patch-management.png)

## Quick start

Use Docker Compose v2 with [compose.yaml](compose.yaml). Copy [.env.example](.env.example) to a private `.env` next to it.

**Required on new installs and upgrades:** Set `PATCHPLAN_TIMEZONE` to an IANA time zone before starting the container. Use `Europe/Stockholm` to preserve schedules from versions that used Stockholm time. If you change zones, review and resave existing maintenance and report schedules.

| Mode | Console access | Agent authentication |
| --- | --- | --- |
| [Enterprise](deployment/SECURITY.md) (default) | Trusted HTTPS gateway with SSO and roles | Device certificate, one-time enrollment code, and per-channel token |
| Home | Local administrator sign-in | Per-host, per-channel token |

### Home mode on the Docker host

```dotenv
PATCHPLAN_IMAGE=d0sn/patchplan:latest
PATCHPLAN_TIMEZONE=Europe/Stockholm
PATCHPLAN_SECURITY_MODE=home
PATCHPLAN_HOME_USERNAME=admin
PATCHPLAN_HOME_PASSWORD='<replace with a unique password of at least 12 characters>'
PATCHPLAN_LISTEN_IP=127.0.0.1
PATCHPLAN_PORT=8087
PATCHPLAN_ORIGIN=http://localhost:8087
```

```bash
docker compose pull --policy always workspace &&
  docker compose up -d --no-build --pull never --wait workspace
```

Open `http://localhost:8087` on the Docker host. For GHCR, set `PATCHPLAN_IMAGE=ghcr.io/dosenthegit/patchplan:latest`. To build locally, leave `PATCHPLAN_IMAGE` empty and run `docker compose up -d --build --wait workspace`.

The Compose service mounts the persistent `workspace-data` volume at `/data`. If you deploy manually, mount persistent storage at the same path and pass `PATCHPLAN_TIMEZONE` in the container environment. Back up the data before upgrading and reuse the same volume. Check startup with `docker compose logs --tail=100 workspace`.

### Home mode behind an HTTPS reverse proxy

Set `PATCHPLAN_ORIGIN` to the exact HTTPS address users open. Preserve the external `Host` header and keep the backend private.

**Agent downloads from Patchplan** also require `PATCHPLAN_AGENT_TRUSTED_PROXIES`. List the immediate proxy IPs as seen by the container, separated by commas. The proxy must set `X-Forwarded-Proto: https` and forward the actual agent IP as the last entry in `X-Forwarded-For`. Register the host by that IP or by a name that resolves to it inside the container. These requirements apply to Synology and other proxies.

Web sign-in and ordinary polling and reporting by installed agents do not require the trusted proxy list. For a denied download, check the container log for `proxyPeer` and `clientIp`.

## Connect agents

1. Add the host in **Host inventory**.
2. Open **Agent status → Manage token**, select the channel, and follow the HTTPS installation instructions. Enterprise enrollment also requires the matching device certificate.
3. Check **Last contact** in **Agent status** and the first scan in **Patch management**.

| Channel | Requirements |
| --- | --- |
| Linux | Root for installation, Python 3.8+, `flock`, and systemd or Alpine OpenRC. Supports APT, DNF, APK, and Zypper on openSUSE Leap. |
| Windows Update | Elevated 64-bit Windows PowerShell 5.1. The task runs as SYSTEM and follows the host update policy, including configured WSUS. |
| WinGet | Install as the intended WinGet user. Machine-wide mode requires PowerShell 7 and Microsoft.WinGet.Client installed for all users. |

On Alpine, install the bootstrap prerequisites with `apk add bash python3 util-linux shadow musl-utils ca-certificates`. For an expired Home Linux bootstrap link, use **Refresh Linux command** in the signed-in console. Set `PATCHPLAN_AGENT_ORIGIN` if the agents use a separate HTTPS origin.

Administrators can queue agent updates from **Agent status**. Set `PATCHPLAN_AGENT_AUTO_UPDATE=true` to offer runtime updates automatically over HTTPS. Use the local installer for changes that affect a timer or scheduled task.

## Scans and reports

- **Patch inventory:** Use **Request scan** on a host to refresh its inventory. A scan does not install updates. A report older than 12 hours or superseded by maintenance needs a fresh scan before its individual patch offers can be queued.
- **Linux vulnerabilities:** Trivy runs in the Patchplan container using package evidence from agents. It needs outbound HTTPS for its vulnerability database and caches it under `/data/trivy`. For a TLS inspection proxy, mount its public CA as a read-only PEM and set `PATCHPLAN_TRIVY_CA_FILE` to the container path.
- **Reports:** Choose **Patch compliance**, **WinGet**, or **Vulnerabilities (Linux)** and set the scope, including **Distribution**. Download a PDF or configure immediate and scheduled delivery with the `PATCHPLAN_SMTP_*` settings in [.env.example](.env.example).
- **Demo:** Use **Show sample data** to explore the workspace and download sample reports.

## License

Patchplan is available under the [MIT License](LICENSE). Third-party components retain their own licenses. The Docker image includes the Trivy [license](licenses/trivy/LICENSE) and [notice](licenses/trivy/NOTICE).
