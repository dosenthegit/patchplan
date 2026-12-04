# Patchplan

Patchplan is a self-hosted patch management workspace for Linux and Windows. Run it as a Docker container to review host inventory, compare installed packages with available versions, schedule updates and reboots, and produce reports.

## Features

- Linux package updates for APT, DNF, APK and Zypper on supported distributions, including Alpine and openSUSE Leap.
- Windows Update and WinGet channels.
- Per-host agent status, package inventory, update history and reboot-required indicators.
- Immediate or scheduled patching for selected packages, hosts or groups, plus scheduled restarts.
- Central Trivy vulnerability scans of Linux package evidence. Trivy runs in the Patchplan container; hosts do not need Trivy installed.
- PDF reports, SMTP delivery, scheduled reports and change history.
- Enterprise mode with a trusted HTTPS gateway and device credentials, or Home mode with administrator sign-in for a private lab.

## Quick start

Use the Compose file from the [Patchplan repository](https://github.com/dosenthegit/patchplan). Set `PATCHPLAN_IMAGE` to the Docker Hub image you published, for example `your-namespace/patchplan:latest`, then configure a private `.env` file.

```dotenv
PATCHPLAN_IMAGE=your-namespace/patchplan:latest
PATCHPLAN_LISTEN_IP=127.0.0.1
PATCHPLAN_PORT=8087
PATCHPLAN_SECURITY_MODE=home
PATCHPLAN_ORIGIN=https://patchplan.example.com
PATCHPLAN_HOME_USERNAME=admin
PATCHPLAN_HOME_PASSWORD=use-a-unique-password-of-at-least-12-characters
```

Enterprise mode is the default. Choose `home` only for a trusted private network or lab, and set a unique password. For remote browser access, place an HTTPS reverse proxy in front of Patchplan, set `PATCHPLAN_ORIGIN` to the public HTTPS origin, preserve the external Host header and keep the container port private. The default port binding listens on `127.0.0.1` for local reverse-proxy access.

Start or update the service with:

```bash
docker compose pull --policy always workspace
docker compose up -d --no-build --pull never --wait workspace
```

Open `https://patchplan.example.com` through your configured proxy, or `http://localhost:8087` for a local-only setup. Sign in using the configured Home-mode account when Home mode is enabled.

The named `workspace-data` volume stores Patchplan's database, reports, agent state and Trivy cache. Keep this volume when upgrading and back it up before upgrades. To check startup:

```bash
docker compose logs --tail=100 workspace
```

## Connect hosts

Add a host in **Host inventory**, then open **Agent status → Manage token** and choose the required channel. Install the agent using the command shown in Patchplan. Each host and channel has its own credential. Enterprise enrollment also uses a device certificate. Agents contact the server over HTTPS and report package inventory and job results.

For Linux, the agent supports systemd and Alpine OpenRC. For Windows, install the Windows Update and WinGet channels separately. WinGet runs under the selected Windows user account. See the [agent installation guide](https://github.com/dosenthegit/patchplan#agents) for OS prerequisites and troubleshooting.

## Vulnerability scans

Patchplan collects installed Linux package evidence through its agent and scans it centrally with Trivy inside the container. No host-side Trivy installation is required. The container needs outbound HTTPS access to Trivy's vulnerability database registries. The database is refreshed when scans need it and cached in `workspace-data`, so the container image does not need rebuilding for database updates.

## Configuration and documentation

The [repository README](https://github.com/dosenthegit/patchplan) contains the complete configuration reference, security guidance, reverse-proxy setup, agent maintenance, SMTP reporting and troubleshooting instructions. Keep real passwords, certificates and deployment configuration out of Git.

Patchplan is open source under the [MIT License](https://github.com/dosenthegit/patchplan/blob/main/LICENSE). Third-party components retain their own licenses.
