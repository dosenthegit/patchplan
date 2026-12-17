# Patchplan Enterprise

Self-hosted patch management for Linux and Windows with scheduled maintenance, central Linux vulnerability scans and PDF reports.

Get the [Compose and configuration files on GitHub](https://github.com/dosenthegit/patchplan).

Search installed Linux packages, Windows applications and KBs across hosts. Export a CycloneDX SBOM from **Package inventory** or schedule PDF reports under **Monitoring → Reports**.

[Official Trust](https://github.com/dosenthegit/patchplan/blob/main/docs/OFFICIAL-TRUST.md) is the default agent release provider; distribution requires independently verified release metadata. Optional Organization Trust supports external signing and two-person approval. External integrations are opt-in.

## Deploy

### Required time zone for new installations and upgrades

**Set `PATCHPLAN_TIMEZONE` before starting or recreating the container. Patchplan fails to start if the setting is missing or invalid.**

With Docker Compose, copy `.env.example` to a private `.env` next to `compose.yaml` for a new installation, or add the variable to your existing `.env` before upgrading. With Docker run or Synology Container Manager, set it in the container environment.

```dotenv
PATCHPLAN_TIMEZONE=Europe/Stockholm
```

Choose an IANA time zone such as `America/New_York` or `Etc/UTC` for your workspace. If you are upgrading from a version that used Stockholm time, set `Europe/Stockholm` to preserve the existing scheduling behavior. If you change the time zone, review and resave existing maintenance and report schedules.


| Mode | Console access | Agent authentication |
| --- | --- | --- |
| [Enterprise](https://github.com/dosenthegit/patchplan/blob/main/deployment/SECURITY.md) | Trusted HTTPS gateway with SSO and workspace roles | Device certificate, one-time enrollment code and per-channel token |

Enterprise requires an authenticated gateway. Keep the published backend port private. The Compose service runs as a non-root user with a read-only root filesystem and stores its data in the `workspace-data` volume mounted at `/data`.

### Deploy a published image

Set `PATCHPLAN_IMAGE` in `.env` to `d0sn/patchplan:latest` for Docker Hub or `ghcr.io/dosenthegit/patchplan:latest` for GitHub Container Registry. Authenticate to a private registry with a pull-only credential on the Docker host. Then run:

```bash
docker compose pull --policy always workspace &&
  docker compose up -d --no-build --pull never --wait workspace
```

For a local source build, leave `PATCHPLAN_IMAGE` empty and run `docker compose up -d --build --wait workspace`.

When updating, keep the same Compose project, private settings and data volume. Back up the volume before upgrading. Use `docker compose logs --tail=100 workspace` to check startup. A build tag or image digest can pin a deployment. Check database compatibility and use the matching backup before rolling back across schema changes.

## License

Copyright (C) 2026 Dick Stenqvist (dosenthegit) and Patchplan contributors. Patchplan source is licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0)](https://github.com/dosenthegit/patchplan/blob/main/LICENSE). This license applies to Patchplan itself; third-party components bundled in the container, including Trivy, retain their own licenses and notices. Trivy is under Apache License 2.0; see `licenses/trivy/` in the Patchplan repository.
