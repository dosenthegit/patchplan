#!/usr/bin/env bash
# Jenkins, Azure Pipelines, TeamCity, Tekton, Argo and Bitbucket can call
# this single unprivileged build entry point on a dedicated Linux worker.
set -euo pipefail
npm ci --ignore-scripts
node scripts/patchplan-release.mjs test
node scripts/patchplan-release.mjs build candidates
(cd candidates && sha256sum * > SHA256SUMS)
