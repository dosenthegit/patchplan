#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
for platform in "${@:-linux-amd64}"; do
  node scripts/release-api.mjs ensure "$platform"
done
