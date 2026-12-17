#!/usr/bin/env bash
# Verify the exact image that will be published, without production credentials.
set -euo pipefail

image=${1:-patchplan:ci}
runner="patchplan-smoke-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-$$}"
phase='initialize smoke test'
cleanup() {
  local status=$?
  if (( status != 0 )); then
    printf 'Image verification failed during: %s (exit %s)\n' "$phase" "$status" >&2
    docker logs --tail 100 "$runner" >&2 || true
  fi
  docker rm -f "$runner" >/dev/null 2>&1 || true
}
trap cleanup EXIT
export PATCHPLAN_GATEWAY_SECRET="$(openssl rand -hex 32)"
[[ "$PATCHPLAN_GATEWAY_SECRET" =~ ^[a-f0-9]{64}$ ]]
if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
  printf '::add-mask::%s\n' "$PATCHPLAN_GATEWAY_SECRET"
fi

phase='start hardened Enterprise container'
echo "$phase"
docker run -d --name "$runner" --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges \
  --tmpfs /data:rw,nosuid,nodev,uid=1000,gid=1000,mode=0750 \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m \
  -e PATCHPLAN_TIMEZONE=Etc/UTC -e PATCHPLAN_SECURITY_MODE=enterprise \
  -e PATCHPLAN_ORIGIN=https://127.0.0.1:3000 -e PATCHPLAN_GATEWAY_SECRET "$image"

phase='wait for Enterprise health endpoint'
echo "$phase"
ready=false
for _ in {1..30}; do
  if [[ "$(docker inspect --format '{{.State.Running}}' "$runner")" != true ]]; then
    echo 'Container exited before becoming healthy.' >&2
    exit 1
  fi
  if docker exec "$runner" node -e "fetch('http://127.0.0.1:3000/healthz',{signal:AbortSignal.timeout(2000)}).then(r=>process.exit(r.status===204?0:1)).catch(()=>process.exit(1))"; then
    ready=true
    break
  fi
  sleep 2
done
[[ "$ready" == true ]]

phase='verify locked server policy and immutable files'
echo "$phase"
docker exec "$runner" node scripts/export-server-policy.mjs
docker exec "$runner" node -e "try {require('node:fs').writeFileSync('/app/server.mjs','blocked');process.exit(1)} catch(e) {if(!['EROFS','EACCES'].includes(e.code))throw e}"
# A writable deployment MUST be rejected by the actual startup boundary.
# Docker execution failures (e.g. 125/126/127) cannot count as a pass.
phase='negative test: reject writable container'
echo "$phase"
if output=$(docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
  -e PATCHPLAN_TIMEZONE=Etc/UTC "$image" node --input-type=module \
  -e "import {verifyContainer} from './server-lock.mjs'; verifyContainer()" 2>&1); then
  echo 'Unsafe writable deployment unexpectedly accepted.' >&2
  exit 1
else
  status=$?
fi
if [[ "$status" != 1 || "$output" != *'Container root and executable trees must be read-only.'* ]]; then
  printf 'Unexpected result from negative security test (exit %s):\n%s\n' "$status" "$output" >&2
  exit 1
fi
echo 'PASS: writable container was rejected as required.'

phase='verify Trivy, agent binaries and unsigned candidate integrity'
echo "$phase"
docker exec "$runner" /usr/local/bin/trivy --version
docker exec -i "$runner" node --input-type=module < scripts/ci-image-artifacts.mjs
docker exec "$runner" sh -c 'test -s "$SSL_CERT_FILE"'
docker exec "$runner" sh -c 'test -s /app/LICENSE && test -s /app/licenses/trivy/LICENSE && test -s /app/licenses/trivy/NOTICE'

phase='Enterprise HTTP and database integration tests'
echo "$phase"
docker exec -i "$runner" node --input-type=module < scripts/container-smoke.mjs
echo 'PASS: all image verification stages completed.'
