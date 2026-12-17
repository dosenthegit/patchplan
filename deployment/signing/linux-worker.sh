#!/bin/sh
# One request per invocation. Reference JSON is independently supplied by the build authority.
set -eu
umask 077
: "${TRUST_POLICY:?single profile public policy}" "${KEY_URI:?release signing URI}"
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
api(){ node "$root/scripts/release-api.mjs" "$@"; }
cli(){ node "$root/scripts/sign-release.mjs" "$@"; }
evidence(){ node "$root/scripts/release-evidence.mjs" "$@"; }
api export "$1" > "$tmp/export"
evidence review "$tmp/export" "$2"
node -e 'const p=JSON.parse(require("fs").readFileSync(process.argv[1]));if(!["linux-amd64","linux-arm64"].includes(p.target)||p.request.id!==process.argv[2]||p.profile!==process.env.SIGNING_PROFILE)process.exit(1)' "$tmp/export" "$1"
cli extract "$tmp/export" "$tmp/files"
cli prepare "$tmp/export" "$tmp/files" "$tmp/manifest" > "$tmp/draft"
"$root/deployment/signing/sign-hsm.sh" "$tmp/manifest" "$tmp/sig"
cli attach "$tmp/draft" "$tmp/sig" "$TRUST_POLICY" > "$tmp/packet"
if [ -n "${BUILD_ATTESTER:-}" ]; then
  evidence challenge "$tmp/export" "$2" "$tmp/packet" > "$tmp/challenge"
  # The external authority must independently validate the request and signed packet.
  "$BUILD_ATTESTER" "$tmp/challenge" "$tmp/packet" "$tmp/attestation"
  evidence assemble "$tmp/export" "$2" "$tmp/packet" "$tmp/attestation" > "$tmp/envelope"
else
  node -e 'console.log(JSON.stringify({requestId:process.argv[1],packet:JSON.parse(require("fs").readFileSync(process.argv[2]))}))' "$1" "$tmp/packet" > "$tmp/envelope"
fi
api import "$tmp/envelope"
