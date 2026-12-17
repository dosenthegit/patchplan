#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
v=$(node -p "require('./package.json').agentVersion")
[[ "${RELEASE_TAG:?}" == "v$v" ]]
mkdir -p agents/go/build
mkdir signing-out
mkdir dist-native
mkdir dist-native/trust-tools
for file in install-controller.sh configure-guard-linux.py uninstall-linux.py patchplan-agent; do
  install -m755 "deployment/native/$file" "dist-native/trust-tools/$file"
done
(cd guard && go mod verify && go test ./...)
(cd tuf && go mod verify && go test ./...)
(cd agents/go && go mod verify && go test ./...)
python3 scripts/native-route.test.py
for arch in amd64 arm64; do
  target=linux-$arch
  (cd agents/go && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -buildvcs=false -trimpath -ldflags="-s -w -X main.version=$v" -o "build/patchplan-agent-$target" .)
  (cd guard && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -buildvcs=false -trimpath -o "../dist-native/trust-tools/patchplan-guard-$target" .)
  (cd tuf && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -buildvcs=false -trimpath -o "../dist-native/trust-tools/patchplan-tuf-$target" .)
  cli=scripts/sign-release.mjs
  d=signing-out/$target
  node "$cli" export "$target" "${RELEASE_PROFILE:?}" > "$d.json"
  node "$cli" extract "$d.json" "$d"
  node "$cli" prepare "$d.json" "$d" "$d.manifest" > "$d.draft"
    patchplan-sign "$d.manifest" "$d.sig"
  node "$cli" attach "$d.draft" "$d.sig" "${RELEASE_POLICY:?}" > "$d.packet.json"
  bash deployment/locked/package-linux.sh "$d.packet.json" dist-native
done

for file in dist-native/trust-tools/*; do
  gpg --batch --local-user "${GPG_SIGNING_KEY:?}" --armor --detach-sign "$file"
  gpg --verify "$file.asc" "$file"
done
