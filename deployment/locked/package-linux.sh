#!/usr/bin/env bash
# Build data-only packages. Run on a protected packaging worker.
set -euo pipefail
umask 077
packet=$(realpath "$1")
out=$(realpath -m "$2")
read -r version arch < <(python3 - "$packet" <<'PY'
import json,re,sys
m=json.loads(json.load(open(sys.argv[1]))['manifest'])
if m['target'] not in ('linux-amd64','linux-arm64') or not re.fullmatch(r'[0-9]{1,6}(\.[0-9]{1,6}){2}',m['version']):raise SystemExit(1)
print(m['version'],m['target'][6:])
PY
)
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
install -Dm644 "$packet" root/usr/share/patchplan-agent/release.packet.json
gpg --batch --local-user "${GPG_SIGNING_KEY:?}" --armor --output root/usr/share/patchplan-agent/release.packet.json.asc --detach-sign "$packet"
gpg --batch --export "$GPG_SIGNING_KEY" >root/usr/share/patchplan-agent/release.gpg
test -s root/usr/share/patchplan-agent/release.gpg
gpgv --keyring "$PWD/root/usr/share/patchplan-agent/release.gpg" root/usr/share/patchplan-agent/release.packet.json.asc "$packet"
chmod 644 root/usr/share/patchplan-agent/*
install -m644 root/usr/share/patchplan-agent/release.packet.json.asc "$out/linux-$arch.packet.json.asc"
install -m644 "$packet" "$out/linux-$arch.packet.json"
mkdir -p root/DEBIAN
cat >root/DEBIAN/control <<CONTROL
Package: patchplan-agent-release
Version: $version
Architecture: $arch
Maintainer: Patchplan release engineering <release@example.invalid>
Description: Inert Patchplan release packet for independent local verification
CONTROL
chmod 755 root root/DEBIAN root/usr root/usr/share root/usr/share/patchplan-agent
base="$out/patchplan-agent-release-$version-$arch"
dpkg-deb --root-owner-group --build root "$base.deb"
if [[ ${DEB_ONLY:-false} != true ]]; then
cat >nfpm.yaml <<CONFIG
name: patchplan-agent-release
arch: $arch
platform: linux
version: $version
description: Patchplan release packet for independent local verification
maintainer: Patchplan release engineering <release@example.invalid>
contents:
  - src: root/usr/share/patchplan-agent/release.packet.json.asc
    dst: /usr/share/patchplan-agent/release.packet.json.asc
    file_info:
      mode: 0644
  - src: root/usr/share/patchplan-agent/release.gpg
    dst: /usr/share/patchplan-agent/release.gpg
    file_info:
      mode: 0644
  - src: root/usr/share/patchplan-agent/release.packet.json
    dst: /usr/share/patchplan-agent/release.packet.json
    file_info:
      mode: 0644
CONFIG
for fmt in apk rpm; do nfpm package -p "$fmt" -t "$base.$fmt"; done
fi
for file in "$base".{deb,apk,rpm}; do
  [[ -f $file ]] || continue
  gpg --batch --local-user "${GPG_SIGNING_KEY:?}" --armor --detach-sign "$file"
  gpg --verify "$file.asc" "$file"
done
