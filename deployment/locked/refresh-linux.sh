#!/usr/bin/env bash
# Install as root, outside the agent tree. Run only from a local maintenance timer.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
[[ "$EUID" == 0 && $# == 0 ]] || exit 2
dir=/etc/patchplan-agent
[[ -s $dir/runner.json && ! -e /var/lib/patchplan-agent/pending.json ]] || exit 1
stage=$(mktemp -d /root/.patchplan-release.XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT
/usr/local/lib/patchplan-trust/patchplan-tuf refresh "$dir/tuf.json" "$dir/approval.json" "$dir/route.json" "$stage/release"
if cmp -s "$dir/approval.json" /var/lib/patchplan-agent/installed-approval.json; then
    case "$(uname -m)" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; *) exit 2;; esac
    cmp -s "$stage/release/patchplan-agent-linux-$arch" /usr/local/lib/patchplan-agent-go/patchplan-agent && exit 0
fi
bash "$stage/release/install.sh" --update
if [[ -f /etc/patchplan-guard/linux.json ]]; then
    /usr/local/sbin/patchplan-configure-guard --refresh --manifest "$stage/release/verified-manifest.json"
fi
install -m 0600 "$dir/approval.json" /var/lib/patchplan-agent/installed-approval.json
