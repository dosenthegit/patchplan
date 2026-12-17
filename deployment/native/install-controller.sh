#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 ]]
cd "$(dirname "$0")"
install -d -m700 /etc/patchplan-agent
install -Dm755 patchplan-agent /usr/local/sbin/patchplan-agent
install -Dm755 configure-guard-linux.py /usr/local/sbin/patchplan-configure-guard
install -Dm755 uninstall-linux.py /usr/local/sbin/patchplan-uninstall
if command -v rc-service >/dev/null; then
  install -d /etc/periodic/15min
  printf '%s\n' '#!/bin/sh' 'exec /usr/local/sbin/patchplan-agent timer' >/etc/periodic/15min/patchplan
  chmod 755 /etc/periodic/15min/patchplan
  rc-update add crond default
  rc-service crond start
else
  cd /etc/systemd/system
  cat >patchplan-local.service <<'UNIT'
[Unit]
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
TimeoutStartSec=45min
ExecStart=/usr/local/sbin/patchplan-agent timer
UNIT
  cat >patchplan-local.timer <<'UNIT'
[Timer]
OnBootSec=2min
OnUnitInactiveSec=15min
RandomizedDelaySec=60
[Install]
WantedBy=timers.target
UNIT
  mkdir -p patchplan-agent-go.service.d
  cat >patchplan-agent-go.service.d/native.conf <<'UNIT'
[Unit]
Wants=patchplan-activate.service
After=patchplan-activate.service
UNIT
  cat >patchplan-activate.service <<'UNIT'
[Service]
Type=oneshot
TimeoutStartSec=15min
ExecStart=/usr/local/sbin/patchplan-agent startup
UNIT
  systemctl daemon-reload
  systemctl enable --now patchplan-local.timer
fi
