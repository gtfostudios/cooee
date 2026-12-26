#!/bin/sh
set -e
if ! id -u cooee >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin cooee || true
fi
install -d -m 0750 -o root -g cooee /etc/cooee
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  systemctl try-restart cooee.service || true
fi
