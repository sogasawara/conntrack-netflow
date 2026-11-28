#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  if systemctl is-active --quiet conntrack-dashboard.service; then
    systemctl restart conntrack-dashboard.service >/dev/null 2>&1 || true
  fi
fi
