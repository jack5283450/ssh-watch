#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "Run: sudo ./uninstall.sh" >&2
    exit 1
fi

systemctl disable --now ssh-watch.timer 2>/dev/null || true
systemctl stop ssh-watch.service 2>/dev/null || true
rm -f /etc/systemd/system/ssh-watch.service /etc/systemd/system/ssh-watch.timer
rm -f /usr/local/bin/ssh-watch /usr/share/applications/ssh-watch.desktop
rm -rf /usr/local/lib/ssh-watch
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
    USER_HOME=$(getent passwd "$SUDO_USER" | cut -d: -f6)
    rm -f "$USER_HOME/.config/autostart/ssh-watch.desktop"
fi
systemctl daemon-reload

if [ "${1:-}" = "--purge" ]; then
    rm -rf /etc/ssh-watch /var/lib/ssh-watch
else
    echo "Configuration and reports were preserved."
fi
echo "SSH Watch removed."
