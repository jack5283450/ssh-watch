#!/bin/sh
set -eu

WORK_DIR=$(mktemp -d)
trap 'rm -rf "$WORK_DIR"' EXIT HUP INT TERM
ARCHIVE_LINE=$(awk '/^__ARCHIVE_BELOW__$/ {print NR + 1; exit}' "$0")
tail -n +"$ARCHIVE_LINE" "$0" | tar -xz -C "$WORK_DIR"

if [ "${SSH_WATCH_TEST_EXTRACT_ONLY:-0}" = "1" ]; then
    test -f "$WORK_DIR/install.sh"
    test -f "$WORK_DIR/collector.py"
    test -f "$WORK_DIR/gui.py"
    echo "ARCHIVE_OK"
    exit 0
fi

if [ "$(id -u)" -eq 0 ]; then
    sh "$WORK_DIR/install.sh"
elif [ -n "${DISPLAY:-}" ] && command -v pkexec >/dev/null 2>&1; then
    pkexec sh "$WORK_DIR/install.sh"
else
    sudo sh "$WORK_DIR/install.sh"
fi

if [ -n "${DISPLAY:-}" ] && command -v notify-send >/dev/null 2>&1; then
    notify-send "SSH Watch" "Installation completed. Open SSH Watch from the application menu."
fi
exit 0
__ARCHIVE_BELOW__
