#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
OUTPUT="$ROOT/dist/ssh-watch-installer.run"
mkdir -p "$ROOT/dist"
cat "$ROOT/installer/stub.sh" > "$OUTPUT"
tar -C "$ROOT" -czf - \
    collector.py gui.py config.example.json install.sh uninstall.sh README.md \
    systemd desktop >> "$OUTPUT"
chmod 0755 "$OUTPUT"
echo "$OUTPUT"
