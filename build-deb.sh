#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BUILD=$(mktemp -d)
trap 'rm -rf "$BUILD"' EXIT HUP INT TERM
OUTPUT="$ROOT/dist/ssh-watch_1.0.0_all.deb"

install -d -m 0755 \
    "$BUILD/DEBIAN" \
    "$BUILD/etc/ssh-watch" \
    "$BUILD/etc/systemd/system" \
    "$BUILD/etc/xdg/autostart" \
    "$BUILD/usr/local/bin" \
    "$BUILD/usr/local/lib/ssh-watch" \
    "$BUILD/usr/share/applications" \
    "$BUILD/usr/share/doc/ssh-watch" \
    "$BUILD/usr/share/ssh-watch"

install -m 0644 "$ROOT/packaging/deb/control" "$BUILD/DEBIAN/control"
install -m 0755 "$ROOT/packaging/deb/postinst" "$BUILD/DEBIAN/postinst"
install -m 0755 "$ROOT/packaging/deb/prerm" "$BUILD/DEBIAN/prerm"
install -m 0755 "$ROOT/packaging/deb/postrm" "$BUILD/DEBIAN/postrm"
install -m 0644 "$ROOT/collector.py" "$BUILD/usr/local/lib/ssh-watch/collector.py"
install -m 0644 "$ROOT/gui.py" "$BUILD/usr/local/lib/ssh-watch/gui.py"
install -m 0644 "$ROOT/config.example.json" "$BUILD/usr/share/ssh-watch/config.example.json"
install -m 0644 "$ROOT/systemd/ssh-watch.service" "$BUILD/etc/systemd/system/ssh-watch.service"
install -m 0644 "$ROOT/systemd/ssh-watch.timer" "$BUILD/etc/systemd/system/ssh-watch.timer"
install -m 0644 "$ROOT/desktop/ssh-watch.desktop" "$BUILD/usr/share/applications/ssh-watch.desktop"
install -m 0644 "$ROOT/desktop/ssh-watch.desktop" "$BUILD/etc/xdg/autostart/ssh-watch.desktop"
install -m 0644 "$ROOT/README.md" "$BUILD/usr/share/doc/ssh-watch/README.md"

cat > "$BUILD/usr/local/bin/ssh-watch" <<'EOF'
#!/bin/sh
exec /usr/bin/python3 /usr/local/lib/ssh-watch/gui.py "$@"
EOF
chmod 0755 "$BUILD/usr/local/bin/ssh-watch"

chmod 0755 "$BUILD"
mkdir -p "$ROOT/dist"
dpkg-deb --root-owner-group --build "$BUILD" "$OUTPUT"
echo "$OUTPUT"
