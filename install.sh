#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "Run: sudo sh ./install.sh" >&2
    exit 1
fi

SOURCE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ -n "${SSH_WATCH_TARGET_USER:-}" ]; then
    TARGET_USER=$SSH_WATCH_TARGET_USER
elif [ -n "${SUDO_USER:-}" ]; then
    TARGET_USER=$SUDO_USER
elif [ -n "${PKEXEC_UID:-}" ]; then
    TARGET_USER=$(getent passwd "$PKEXEC_UID" | cut -d: -f1)
else
    TARGET_USER=$(id -un)
fi

if ! command -v python3 >/dev/null 2>&1 || ! python3 -c 'import tkinter' >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y python3 python3-tk
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y python3 python3-tkinter
    elif command -v yum >/dev/null 2>&1; then
        yum install -y python3 python3-tkinter
    elif command -v pacman >/dev/null 2>&1; then
        pacman -Sy --needed --noconfirm python tk
    elif command -v zypper >/dev/null 2>&1; then
        zypper --non-interactive install python3 python3-tk
    else
        echo "Install Python 3 and Tkinter with your distribution's package manager." >&2
        exit 1
    fi
fi

for command in python3 journalctl systemctl; do
    if ! command -v "$command" >/dev/null 2>&1; then
        echo "Missing required command: $command. SSH Watch requires systemd and journald." >&2
        exit 1
    fi
done
python3 -c 'import tkinter' >/dev/null 2>&1 || {
    echo "Tkinter is still unavailable after dependency installation." >&2
    exit 1
}

install -d -m 0755 /usr/local/lib/ssh-watch /etc/ssh-watch
install -m 0644 "$SOURCE_DIR/collector.py" /usr/local/lib/ssh-watch/collector.py
install -m 0644 "$SOURCE_DIR/gui.py" /usr/local/lib/ssh-watch/gui.py
if [ ! -e /etc/ssh-watch/config.json ]; then
    install -m 0644 "$SOURCE_DIR/config.example.json" /etc/ssh-watch/config.json
    USER_HOME=$(getent passwd "$TARGET_USER" | cut -d: -f6)
    FINGERPRINTS=""
    if [ -n "$USER_HOME" ] && [ -r "$USER_HOME/.ssh/authorized_keys" ] && command -v ssh-keygen >/dev/null 2>&1; then
        FINGERPRINTS=$(ssh-keygen -lf "$USER_HOME/.ssh/authorized_keys" 2>/dev/null | awk '{print $2}')
    fi
    TARGET_USER="$TARGET_USER" FINGERPRINTS="$FINGERPRINTS" python3 - <<'PY'
import json
import os

path = "/etc/ssh-watch/config.json"
with open(path, encoding="utf-8") as handle:
    config = json.load(handle)
config["approved_users"] = [os.environ["TARGET_USER"]]
config["approved_key_fingerprints"] = os.environ["FINGERPRINTS"].split()
with open(path, "w", encoding="utf-8") as handle:
    json.dump(config, handle, indent=2)
    handle.write("\n")
PY
    set -- $FINGERPRINTS
    echo "Trusted user: $TARGET_USER"
    echo "Trusted SSH keys: $#"
else
    echo "Preserving the existing SSH Watch configuration."
fi

if [ -d /etc/ssh/sshd_config.d ]; then
    printf 'LogLevel VERBOSE\n' > /etc/ssh/sshd_config.d/50-ssh-watch.conf
    SSHD=/usr/sbin/sshd
    if [ ! -x "$SSHD" ]; then
        SSHD=$(command -v sshd)
    fi
    if "$SSHD" -t; then
        systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
    else
        echo "SSH configuration validation failed. SSH was not reloaded." >&2
    fi
fi

cat > /usr/local/bin/ssh-watch <<'EOF'
#!/bin/sh
exec /usr/bin/python3 /usr/local/lib/ssh-watch/gui.py "$@"
EOF
chmod 0755 /usr/local/bin/ssh-watch

install -m 0644 "$SOURCE_DIR/systemd/ssh-watch.service" /etc/systemd/system/ssh-watch.service
install -m 0644 "$SOURCE_DIR/systemd/ssh-watch.timer" /etc/systemd/system/ssh-watch.timer
install -d -m 0755 /usr/share/applications
install -m 0644 "$SOURCE_DIR/desktop/ssh-watch.desktop" /usr/share/applications/ssh-watch.desktop

if [ "$TARGET_USER" != root ]; then
    USER_HOME=$(getent passwd "$TARGET_USER" | cut -d: -f6)
    USER_GROUP=$(id -gn "$TARGET_USER")
    install -d -m 0755 -o "$TARGET_USER" -g "$USER_GROUP" "$USER_HOME/.config/autostart"
    install -m 0644 -o "$TARGET_USER" -g "$USER_GROUP" \
        "$SOURCE_DIR/desktop/ssh-watch.desktop" "$USER_HOME/.config/autostart/ssh-watch.desktop"
fi

systemctl daemon-reload
systemctl enable --now ssh-watch.timer
systemctl start ssh-watch.service

echo "SSH Watch installed. Open it from the application menu."
