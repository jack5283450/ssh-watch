# SSH Watch

A lightweight desktop monitor for OpenSSH authentication events. It shows failed brute-force attempts for the last 24 hours and highlights successful sign-ins that do not match the approved users, authentication methods, or SSH keys.

## Features

- Failed SSH attempts, invalid-user probes, and unique source IPs.
- Successful sign-ins with source, method, and SSH key fingerprint.
- Red alerts for unknown users, unapproved keys, or unexpected password sign-ins.
- Current Fail2ban bans and active login sessions.
- Optional Fail2ban and xrdp status.
- No database, web server, or resident collector process.
- No third-party Python packages.

## Requirements

- A graphical Linux distribution with systemd and journald.
- OpenSSH server.
- Python 3 and Tkinter. The installer installs them automatically on supported distributions.
- Fail2ban and xrdp are optional.

## Easy installation on Ubuntu

Download `ssh-watch_1.0.0_all.deb` from the repository's **Releases** page. Double-click the file, click **Install**, and enter the administrator password.

Open **SSH Watch** from the application menu. It also starts automatically with the desktop session.

The installer detects the current desktop user and trusts all SSH keys already present in that user's `~/.ssh/authorized_keys`. Use automatic trust only when those keys are known. Existing SSH Watch configuration is preserved during upgrades.

## RUN installer for other distributions

Download `ssh-watch-installer.run` from **Releases**. Right-click the file, open **Properties → Permissions**, and enable **Allow executing file as program**. Then double-click the file.

A terminal alternative:

```sh
chmod +x ssh-watch-installer.run
./ssh-watch-installer.run
```

The RUN installer supports apt, dnf, yum, pacman, and zypper package managers. Both installers enable `LogLevel VERBOSE` when OpenSSH supports `/etc/ssh/sshd_config.d` drop-ins.

## Install from source

```sh
git clone REPOSITORY_URL
cd ssh-watch
sudo sh install.sh
```

## Configuration

The default configuration is created automatically at `/etc/ssh-watch/config.json`. Existing settings are preserved during upgrades.

To review the approved fingerprints on a server:

```sh
ssh-keygen -lf ~/.ssh/authorized_keys
```

Example configuration:

```json
{
  "window_hours": 24,
  "approved_users": ["alice"],
  "approved_key_fingerprints": ["SHA256:replace_with_the_full_fingerprint"],
  "allow_password_logins": false,
  "max_successful_events": 1000
}
```

An empty `approved_users` list disables user filtering. An empty `approved_key_fingerprints` list leaves the application in **Setup required** mode so that it cannot report an unverified server as safe.

Apply configuration changes immediately:

```sh
sudo systemctl start ssh-watch.service
```

## Data and operation

- Collector configuration: `/etc/ssh-watch/config.json`
- Collector state: `/var/lib/ssh-watch/state.json`
- GUI report: `/var/lib/ssh-watch/report.json`
- Collector schedule: once per minute through `ssh-watch.timer`
- GUI refresh: once per minute, only while the window is open

The collector processes only new journal entries after its first run. Failed attempts are aggregated into one-minute buckets. Successful sign-ins are retained individually for the configured time window.

Useful commands:

```sh
systemctl status ssh-watch.timer
systemctl status ssh-watch.service
journalctl -u ssh-watch.service
```

## Security meaning

A successful sign-in is not automatically an attack. SSH Watch classifies it using the approved users, methods, and key fingerprints. An unknown key fingerprint is a critical event and should be investigated immediately.

A green status means that no unapproved successful SSH authentication was found in the available journal. It does not prove that the operating system or applications are free from compromise. Standard SSH logs also do not record every command executed after login. Use a dedicated audit system when that level of auditing is required.

## Build the installers

```sh
sh build-installer.sh
sh build-deb.sh
```

The files are created at `dist/ssh-watch-installer.run` and `dist/ssh-watch_1.0.0_all.deb`. Building the DEB package requires `dpkg-deb`.

## Uninstall

```sh
sudo sh uninstall.sh
```

Configuration and collected reports are preserved. To remove them too:

```sh
sudo sh uninstall.sh --purge
```
