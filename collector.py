#!/usr/bin/env python3
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections import Counter

CONFIG_PATH = os.environ.get("SSH_WATCH_CONFIG", "/etc/ssh-watch/config.json")
STATE_DIR = os.environ.get("SSH_WATCH_STATE_DIR", "/var/lib/ssh-watch")
STATE_PATH = os.path.join(STATE_DIR, "state.json")
REPORT_PATH = os.path.join(STATE_DIR, "report.json")
LOCK_PATH = os.path.join(STATE_DIR, "collector.lock")

DEFAULT_CONFIG = {
    "window_hours": 24,
    "approved_users": [],
    "approved_key_fingerprints": [],
    "allow_password_logins": False,
    "max_successful_events": 1000,
}

FAILED_RE = re.compile(
    r"^Failed\s+(\S+)\s+for\s+(?:invalid user\s+)?(.+?)\s+from\s+(\S+)\s+port\s+(\d+)"
)
ACCEPTED_RE = re.compile(
    r"^Accepted\s+(\S+)\s+for\s+(.+?)\s+from\s+(\S+)\s+port\s+(\d+)\s+ssh2"
    r"(?::\s+\S+\s+(SHA256:\S+))?"
)
INVALID_USER_RE = re.compile(r"^Invalid user\s+(.+?)\s+from\s+(\S+)(?:\s+port\s+\d+)?")


def run_command(command, timeout=10):
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        check=False,
    )


def load_config():
    config = DEFAULT_CONFIG.copy()
    with open(CONFIG_PATH, encoding="utf-8") as handle:
        supplied = json.load(handle)
    if not isinstance(supplied, dict):
        raise ValueError("The configuration must be a JSON object")
    config.update(supplied)
    config["window_hours"] = max(1, min(168, int(config["window_hours"])))
    config["max_successful_events"] = max(50, min(10000, int(config["max_successful_events"])))
    config["approved_users"] = [str(value) for value in config["approved_users"]]
    config["approved_key_fingerprints"] = [
        str(value) for value in config["approved_key_fingerprints"]
    ]
    return config


def empty_state():
    return {"version": 1, "cursor": None, "buckets": {}, "successes": []}


def load_state():
    try:
        with open(STATE_PATH, encoding="utf-8") as handle:
            state = json.load(handle)
        if state.get("version") != 1:
            return empty_state()
        if not isinstance(state.get("buckets"), dict):
            state["buckets"] = {}
        if not isinstance(state.get("successes"), list):
            state["successes"] = []
        return state
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return empty_state()


def atomic_write(path, value, mode):
    temporary = f"{path}.{os.getpid()}.tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, separators=(",", ":"))
        handle.write("\n")
    os.chmod(temporary, mode)
    os.replace(temporary, path)


def message_text(entry):
    message = entry.get("MESSAGE", "")
    if isinstance(message, list):
        message = bytes(message).decode("utf-8", errors="replace")
    return str(message)


def entry_time(entry):
    try:
        return int(entry.get("__REALTIME_TIMESTAMP")) / 1_000_000
    except (TypeError, ValueError):
        return time.time()


def bucket_for(state, timestamp):
    minute = int(timestamp // 60) * 60
    key = str(minute)
    bucket = state["buckets"].setdefault(
        key, {"failed": 0, "invalid_users": 0, "ips": {}, "users": {}}
    )
    return bucket


def increment(mapping, key):
    key = key[:253]
    mapping[key] = int(mapping.get(key, 0)) + 1


def update_state(state, config):
    command = ["journalctl", "-q", "-o", "json"]
    if state.get("cursor"):
        command.extend(["--after-cursor", state["cursor"]])
    else:
        command.extend(["--since", f"{config['window_hours']} hours ago"])
    command.extend(["SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session"])
    result = run_command(command, timeout=45)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "journalctl failed")

    for line in result.stdout.splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        cursor = entry.get("__CURSOR")
        if cursor:
            state["cursor"] = cursor
        message = message_text(entry)
        timestamp = entry_time(entry)

        failed = FAILED_RE.match(message)
        if failed:
            method, user, source, _port = failed.groups()
            bucket = bucket_for(state, timestamp)
            bucket["failed"] += 1
            increment(bucket["ips"], source)
            increment(bucket["users"], user)
            continue

        invalid = INVALID_USER_RE.match(message)
        if invalid:
            bucket = bucket_for(state, timestamp)
            bucket["invalid_users"] += 1
            continue

        accepted = ACCEPTED_RE.match(message)
        if accepted:
            method, user, source, _port, fingerprint = accepted.groups()
            state["successes"].append(
                {
                    "timestamp": int(timestamp),
                    "user": user[:128],
                    "source": source[:253],
                    "method": method[:64],
                    "key_fingerprint": fingerprint or "",
                }
            )


def prune_state(state, config):
    cutoff = time.time() - config["window_hours"] * 3600
    oldest_bucket = int(cutoff // 60) * 60 - 60
    state["buckets"] = {
        key: value
        for key, value in state["buckets"].items()
        if int(key) >= oldest_bucket
    }
    state["successes"] = [
        event for event in state["successes"] if event.get("timestamp", 0) >= cutoff
    ]
    state["successes"] = state["successes"][-config["max_successful_events"] :]


def classify_login(event, config):
    reasons = []
    unverified_reasons = []
    approved_users = set(config["approved_users"])
    approved_keys = set(config["approved_key_fingerprints"])
    method = event["method"]
    fingerprint = event.get("key_fingerprint", "")

    if approved_users and event["user"] not in approved_users:
        reasons.append("Unknown user")
    if method == "password" and not config["allow_password_logins"]:
        reasons.append("Password sign-in is not approved")
    if approved_keys:
        if method == "publickey":
            if not fingerprint:
                unverified_reasons.append("SSH key fingerprint is missing")
            elif fingerprint not in approved_keys:
                reasons.append("Unapproved SSH key")
        elif method != "password":
            reasons.append("Unverified authentication method")

    if reasons:
        return "suspicious", reasons
    if unverified_reasons:
        return "unverified", unverified_reasons
    if not approved_keys and method != "password":
        return "unverified", ["No approved SSH keys configured"]
    return "ok", []


def service_state(name):
    if not shutil.which("systemctl"):
        return "unavailable"
    result = run_command(["systemctl", "is-active", name], timeout=5)
    return result.stdout.strip() or "unknown"


def fail2ban_status():
    status = {"available": False, "state": service_state("fail2ban"), "banned_ips": []}
    executable = shutil.which("fail2ban-client")
    if not executable:
        return status
    result = run_command([executable, "status", "sshd"], timeout=8)
    status["available"] = result.returncode == 0
    if result.returncode != 0:
        return status
    for line in result.stdout.splitlines():
        if "Banned IP list:" in line:
            addresses = line.split(":", 1)[1].split()
            status["banned_ips"] = sorted(set(addresses))
    return status


def ssh_loglevel():
    executable = shutil.which("sshd") or "/usr/sbin/sshd"
    if not os.path.exists(executable):
        return "unavailable"
    result = run_command([executable, "-T"], timeout=10)
    if result.returncode != 0:
        return "unknown"
    for line in result.stdout.splitlines():
        if line.lower().startswith("loglevel "):
            return line.split(None, 1)[1]
    return "unknown"


def active_sessions():
    result = run_command(["who"], timeout=5)
    sessions = []
    if result.returncode != 0:
        return sessions
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        source_match = re.search(r"\(([^()]*)\)\s*$", line)
        sessions.append(
            {
                "user": parts[0],
                "terminal": parts[1],
                "started": " ".join(parts[2:4]),
                "source": source_match.group(1) if source_match else "local",
            }
        )
    return sessions


def build_report(state, config):
    now = time.time()
    cutoff = now - config["window_hours"] * 3600
    failed = 0
    invalid_users = 0
    attackers = Counter()
    attacked_users = Counter()
    for key, bucket in state["buckets"].items():
        if int(key) + 60 < cutoff:
            continue
        failed += int(bucket.get("failed", 0))
        invalid_users += int(bucket.get("invalid_users", 0))
        attackers.update(bucket.get("ips", {}))
        attacked_users.update(bucket.get("users", {}))

    successes = []
    for event in state["successes"]:
        classified = dict(event)
        classified["status"], classified["reasons"] = classify_login(event, config)
        successes.append(classified)
    successes.sort(key=lambda event: event["timestamp"], reverse=True)
    suspicious = [event for event in successes if event["status"] == "suspicious"]
    fail2ban = fail2ban_status()

    return {
        "generated_at": int(now),
        "window_hours": config["window_hours"],
        "failed_attempts": failed,
        "invalid_users": invalid_users,
        "unique_attackers": len(attackers),
        "successful_logins": len(successes),
        "suspicious_logins": len(suspicious),
        "unverified_logins": sum(event["status"] == "unverified" for event in successes),
        "setup_required": not config["approved_key_fingerprints"],
        "ssh_loglevel": ssh_loglevel(),
        "successes": successes[:200],
        "top_attackers": [
            {"source": source, "attempts": attempts}
            for source, attempts in attackers.most_common(10)
        ],
        "top_users": [
            {"user": user, "attempts": attempts}
            for user, attempts in attacked_users.most_common(10)
        ],
        "fail2ban": fail2ban,
        "xrdp_state": service_state("xrdp"),
        "active_sessions": active_sessions(),
        "errors": [],
    }


def collect():
    os.makedirs(STATE_DIR, mode=0o755, exist_ok=True)
    with open(LOCK_PATH, "w", encoding="utf-8") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        config = load_config()
        state = load_state()
        update_state(state, config)
        prune_state(state, config)
        atomic_write(STATE_PATH, state, 0o640)
        report = build_report(state, config)
        atomic_write(REPORT_PATH, report, 0o644)
    return 0


def main():
    try:
        return collect()
    except Exception as error:
        os.makedirs(STATE_DIR, mode=0o755, exist_ok=True)
        report = {
            "generated_at": int(time.time()),
            "window_hours": 24,
            "errors": [str(error)],
            "successes": [],
            "active_sessions": [],
            "top_attackers": [],
            "top_users": [],
            "setup_required": True,
        }
        atomic_write(REPORT_PATH, report, 0o644)
        print(f"ssh-watch: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
