#!/usr/bin/env python3
import json
import os
import tkinter as tk
from datetime import datetime
from tkinter import ttk

REPORT_PATH = os.path.join(
    os.environ.get("SSH_WATCH_STATE_DIR", "/var/lib/ssh-watch"), "report.json"
)


class SSHWatchApp:
    def __init__(self, root):
        self.root = root
        self.root.title("SSH Watch")
        self.root.geometry("940x680")
        self.root.minsize(760, 520)
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.after_id = None

        outer = ttk.Frame(root, padding=12)
        outer.pack(fill=tk.BOTH, expand=True)

        self.status = tk.Label(
            outer,
            text="Waiting for collector data",
            font=("TkDefaultFont", 15, "bold"),
            fg="#9a6700",
            anchor="w",
        )
        self.status.pack(fill=tk.X)
        self.updated = ttk.Label(outer, text="No report loaded")
        self.updated.pack(fill=tk.X, pady=(3, 10))

        metrics = ttk.Frame(outer)
        metrics.pack(fill=tk.X)
        self.metric_values = {}
        definitions = [
            ("failed_attempts", "Failed SSH attempts"),
            ("unique_attackers", "Unique source IPs"),
            ("invalid_users", "Invalid-user probes"),
            ("successful_logins", "Successful sign-ins"),
            ("suspicious_logins", "Suspicious sign-ins"),
            ("banned_now", "Banned by Fail2ban"),
        ]
        for index, (key, title) in enumerate(definitions):
            frame = ttk.LabelFrame(metrics, text=title, padding=8)
            frame.grid(row=index // 3, column=index % 3, sticky="nsew", padx=4, pady=4)
            value = ttk.Label(frame, text="—", font=("TkDefaultFont", 18, "bold"))
            value.pack(anchor="center")
            self.metric_values[key] = value
        for column in range(3):
            metrics.columnconfigure(column, weight=1, uniform="metrics")

        self.notebook = ttk.Notebook(outer)
        self.notebook.pack(fill=tk.BOTH, expand=True, pady=(8, 6))
        self.signins = self.make_tree(
            "Successful SSH sign-ins",
            [
                ("time", "Time (UK)", 145),
                ("user", "User", 90),
                ("source", "Source IP", 130),
                ("method", "Method", 90),
                ("key", "SSH key fingerprint", 205),
                ("status", "Assessment", 210),
            ],
        )
        self.attackers = self.make_tree(
            "Failed attempts",
            [("source", "Source IP", 230), ("attempts", "Attempts", 100)],
        )
        self.sessions = self.make_tree(
            "Active sessions",
            [
                ("user", "User", 100),
                ("terminal", "Terminal", 100),
                ("started", "Started", 160),
                ("source", "Source", 200),
            ],
        )

        self.details = ttk.Label(outer, text="")
        self.details.pack(fill=tk.X)
        buttons = ttk.Frame(outer)
        buttons.pack(fill=tk.X, pady=(8, 0))
        ttk.Button(buttons, text="Refresh", command=self.refresh).pack(side=tk.LEFT)
        ttk.Button(buttons, text="Close", command=self.close).pack(side=tk.RIGHT)

        self.refresh()
        self.after_id = self.root.after(60_000, self.auto_refresh)

    def make_tree(self, title, columns):
        frame = ttk.Frame(self.notebook, padding=6)
        self.notebook.add(frame, text=title)
        tree = ttk.Treeview(frame, columns=[item[0] for item in columns], show="headings")
        scrollbar = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)
        for key, heading, width in columns:
            tree.heading(key, text=heading)
            tree.column(key, width=width, minwidth=60, stretch=True)
        tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        return tree

    @staticmethod
    def replace_rows(tree, rows):
        tree.delete(*tree.get_children())
        for row in rows:
            tree.insert("", tk.END, values=row)

    @staticmethod
    def format_time(timestamp):
        return datetime.fromtimestamp(timestamp).astimezone().strftime("%d/%m/%Y %H:%M")

    def set_status(self, text, color):
        self.status.configure(text=text, fg=color)

    def refresh(self):
        try:
            with open(REPORT_PATH, encoding="utf-8") as handle:
                report = json.load(handle)
        except FileNotFoundError:
            self.set_status("Waiting for the first collector run", "#9a6700")
            self.updated.configure(text=f"Expected report: {REPORT_PATH}")
            return
        except (OSError, json.JSONDecodeError) as error:
            self.set_status("Cannot read collector report", "#b42318")
            self.updated.configure(text=str(error))
            return

        suspicious = int(report.get("suspicious_logins", 0))
        unverified = int(report.get("unverified_logins", 0))
        errors = report.get("errors", [])
        loglevel = str(report.get("ssh_loglevel", "unknown"))
        if errors:
            self.set_status("Collector error", "#b42318")
        elif suspicious:
            self.set_status(f"Suspicious successful sign-ins: {suspicious}", "#b42318")
        elif report.get("setup_required"):
            self.set_status("Setup required: add approved SSH keys", "#9a6700")
        elif loglevel.upper() != "VERBOSE":
            self.set_status("SSH LogLevel VERBOSE is required", "#9a6700")
        elif unverified:
            self.set_status(f"Unverified sign-ins: {unverified}", "#9a6700")
        else:
            self.set_status("No suspicious successful sign-ins", "#16794a")

        banned = report.get("fail2ban", {}).get("banned_ips", [])
        values = {
            "failed_attempts": report.get("failed_attempts", 0),
            "unique_attackers": report.get("unique_attackers", 0),
            "invalid_users": report.get("invalid_users", 0),
            "successful_logins": report.get("successful_logins", 0),
            "suspicious_logins": suspicious,
            "banned_now": len(banned),
        }
        for key, value in values.items():
            self.metric_values[key].configure(text=str(value))

        generated = report.get("generated_at")
        updated = self.format_time(generated) if generated else "unknown"
        window = report.get("window_hours", 24)
        self.updated.configure(
            text=f"Last {window} hours · Updated {updated} · Failed attempts are not proof of compromise"
        )

        signin_rows = []
        for event in report.get("successes", []):
            reasons = "; ".join(event.get("reasons", []))
            assessment = event.get("status", "unknown").upper()
            if reasons:
                assessment += f": {reasons}"
            signin_rows.append(
                (
                    self.format_time(event["timestamp"]),
                    event.get("user", ""),
                    event.get("source", ""),
                    event.get("method", ""),
                    event.get("key_fingerprint", "") or "not logged",
                    assessment,
                )
            )
        self.replace_rows(self.signins, signin_rows)

        attacker_rows = [
            (event.get("source", ""), event.get("attempts", 0))
            for event in report.get("top_attackers", [])
        ]
        self.replace_rows(self.attackers, attacker_rows)

        session_rows = [
            (
                event.get("user", ""),
                event.get("terminal", ""),
                event.get("started", ""),
                event.get("source", ""),
            )
            for event in report.get("active_sessions", [])
        ]
        self.replace_rows(self.sessions, session_rows)

        fail2ban = report.get("fail2ban", {})
        self.details.configure(
            text=(
                f"SSH LogLevel: {loglevel} · Fail2ban: {fail2ban.get('state', 'unknown')}"
                f" · xrdp: {report.get('xrdp_state', 'unknown')}"
                + (f" · Error: {'; '.join(errors)}" if errors else "")
            )
        )

    def auto_refresh(self):
        self.refresh()
        self.after_id = self.root.after(60_000, self.auto_refresh)

    def close(self):
        if self.after_id is not None:
            self.root.after_cancel(self.after_id)
        self.root.destroy()


def main():
    root = tk.Tk()
    SSHWatchApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
