"""Local desktop diagnostics for the Cheat Engine MCP bridge."""
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import ttk

ROOT = Path(__file__).resolve().parent
LUA = "dofile([[" + str(ROOT / "MCP_Server" / "ce_mcp_bridge.lua") + "]])"


class BridgePanel:
    def __init__(self, window):
        self.window = window
        self.results = queue.Queue()
        window.title("Cheat Engine · MCP Bridge")
        window.geometry("880x660")
        window.minsize(720, 560)
        window.configure(bg="#101723")
        style = ttk.Style(window)
        style.theme_use("clam")
        style.configure("TButton", font=("Segoe UI", 10), padding=(14, 9))
        main = tk.Frame(window, bg="#101723", padx=28, pady=24)
        main.pack(fill="both", expand=True)
        tk.Label(main, text="CHEAT ENGINE  /  MCP", fg="#68d6c2", bg="#101723",
                 font=("Segoe UI", 10, "bold")).pack(anchor="w")
        tk.Label(main, text="Bridge control panel", fg="#edf2fa", bg="#101723",
                 font=("Segoe UI", 25, "bold")).pack(anchor="w", pady=(8, 4))
        tk.Label(main, text="Check your local or TCP connection and verify Python/Lua security policies.", fg="#a7b5ca",
                 bg="#101723", font=("Segoe UI", 11)).pack(anchor="w")
        self.status = tk.Label(main, text="Ready to check", fg="#f0c574", bg="#1c2839",
                               anchor="w", padx=16, pady=12, font=("Segoe UI", 12, "bold"))
        self.status.pack(fill="x", pady=(18, 8))

        transport = (os.environ.get("CE_MCP_TRANSPORT") or "pipe").strip().lower()
        profile = (os.environ.get("CE_MCP_PROFILE") or "analyze").strip().lower()
        groups = (os.environ.get("CE_MCP_TOOL_GROUPS") or "all").strip()
        self.meta = tk.Label(
            main,
            text=f"Transport: {transport}   ·   Profile: {profile}   ·   Tool groups: {groups}   ·   Policy sync: not checked",
            fg="#a7b5ca",
            bg="#151f2e",
            anchor="w",
            padx=14,
            pady=8,
            font=("Consolas", 9),
        )
        self.meta.pack(fill="x", pady=(0, 14))

        actions = tk.Frame(main, bg="#101723")
        actions.pack(fill="x")
        self.buttons = []
        for title, offline in [("Check connection", False), ("Check server only", True)]:
            button = ttk.Button(actions, text=title, command=lambda value=offline: self.check(value))
            button.pack(side="left", padx=(0, 10))
            self.buttons.append(button)
        ttk.Button(actions, text="Open project", command=lambda: os.startfile(ROOT)).pack(side="left")
        tk.Label(main, text="CONNECTION DETAILS", fg="#a7b5ca", bg="#101723",
                 font=("Segoe UI", 9, "bold")).pack(anchor="w", pady=(18, 8))
        self.output = tk.Text(main, bg="#0b111b", fg="#d4dfef", insertbackground="white",
                              relief="flat", padx=14, pady=12, wrap="word", font=("Consolas", 10), height=12)
        self.output.pack(fill="both", expand=True)
        self.show(
            "1. Start Cheat Engine.\n"
            "2. Load the bridge using the command below.\n"
            "3. Check the connection.\n\n"
            "Checks negotiate MCP and list tools. A live check also pings CE and compares security policies. "
            "They do not attach to or modify a process."
        )
        footer = tk.Frame(main, bg="#101723")
        footer.pack(fill="x", pady=(16, 0))
        ttk.Button(footer, text="Copy Lua reload command", command=self.copy_lua).pack(side="left")
        ttk.Button(footer, text="Copy report", command=self.copy_report).pack(side="left", padx=10)
        self.window.after(100, self.poll)

    def show(self, text):
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.insert("1.0", text)
        self.output.configure(state="disabled")

    def copy_lua(self):
        self.window.clipboard_clear()
        self.window.clipboard_append(LUA)
        self.status.configure(text="Copied · paste into Cheat Engine's Lua script window", fg="#68d6c2")

    def copy_report(self):
        self.window.clipboard_clear()
        self.window.clipboard_append(self.output.get("1.0", "end-1c"))

    def check(self, offline):
        for button in self.buttons:
            button.configure(state="disabled")
        self.status.configure(text="Checking server…" if offline else "Checking connection…", fg="#f0c574")
        self.show("Starting a fresh MCP session. This can take up to 35 seconds.")

        def worker():
            try:
                command = [sys.executable, str(ROOT / "check-connection.py")]
                if offline:
                    command.append("--offline")
                kwargs = dict(
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=35,
                )
                if hasattr(subprocess, "CREATE_NO_WINDOW"):
                    kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
                result = subprocess.run(command, **kwargs)
                self.results.put((result.returncode == 0, result.stdout, result.stderr))
            except Exception as exc:
                self.results.put((False, str(exc), ""))

        threading.Thread(target=worker, daemon=True).start()

    def poll(self):
        try:
            ok, report, errors = self.results.get_nowait()
            title = "Connection needs attention"
            fg = "#f0c574"
            data = None
            try:
                data = json.loads(report)
            except ValueError:
                data = None

            if isinstance(data, dict):
                transport = data.get("transport", "pipe")
                if transport == "tcp" and data.get("tcp_target"):
                    transport = f"tcp ({data['tcp_target']})"
                profile = data.get("profile", "analyze")
                groups = data.get("tool_groups", "all")
                if "security_policy_match" in data:
                    if data["security_policy_match"]:
                        policy_status = "matched"
                    else:
                        diff_keys = ", ".join(sorted(data.get("security_policy_diffs", {}).keys()))
                        policy_status = f"MISMATCH ({diff_keys})"
                else:
                    policy_status = "not checked"
                self.meta.configure(
                    text=f"Transport: {transport}   ·   Profile: {profile}   ·   Tool groups: {groups}   ·   Policy sync: {policy_status}",
                    fg="#f0c574" if policy_status.startswith("MISMATCH") else "#a7b5ca",
                )

                if ok:
                    if data.get("bridge") == "connected":
                        if data.get("security_policy_match") is False:
                            title = "Connected to Cheat Engine · security policy mismatch"
                            fg = "#f0c574"
                        else:
                            title = "Connected to Cheat Engine"
                            fg = "#68d6c2"
                    else:
                        title = "MCP server ready · Cheat Engine not checked"
                        fg = "#68d6c2"
            elif ok:
                title = "Check complete"
                fg = "#68d6c2"

            self.status.configure(text=title, fg=fg)
            details = report.strip()
            if errors and errors.strip():
                details += "\n\nDiagnostic log (stderr):\n" + errors.strip()
            self.show(details)
            for button in self.buttons:
                button.configure(state="normal")
        except queue.Empty:
            pass
        self.window.after(100, self.poll)


if __name__ == "__main__":
    root = tk.Tk()
    BridgePanel(root)
    root.mainloop()
