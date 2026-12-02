#!/usr/bin/env python3
"""
Portal System - AV Toolkit - find, configure and debug Crestron (and Q-SYS) devices.

    python crestron_toolkit.py                 # GUI
    python crestron_toolkit.py discover        # CLI discovery
    python crestron_toolkit.py --help          # all CLI commands

Optional extras (recommended):  pip install paramiko keyring psutil
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path

import crestron_core as core
from crestron_core import Device

# ==========================================================================
# CLI
# ==========================================================================


def _cli_creds(args) -> tuple[core.Settings, core.CredentialStore]:
    settings = core.Settings()
    creds = core.CredentialStore(settings)
    user = args.user or settings.data.get("default_username", "admin")
    pw = os.environ.get("AVTK_PASSWORD")
    if pw is None:
        _, stored = creds.get(None)
        pw = stored
    if not pw and not args.no_password:
        pw = getpass.getpass(f"Password for {user} (blank if auth is off): ")
    creds.set(user, pw, None, remember=False)
    if args.protocol:
        settings.data["preferred_protocol"] = args.protocol
    return settings, creds


def cli_discover(args) -> int:
    targets = core.expand_targets(args.sweep) if args.sweep else []
    seen: list[Device] = []

    def show(d: Device):
        seen.append(d)

    if not args.json:
        print(f"{'VENDOR':<13} {'TYPE':<16} {'FOUND BY':<22} {'IP':<16} {'HOSTNAME':<24} {'MODEL':<20} MAC")
    stop = threading.Event()
    threads = []
    if args.qsys:
        t = threading.Thread(target=core.discover_qsys, kwargs={"timeout": args.timeout + 2, "on_device": show,
                                                                "stop_event": stop}, daemon=True)
        t.start()
        threads.append(t)
    srcs = [k for k, on in (("onvif", args.onvif or args.cameras), ("mdns", args.bonjour or args.cameras),
                            ("ssdp", args.upnp or args.cameras), ("mac", args.mac or args.cameras)) if on]
    if srcs:
        import ipdiscovery
        t = threading.Thread(target=ipdiscovery.discover, daemon=True, kwargs={
            "sources": srcs, "timeout": args.timeout + 1, "on_device": show, "stop": stop,
            "targets": targets, "show_all": args.show_all})
        t.start()
        threads.append(t)
    if not args.no_crestron:
        core.discover_crestron(timeout=args.timeout, unicast_targets=targets, on_device=show)
    for t in threads:
        t.join()
    import ipdiscovery
    seen = ipdiscovery.merge_devices(seen)
    seen.sort(key=lambda d: (d.vendor, tuple(int(x) for x in d.ip.split(".")) if d.ip.count(".") == 3 else ()))
    if not args.json and not args.quiet:
        for d in seen:
            print(f"{d.vendor:<13} {d.category:<16} {d.found_by:<22} {d.ip:<16} {d.hostname[:24]:<24} "
                  f"{d.model[:20]:<20} {d.mac}")
    rules = core.Settings().data.get("firmware_rules", {})
    for d in seen:
        d.firmware_flag = core.check_firmware(d, rules)
    if args.json:
        print(json.dumps([d.to_row() for d in seen], indent=2))
    if args.csv:
        core.export_devices_csv(seen, args.csv)
        print(f"Saved {len(seen)} devices to {args.csv}", file=sys.stderr)
    if not args.json:
        print(f"\n{len(seen)} device(s) found.", file=sys.stderr)
    return 0


def cli_cmd(args) -> int:
    settings, creds = _cli_creds(args)
    profile = core.load_profile()
    log = core.ChangeLog()
    rc = 0
    for ip in core.expand_targets(args.targets):
        dev = Device(ip=ip)
        try:
            res = core.run_commands(dev, args.commands, creds, settings, profile, log, "cli",
                                    stop_on_error=not args.keep_going)
            for r in res:
                print(f"[{ip}] {r.command}  {'OK' if r.ok else 'FAILED'}\n{r.output}\n")
                rc |= 0 if r.ok else 1
        except core.ConsoleError as e:
            print(f"[{ip}] ERROR: {e}", file=sys.stderr)
            rc = 2
    return rc


def cli_info(args) -> int:
    settings, creds = _cli_creds(args)
    profile = core.load_profile()
    results = {}
    ips = core.expand_targets(args.targets)
    known = core.identify(ips)
    for ip in ips:
        dev = known.get(ip) or Device(ip=ip)
        try:
            results[dev] = core.collect_info(dev, creds, settings, profile)
        except core.ConsoleError as e:
            print(f"[{ip}] ERROR: {e}", file=sys.stderr)
    if args.out:
        core.write_info_report(results, args.out)
        print(f"Report written to {args.out}")
    else:
        for dev, res in results.items():
            print("=" * 70 + f"\n{dev.ip}\n" + "=" * 70)
            for label, r in res.items():
                print(f"--- {label} ({r.command})\n{r.output}\n")
    return 0


def cli_bulk(args) -> int:
    settings, creds = _cli_creds(args)
    profile = core.load_profile()
    log = core.ChangeLog()
    if args.template:
        commands = json.loads(Path(args.template).read_text())["commands"]
    else:
        commands = args.cmd or []
    if not commands:
        print("No commands given (use --template FILE or --cmd ...)", file=sys.stderr)
        return 2
    ips = core.expand_targets(args.targets)
    known = core.identify(ips)
    devs = [known.get(ip) or Device(ip=ip) for ip in ips]
    print(f"Identified {len(known)}/{len(ips)} via discovery.")
    print(f"Running {len(commands)} command(s) on {len(devs)} device(s)...")

    def done(dev, res, status):
        print(f"{dev.ip:<16} {status}")
        if res and args.verbose:
            for r in res:
                print(f"    {r.command}: {r.output.strip()[:200]}")

    core.bulk_run(devs, commands, creds, settings, profile, log, on_result=done,
                  stop_on_error=not args.keep_going)
    return 0


def build_cli() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="crestron_toolkit", description=core.APP_NAME)
    sub = p.add_subparsers(dest="cmd_name")

    sub.add_parser("gui", help="launch the GUI (default)")

    d = sub.add_parser("discover", help="find devices")
    d.add_argument("-t", "--timeout", type=float, default=3.0)
    d.add_argument("-s", "--sweep", help="also unicast-probe e.g. 10.0.20.0/24,10.0.30.10-50")
    d.add_argument("--qsys", action="store_true", help="also find Q-SYS Cores")
    d.add_argument("--cameras", action="store_true", help="ONVIF + Bonjour + UPnP + MAC (Axis, Avigilon, Verkada, Gallagher...)")
    d.add_argument("--onvif", action="store_true", help="ONVIF WS-Discovery")
    d.add_argument("--bonjour", action="store_true", help="Axis Bonjour (mDNS)")
    d.add_argument("--upnp", action="store_true", help="UPnP/SSDP")
    d.add_argument("--mac", action="store_true", help="identify by MAC prefix (local subnet)")
    d.add_argument("--no-crestron", action="store_true", help="skip Crestron discovery")
    d.add_argument("--show-all", action="store_true", help="UPnP/MAC: include unknown brands")
    d.add_argument("--csv", help="save results to CSV")
    d.add_argument("--json", action="store_true")
    d.add_argument("-q", "--quiet", action="store_true")

    def conn_args(sp):
        sp.add_argument("targets", help="IP, range or CIDR (comma separated)")
        sp.add_argument("-u", "--user")
        sp.add_argument("--protocol", choices=["auto", "ssh", "ctp"])
        sp.add_argument("--no-password", action="store_true", help="don't prompt for a password")
        sp.add_argument("-k", "--keep-going", action="store_true", help="continue after a failed command")

    c = sub.add_parser("cmd", help="run console commands, e.g.  cmd 10.0.0.5 VER IPCONFIG")
    conn_args(c)
    c.add_argument("commands", nargs="+")

    i = sub.add_parser("info", help="collect device info report")
    conn_args(i)
    i.add_argument("-o", "--out", help="write report to this file")

    b = sub.add_parser("bulk", help="run a template / commands on many devices in parallel")
    conn_args(b)
    b.add_argument("--template", help="template JSON file")
    b.add_argument("--cmd", action="append", help="command (repeatable)")
    b.add_argument("-v", "--verbose", action="store_true")
    return p


# ==========================================================================
# GUI
# ==========================================================================


def run_gui() -> int:
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox, simpledialog, ttk
    except ImportError:
        print("Tkinter is not available. On Linux: sudo apt install python3-tk  "
              "(Windows/macOS python.org installers include it).", file=sys.stderr)
        return 1

    COLS = [("vendor", "Vendor", 80), ("category", "Type", 105), ("found_by", "Found by", 95),
            ("hostname", "Hostname", 170), ("ip", "IP Address", 115),
            ("mac", "MAC", 125), ("model", "Model", 100), ("firmware", "Firmware", 150),
            ("firmware_flag", "FW Check", 80), ("build_date", "Build Date", 95),
            ("serial", "TSID/Serial", 90), ("online", "Status", 65), ("last_seen", "Last Seen", 135),
            ("notes", "Notes", 200)]

    class Worker:
        """Run callables off the UI thread; deliver results via root.after polling."""

        def __init__(self, root):
            self.root = root
            self.q: queue.Queue = queue.Queue()
            root.after(60, self._poll)

        def run(self, fn, on_ok=None, on_err=None):
            def target():
                try:
                    res = fn()
                    self.q.put((on_ok, res))
                except Exception as e:  # noqa: BLE001
                    self.q.put((on_err, e))
            threading.Thread(target=target, daemon=True).start()

        def ui(self, fn, *a):
            """Schedule fn(*a) on the UI thread from any thread."""
            self.q.put((lambda _x: fn(*a), None))

        def _poll(self):
            try:
                while True:
                    cb, val = self.q.get_nowait()
                    if cb:
                        try:
                            cb(val)
                        except Exception as e:  # noqa: BLE001
                            print("UI callback error:", e, file=sys.stderr)
            except queue.Empty:
                pass
            self.root.after(60, self._poll)

    # ------------------------------------------------------------------
    class CredDialog(simpledialog.Dialog):
        def __init__(self, parent, title, user, persistent):
            self.user0, self.persistent = user, persistent
            self.result = None
            super().__init__(parent, title)

        def body(self, m):
            ttk.Label(m, text="Username").grid(row=0, column=0, sticky="w", padx=4, pady=4)
            ttk.Label(m, text="Password").grid(row=1, column=0, sticky="w", padx=4, pady=4)
            self.u = ttk.Entry(m, width=28)
            self.u.insert(0, self.user0)
            self.p = ttk.Entry(m, width=28, show="•")
            self.u.grid(row=0, column=1, padx=4)
            self.p.grid(row=1, column=1, padx=4)
            self.rem = tk.BooleanVar(value=self.persistent)
            cb = ttk.Checkbutton(m, text="Remember in OS keychain", variable=self.rem)
            cb.grid(row=2, column=1, sticky="w")
            if not self.persistent:
                cb.state(["disabled"])
                ttk.Label(m, text="(install 'keyring' to remember passwords)",
                          foreground="gray").grid(row=3, column=1, sticky="w")
            return self.p

        def apply(self):
            self.result = (self.u.get().strip(), self.p.get(), bool(self.rem.get()))

    # ------------------------------------------------------------------
    class App:
        def __init__(self, root: tk.Tk):
            self.root = root
            self.settings = core.Settings()
            self.creds = core.CredentialStore(self.settings)
            self.log = core.ChangeLog()
            self.profile = core.load_profile()
            self.devices: dict[str, Device] = {}
            self.worker = Worker(root)
            self.discovering = False
            self.stop_event = threading.Event()
            self.bulk_stop = threading.Event()
            self.sort_state = ("ip", False)
            self.device_windows: dict[str, DeviceWindow] = {}

            root.title(f"{core.APP_NAME} {core.APP_VERSION}")
            here = Path(__file__).resolve().parent
            try:
                if sys.platform.startswith("win") and (here / "app.ico").exists():
                    root.iconbitmap(default=str(here / "app.ico"))     # default= also covers child windows
                elif (here / "app.png").exists():
                    self._icon = tk.PhotoImage(file=str(here / "app.png"))
                    root.iconphoto(True, self._icon)
            except Exception:  # noqa: BLE001
                pass
            root.geometry("1400x780")
            root.minsize(1000, 560)
            style = ttk.Style(root)
            for th in ("vista", "aqua", "clam"):
                if th in style.theme_names():
                    style.theme_use(th)
                    break
            style.configure("Treeview", rowheight=22)
            style.configure("Danger.TButton", foreground="#b00020")

            self._build_menu()
            self._build_toolbar()
            self.nb = ttk.Notebook(root)
            self.nb.pack(fill="both", expand=True, padx=6, pady=(0, 4))
            self._build_devices_tab()
            self._build_bulk_tab()
            self._build_log_tab()
            self._build_settings_tab()
            self.status = tk.StringVar(value=core.environment_summary())
            sb = ttk.Frame(root, relief="sunken")
            sb.pack(fill="x", side="bottom")
            self.main_prog = ttk.Progressbar(sb, length=220, mode="indeterminate")
            self.main_prog_visible = False
            ttk.Label(sb, textvariable=self.status, anchor="w").pack(side="left", fill="x", expand=True, padx=4)
            self._sb = sb
            self.log.listeners.append(lambda e: self.worker.ui(self._log_add_row, e))
            self._schedule_auto_refresh()
            root.protocol("WM_DELETE_WINDOW", self._on_close)

        # ---------------- busy indicator ----------------
        def busy_start(self, text, total=0):
            self.status.set(text)
            if not self.main_prog_visible:
                self.main_prog.pack(side="right", padx=6, pady=2)
                self.main_prog_visible = True
            if total:
                self.main_prog.stop()
                self.main_prog.config(mode="determinate", maximum=total, value=0)
            else:
                self.main_prog.config(mode="indeterminate")
                self.main_prog.start(12)

        def busy_step(self, n=1, text=None):
            self.main_prog["value"] = float(self.main_prog["value"]) + n
            if text:
                self.status.set(text)

        def busy_end(self, text=None):
            self.main_prog.stop()
            if self.main_prog_visible:
                self.main_prog.pack_forget()
                self.main_prog_visible = False
            if text:
                self.status.set(text)

        # ---------------- menu / toolbar ----------------
        def _build_menu(self):
            m = tk.Menu(self.root)
            f = tk.Menu(m, tearoff=0)
            f.add_command(label="Open project…", command=self.open_project)
            f.add_command(label="Save project…", command=self.save_project)
            f.add_separator()
            f.add_command(label="Export devices to CSV…", command=self.export_csv)
            f.add_command(label="Export change log to CSV…", command=self.export_log)
            f.add_separator()
            f.add_command(label="Add device manually…", command=self.add_manual)
            f.add_command(label="Open config folder", command=lambda: self._open_path(core.config_dir()))
            f.add_separator()
            f.add_command(label="Exit", command=self._on_close)
            m.add_cascade(label="File", menu=f)
            d = tk.Menu(m, tearoff=0)
            d.add_command(label="Discover now", command=self.discover, accelerator="F5")
            d.add_command(label="Clear list", command=self.clear_devices)
            d.add_command(label="Mark all offline, then discover", command=self.refresh_status)
            m.add_cascade(label="Discovery", menu=d)
            t = tk.Menu(m, tearoff=0)
            t.add_command(label="Signal Debugger…", command=lambda: self.open_signal_debugger())
            m.add_cascade(label="Tools", menu=t)
            h = tk.Menu(m, tearoff=0)
            h.add_command(label="Check for updates…", command=self.check_updates)
            h.add_command(label="Install update from file…", command=self.update_from_file)
            h.add_separator()
            h.add_command(label="About", command=lambda: messagebox.showinfo(
                "About", f"{core.APP_NAME} {core.APP_VERSION}\n\n{core.environment_summary()}\n\n"
                         f"Installed in: {Path(__file__).resolve().parent}\nConfig: {core.config_dir()}"))
            m.add_cascade(label="Help", menu=h)
            self.root.config(menu=m)
            self.menubar = m
            self.root.bind("<F5>", lambda e: self.discover())
            # hidden developer menu: Ctrl+Shift+D toggles it (remembered in settings)
            for seq in ("<Control-Shift-D>", "<Control-Shift-d>"):
                self.root.bind_all(seq, lambda e: self.toggle_dev_mode())
            self.dev_menu_shown = False
            if self.settings.data.get("dev_mode"):
                self._show_dev_menu()

        # ---------------- updates ----------------
        def check_updates(self):
            import updater
            src = self.settings.data.get("update_source", "").strip()
            if not src:
                if messagebox.askyesno("Check for updates", "No update source is set.\n\nPick an update zip "
                                       "file instead?\n(You can set a folder or web address under Settings → "
                                       "Update source.)"):
                    self.update_from_file()
                return
            self.busy_start("Checking for updates…")

            def done(info):
                self.busy_end()
                if not info["newer"]:
                    messagebox.showinfo("Check for updates", f"You're up to date ({info['current']}).")
                    return
                notes = f"\n\n{info['notes']}" if info.get("notes") else ""
                if messagebox.askyesno("Update available", f"Version {info['latest']} is available "
                                       f"(you have {info['current']}).{notes}\n\nInstall it now?"):
                    self.busy_start(f"Downloading {info['latest']}…")
                    self.worker.run(lambda: updater.download(src, info["package"]), self._install_update,
                                    lambda e: (self.busy_end(), messagebox.showerror("Update", str(e))))

            def err(e):
                self.busy_end()
                messagebox.showerror("Check for updates", f"Couldn't read the update source:\n{src}\n\n{e}")
            self.worker.run(lambda: updater.check(src), done, err)

        def update_from_file(self):
            import updater
            if updater.FROZEN:
                p = filedialog.askopenfilename(title="Choose the new Setup .exe",
                                               filetypes=[("Portal System Setup", "*.exe")])
            else:
                p = filedialog.askopenfilename(title="Choose the update zip",
                                               filetypes=[("Portal System update", "*.zip")])
            if p:
                self._install_update(p)

        def _install_update(self, zip_path):
            import updater
            if updater.FROZEN:                      # installed from Setup.exe: let the new Setup do it
                try:
                    if not messagebox.askyesno("Install update", "The app will close, update, and start again. "
                                               "Continue?"):
                        return
                    updater.run_installer(zip_path)
                except Exception as e:  # noqa: BLE001
                    messagebox.showerror("Update", str(e))
                    return
                self._on_close()
                return
            self.busy_start("Installing update…")

            def done(res):
                self.busy_end(f"Updated to {res['to']}.")
                if messagebox.askyesno("Update installed",
                                       f"Updated {res['from']} → {res['to']} ({len(res['files'])} files) in\n"
                                       f"{Path(updater.APP_DIR)}\n\n{res['pip']}\n\nRestart now?"):
                    updater.restart()
                    self._on_close()

            def err(e):
                self.busy_end("Update failed.")
                messagebox.showerror("Update", f"The update wasn't installed:\n{e}")
            self.worker.run(lambda: updater.apply_zip(zip_path), done, err)

        def toggle_dev_mode(self):
            on = not self.settings.data.get("dev_mode")
            self.settings.data["dev_mode"] = on
            self.settings.save()
            if on:
                self._show_dev_menu()
                self.status.set("Developer menu enabled (Ctrl+Shift+D to hide).")
            else:
                self._hide_dev_menu()
                self.status.set("Developer menu hidden.")

        def _show_dev_menu(self):
            if self.dev_menu_shown:
                return
            dm = tk.Menu(self.menubar, tearoff=0)
            dm.add_command(label="SSH Capture Proxy…", command=self.open_capture_proxy)
            dm.add_command(label="Open captures folder", command=lambda: self._open_path(self._captures_dir()))
            dm.add_separator()
            dm.add_command(label="Reload command profile", command=self._reload_profile)
            dm.add_command(label="Open config folder", command=lambda: self._open_path(core.config_dir()))
            dm.add_separator()
            dm.add_command(label="Hide developer menu  (Ctrl+Shift+D)", command=self.toggle_dev_mode)
            self.menubar.add_cascade(label="Developer", menu=dm)
            self.dev_menu_shown = True

        def _hide_dev_menu(self):
            if self.dev_menu_shown:
                try:
                    self.menubar.delete("Developer")
                except tk.TclError:
                    pass
                self.dev_menu_shown = False

        @staticmethod
        def _captures_dir():
            d = core.config_dir() / "captures"
            d.mkdir(parents=True, exist_ok=True)
            return d

        def _reload_profile(self):
            self.profile = core.load_profile()
            self.status.set("Command profile reloaded.")

        def open_capture_proxy(self):
            w = getattr(self, "_proxy_win", None)
            if w and w.top.winfo_exists():
                w.top.lift()
                return
            sel = self.selected()
            self._proxy_win = ProxyWindow(self, sel[0].ip if sel else "")

        def _build_toolbar(self):
            bar = ttk.Frame(self.root, padding=(6, 6, 6, 4))
            bar.pack(fill="x")
            ttk.Label(bar, text="Adapter:").pack(side="left")
            self.ifaces = core.list_interfaces()
            self.iface_var = tk.StringVar(value="All adapters")
            self.iface_cb = ttk.Combobox(bar, textvariable=self.iface_var, width=34, state="readonly",
                                         values=["All adapters"] + [i.label() for i in self.ifaces])
            self.iface_cb.pack(side="left", padx=(4, 8))
            ttk.Button(bar, text="⟳", width=3, command=self._reload_ifaces).pack(side="left")
            self.disc_btn = ttk.Button(bar, text="Discover (F5)", command=self.discover)
            self.disc_btn.pack(side="left", padx=8)
            ttk.Label(bar, text="Sweep ranges:").pack(side="left")
            self.sweep_var = tk.StringVar(value=self.settings.data.get("sweep_ranges", ""))
            ttk.Entry(bar, textvariable=self.sweep_var, width=30).pack(side="left", padx=4)
            src = self.settings.data.get("discovery_sources") or {}
            self.src_vars = {
                "crestron": tk.BooleanVar(value=src.get("crestron", True)),
                "qsys": tk.BooleanVar(value=src.get("qsys", bool(self.settings.data.get("include_qsys")))),
                "onvif": tk.BooleanVar(value=src.get("onvif", False)),
                "mdns": tk.BooleanVar(value=src.get("mdns", False)),
                "ssdp": tk.BooleanVar(value=src.get("ssdp", False)),
                "mac": tk.BooleanVar(value=src.get("mac", False)),
            }
            self.qsys_var = self.src_vars["qsys"]          # older code paths
            self.ssdp_all = tk.BooleanVar(value=bool(self.settings.data.get("ssdp_show_all", False)))
            mb = ttk.Menubutton(bar, text="Search for ▾")
            sm = tk.Menu(mb, tearoff=0)
            sm.add_checkbutton(label="Crestron  (CIP autodiscovery)", variable=self.src_vars["crestron"])
            sm.add_checkbutton(label="Q-SYS  (QDP)", variable=self.src_vars["qsys"])
            sm.add_separator()
            sm.add_checkbutton(label="ONVIF cameras  (Axis, Avigilon, most IP cameras/NVRs)",
                               variable=self.src_vars["onvif"])
            sm.add_checkbutton(label="Axis  (Bonjour)", variable=self.src_vars["mdns"])
            sm.add_checkbutton(label="UPnP devices  (Axis and others)", variable=self.src_vars["ssdp"])
            sm.add_checkbutton(label="Identify by MAC  (Verkada, Gallagher, Axis, Avigilon…, this subnet)",
                               variable=self.src_vars["mac"])
            sm.add_separator()
            sm.add_command(label="Cameras & security: tick all of the above", command=self._sources_cameras)
            sm.add_command(label="Everything", command=lambda: [v.set(True) for v in self.src_vars.values()])
            sm.add_command(label="Crestron only", command=lambda: [v.set(k == "crestron")
                                                                    for k, v in self.src_vars.items()])
            sm.add_separator()
            sm.add_checkbutton(label="Show every UPnP / MAC device, not just known brands", variable=self.ssdp_all)
            sm.add_command(label="Edit MAC brand list…", command=lambda: self._open_path(
                core.config_dir() / "oui_vendors.json"))
            mb["menu"] = sm
            mb.pack(side="left", padx=6)
            ttk.Label(bar, text="Auto-refresh (s):").pack(side="left", padx=(8, 2))
            self.auto_var = tk.IntVar(value=int(self.settings.data.get("auto_refresh_seconds", 0)))
            ttk.Spinbox(bar, from_=0, to=3600, increment=30, width=6, textvariable=self.auto_var,
                        command=self._schedule_auto_refresh).pack(side="left")
            ttk.Label(bar, text="  Filter:").pack(side="left")
            self.filter_var = tk.StringVar()
            self.filter_var.trace_add("write", lambda *a: self.refresh_tree())
            ttk.Entry(bar, textvariable=self.filter_var, width=22).pack(side="left", padx=4)
            self.count_var = tk.StringVar(value="0 devices")
            ttk.Label(bar, textvariable=self.count_var).pack(side="right")

        def _sources_cameras(self):
            for k in ("onvif", "mdns", "ssdp", "mac"):
                self.src_vars[k].set(True)

        def _reload_ifaces(self):
            self.ifaces = core.list_interfaces()
            self.iface_cb["values"] = ["All adapters"] + [i.label() for i in self.ifaces]

        # ---------------- devices tab ----------------
        def _build_devices_tab(self):
            frm = ttk.Frame(self.nb)
            self.nb.add(frm, text="  Devices  ")
            self.tree = ttk.Treeview(frm, columns=[c[0] for c in COLS], show="headings", selectmode="extended")
            for key, label, w in COLS:
                self.tree.heading(key, text=label, command=lambda k=key: self.sort_by(k))
                self.tree.column(key, width=w, anchor="w", stretch=key in ("notes", "hostname"))
            vs = ttk.Scrollbar(frm, orient="vertical", command=self.tree.yview)
            hs = ttk.Scrollbar(frm, orient="horizontal", command=self.tree.xview)
            self.tree.configure(yscrollcommand=vs.set, xscrollcommand=hs.set)
            self.tree.grid(row=0, column=0, sticky="nsew")
            vs.grid(row=0, column=1, sticky="ns")
            hs.grid(row=1, column=0, sticky="ew")
            frm.rowconfigure(0, weight=1)
            frm.columnconfigure(0, weight=1)
            self.tree.tag_configure("outdated", background="#fff1d6")
            self.tree.tag_configure("offline", foreground="#999999")
            self.tree.tag_configure("qsys", foreground="#1f4e9c")
            self.tree.bind("<Double-1>", lambda e: self.open_selected())
            self.tree.bind("<Return>", lambda e: self.open_selected())
            self.tree.bind("<Button-3>", self._popup)
            self.tree.bind("<Button-2>", self._popup)  # macOS
            self.tree.bind("<Control-a>", lambda e: self.tree.selection_set(self.tree.get_children()))
            self.tree.bind("<Control-c>", lambda e: self.copy_field("ip"))

            btns = ttk.Frame(frm, padding=(0, 6))
            btns.grid(row=2, column=0, columnspan=2, sticky="ew")
            for text, cmd in [("Open device…", self.open_selected), ("Signal Debugger…", self.debug_selected),
                              ("Web UI", self.open_web),
                              ("Ping", self.ping_selected), ("Port scan", self.portscan_selected),
                              ("Credentials…", self.set_creds_selected), ("Notes…", self.edit_notes),
                              ("Collect info report…", self.info_report_selected),
                              ("Remove", self.remove_selected)]:
                ttk.Button(btns, text=text, command=cmd).pack(side="left", padx=2)

            self.menu = tk.Menu(self.root, tearoff=0)
            self.menu.add_command(label="Open device…", command=self.open_selected)
            self.menu.add_command(label="🔍 Signal Debugger…", command=self.debug_selected)
            self.menu.add_command(label="Open web UI", command=self.open_web)
            self.menu.add_command(label="Ping", command=self.ping_selected)
            self.menu.add_command(label="Port scan", command=self.portscan_selected)
            self.menu.add_separator()
            cp = tk.Menu(self.menu, tearoff=0)
            for f in ("ip", "hostname", "mac", "model", "firmware"):
                cp.add_command(label=f.upper() if f in ("ip", "mac") else f.title(),
                               command=lambda f=f: self.copy_field(f))
            cp.add_command(label="Whole row(s)", command=lambda: self.copy_field(None))
            self.menu.add_cascade(label="Copy", menu=cp)
            pm = tk.Menu(self.menu, tearoff=0)
            for p in ("auto", "ssh", "ctp"):
                pm.add_command(label=p.upper(), command=lambda p=p: self.set_protocol(p))
            self.menu.add_cascade(label="Connection protocol", menu=pm)
            self.menu.add_command(label="Credentials for selected…", command=self.set_creds_selected)
            self.menu.add_command(label="Edit notes…", command=self.edit_notes)
            self.menu.add_separator()
            self.menu.add_command(label="Send to Bulk tab", command=lambda: self.nb.select(1))
            self.menu.add_command(label="Collect info report…", command=self.info_report_selected)
            self.menu.add_command(label="Remove from list", command=self.remove_selected)

        def _popup(self, ev):
            row = self.tree.identify_row(ev.y)
            if row and row not in self.tree.selection():
                self.tree.selection_set(row)
            try:
                self.menu.tk_popup(ev.x_root, ev.y_root)
            finally:
                self.menu.grab_release()

        def selected(self) -> list[Device]:
            return [self.devices[k] for k in self.tree.selection() if k in self.devices]

        def _need_selection(self) -> list[Device]:
            s = self.selected()
            if not s:
                messagebox.showinfo("Nothing selected", "Select one or more devices first.")
            return s

        def _matches(self, d: Device) -> bool:
            f = self.filter_var.get().strip().lower()
            if not f:
                return True
            blob = " ".join(str(v) for v in d.to_row().values()).lower()
            return all(tok in blob for tok in f.split())

        def refresh_tree(self):
            sel = set(self.tree.selection())
            self.tree.delete(*self.tree.get_children())
            key, rev = self.sort_state

            def sk(d: Device):
                v = getattr(d, key, "")
                if key == "ip":
                    try:
                        return tuple(int(x) for x in d.ip.split("."))
                    except ValueError:
                        return (999,)
                return str(v).lower()

            shown = 0
            for d in sorted(self.devices.values(), key=sk, reverse=rev):
                if not self._matches(d):
                    continue
                tags = []
                if d.firmware_flag == "OUTDATED":
                    tags.append("outdated")
                if not d.online:
                    tags.append("offline")
                if d.vendor == "Q-SYS":
                    tags.append("qsys")
                vals = []
                for k, _, _ in COLS:
                    v = getattr(d, k)
                    if k == "online":
                        v = "Online" if v else "Offline"
                    if k == "last_seen":
                        v = str(v).replace("T", " ")
                    vals.append(v)
                self.tree.insert("", "end", iid=d.key, values=vals, tags=tags)
                shown += 1
            keep = [k for k in sel if self.tree.exists(k)]
            if keep:
                self.tree.selection_set(keep)
            total = len(self.devices)
            outdated = sum(1 for d in self.devices.values() if d.firmware_flag == "OUTDATED")
            self.count_var.set(f"{shown}/{total} devices" + (f"  •  {outdated} outdated FW" if outdated else ""))

        def sort_by(self, key):
            k, rev = self.sort_state
            self.sort_state = (key, not rev if k == key else False)
            self.refresh_tree()

        def upsert(self, dev: Device):
            rules = self.settings.data.get("firmware_rules", {})
            existing = self.devices.get(dev.key)
            if existing is None:
                # same IP under a different key (e.g. manual entry without MAC) -> merge
                for k, d in list(self.devices.items()):
                    if d.ip == dev.ip and (not d.mac or not dev.mac):
                        existing = self.devices.pop(k)
                        break
            if existing:
                for f in ("ip", "hostname", "model", "firmware", "build_date", "serial", "mac",
                          "description", "vendor", "category"):
                    v = getattr(dev, f)
                    if v and not (f in ("hostname", "model", "description") and getattr(existing, f)
                                  and dev.found_by in ("MAC", "UPnP")):   # weaker sources don't overwrite
                        setattr(existing, f, v)
                if dev.found_by:
                    seen = [x for x in existing.found_by.split(", ") if x]
                    if dev.found_by not in seen:
                        existing.found_by = ", ".join(seen + [dev.found_by])
                existing.last_seen = dev.last_seen
                existing.online = True
                dev = existing
            dev.firmware_flag = core.check_firmware(dev, rules)
            self.devices[dev.key] = dev
            self.refresh_tree()

        # ---------------- discovery ----------------
        def _selected_ifaces(self):
            v = self.iface_var.get()
            if v == "All adapters":
                return self.ifaces
            return [i for i in self.ifaces if i.label() == v]

        def discover(self):
            if self.discovering:
                self.stop_event.set()
                return
            try:
                targets = core.expand_targets(self.sweep_var.get()) if self.sweep_var.get().strip() else []
            except ValueError as e:
                messagebox.showerror("Sweep range", str(e))
                return
            self.settings.data["sweep_ranges"] = self.sweep_var.get()
            self.settings.data["discovery_sources"] = {k: bool(v.get()) for k, v in self.src_vars.items()}
            self.settings.data["include_qsys"] = bool(self.src_vars["qsys"].get())
            self.settings.data["ssdp_show_all"] = bool(self.ssdp_all.get())
            self.settings.save()
            chosen = [k for k, v in self.src_vars.items() if v.get()]
            if not chosen:
                messagebox.showinfo("Discover", "Nothing to search for - tick something under 'Search for'.")
                return
            self.discovering = True
            self.stop_event.clear()
            self.disc_btn.config(text="Stop")
            timeout = float(self.settings.data.get("discovery_timeout", 3.0))
            ifaces = self._selected_ifaces()
            include_q = "qsys" in chosen
            include_c = "crestron" in chosen
            ip_sources = [k for k in ("onvif", "mdns", "ssdp", "mac") if k in chosen]
            show_all = bool(self.ssdp_all.get())
            sender = self.settings.data.get("sender_name") or None
            self.busy_start(f"Discovering on {len(ifaces)} adapter(s)"
                            + (f", sweeping {len(targets)} IPs" if targets else "") + "…")
            on_dev = lambda d: self.worker.ui(self.upsert, d)  # noqa: E731

            def work():
                ths = []
                if include_q:
                    t = threading.Thread(target=core.discover_qsys,
                                         kwargs={"timeout": timeout + 2, "on_device": on_dev,
                                                 "stop_event": self.stop_event}, daemon=True)
                    t.start()
                    ths.append(t)
                if ip_sources:
                    import ipdiscovery
                    t = threading.Thread(target=ipdiscovery.discover, daemon=True, kwargs={
                        "sources": ip_sources, "interfaces": ifaces, "timeout": timeout + 1, "on_device": on_dev,
                        "stop": self.stop_event, "targets": targets, "show_all": show_all})
                    t.start()
                    ths.append(t)
                found = []
                if include_c:
                    found = core.discover_crestron(ifaces, timeout, targets, on_device=on_dev,
                                                   sender_name=sender, stop_event=self.stop_event)
                for t in ths:
                    t.join()
                return len(found)

            def done(n):
                self.discovering = False
                self.disc_btn.config(text="Discover (F5)")
                self.busy_end()
                by = {}
                for d in self.devices.values():
                    if d.online:
                        by[d.vendor or "?"] = by.get(d.vendor or "?", 0) + 1
                summary = ", ".join(f"{n} {v}" for v, n in sorted(by.items(), key=lambda x: -x[1])) or "nothing"
                self.status.set(f"Discovery finished at {time.strftime('%H:%M:%S')}: {summary}.")

            def err(e):
                self.discovering = False
                self.disc_btn.config(text="Discover (F5)")
                self.busy_end("Discovery failed.")
                messagebox.showerror("Discovery failed", str(e))

            self.worker.run(work, done, err)

        def refresh_status(self):
            for d in self.devices.values():
                if d.vendor == "Crestron":
                    d.online = False
            self.refresh_tree()
            self.discover()

        def _schedule_auto_refresh(self):
            if getattr(self, "_auto_job", None):
                self.root.after_cancel(self._auto_job)
                self._auto_job = None
            try:
                secs = int(self.auto_var.get())
            except (tk.TclError, ValueError):
                secs = 0
            self.settings.data["auto_refresh_seconds"] = secs
            self.settings.save()
            if secs > 0:
                def tick():
                    if not self.discovering:
                        self.refresh_status()
                    self._auto_job = self.root.after(secs * 1000, tick)
                self._auto_job = self.root.after(secs * 1000, tick)

        def clear_devices(self):
            if self.devices and messagebox.askyesno("Clear", "Remove all devices from the list?"):
                self.devices.clear()
                self.refresh_tree()

        def add_manual(self):
            ip = simpledialog.askstring("Add device", "IP address (or range / CIDR to add several):",
                                        parent=self.root)
            if not ip:
                return
            try:
                ips = core.expand_targets(ip)
            except ValueError as e:
                messagebox.showerror("Add device", str(e))
                return
            for a in ips:
                if not any(d.ip == a for d in self.devices.values()):
                    self.devices[a] = Device(ip=a, vendor="Manual", online=False)
            self.refresh_tree()

        # ---------------- device actions ----------------
        @staticmethod
        def _is_crestron(d: Device) -> bool:
            return d.vendor in ("Crestron", "Manual", "") or d.found_by.startswith("CIP")

        def open_selected(self):
            for d in self._need_selection()[:6]:
                if not self._is_crestron(d):            # cameras, access control, Q-SYS: open their web page
                    self._web(d)
                    continue
                w = self.device_windows.get(d.key)
                if w and w.top.winfo_exists():
                    w.top.lift()
                    w.top.focus_force()
                    continue
                # Ask for the login before the window exists, so the dialog can't end up
                # hidden behind it; the window then connects and loads everything at once.
                if not self.ensure_credentials(d):
                    continue
                self.device_windows[d.key] = DeviceWindow(self, d)

        def debug_selected(self):
            """Right-click → Signal Debugger: open it for the device and connect straight away."""
            sel = self._need_selection()
            crestron = [d for d in sel if self._is_crestron(d)]
            if sel and not crestron:
                messagebox.showinfo("Signal Debugger", "The Signal Debugger is for Crestron processors.")
            for d in crestron[:3]:
                self.open_signal_debugger(d.ip, d.hostname or d.ip, self._sftp_opener(d.ip), autoconnect=True)

        def _sftp_opener(self, ip):
            """For 'Get .sig from processor': a fresh SSH login whose SFTP closes the login too."""
            def opener():
                dev = next((x for x in self.devices.values() if x.ip == ip), None) or Device(ip=ip)
                sess = core.open_session(dev, self.creds, self.settings, self.profile)
                if not isinstance(sess, core.SSHSession):
                    sess.close()
                    return None
                sftp = sess.sftp()
                orig_close = sftp.close

                def close():
                    try:
                        orig_close()
                    finally:
                        sess.close()
                sftp.close = close
                return sftp
            return opener

        def open_signal_debugger(self, host="", title="", get_sftp=None, autoconnect=False):
            try:
                import signal_debugger
            except Exception as e:  # noqa: BLE001
                messagebox.showerror("Signal Debugger", f"Could not load signal_debugger.py: {e}")
                return None
            def dev_for(h):
                return next((d for d in self.devices.values() if d.ip == h), None) or Device(ip=h)

            def factory(h):
                return core.open_session(dev_for(h), self.creds, self.settings, self.profile)

            def login(h):
                return self.ensure_credentials(dev_for(h))
            return signal_debugger.open_debugger(self.root, host=host, title_hint=title, get_sftp=get_sftp,
                                                 settings=self.settings, config_dir=core.config_dir(),
                                                 session_factory=factory, ensure_login=login,
                                                 autoconnect=autoconnect)

        def open_web(self):
            for d in self._need_selection()[:6]:
                self._web(d)

        @staticmethod
        def _web(d: Device):
            # Crestron and Q-SYS serve HTTPS; most cameras answer on http and redirect if needed
            scheme = "https" if d.vendor in ("Crestron", "Q-SYS") else "http"
            webbrowser.open(f"{scheme}://{d.ip}/")

        def copy_field(self, f):
            s = self.selected()
            if not s:
                return
            if f is None:
                text = "\n".join("\t".join(str(getattr(d, k)) for k, _, _ in COLS) for d in s)
            else:
                text = "\n".join(str(getattr(d, f)) for d in s)
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            self.status.set(f"Copied {len(s)} value(s) to clipboard.")

        def set_protocol(self, p):
            for d in self.selected():
                d.protocol = p
            self.status.set(f"Protocol set to {p.upper()} for {len(self.selected())} device(s).")

        def ensure_credentials(self, dev: Device | None = None, force: bool = False, parent=None) -> bool:
            user, pw = self.creds.get(dev)
            if not force and (pw or self.creds.is_set(dev)):
                return True
            title = f"Login for {dev.hostname or dev.ip}" if dev else "Default device login"
            dlg = CredDialog(parent or self.root, title, user or "admin", self.creds.persistent)
            if not dlg.result:
                return bool(pw) and not force
            u, p, rem = dlg.result
            self.creds.set(u, p, dev, remember=rem)
            return True

        def set_creds_selected(self):
            s = self.selected()
            if not s:
                self.ensure_credentials(None, force=True)
                return
            dlg = CredDialog(self.root, f"Login for {len(s)} selected device(s)", s[0].username or
                             self.settings.data.get("default_username", "admin"), self.creds.persistent)
            if dlg.result:
                u, p, rem = dlg.result
                for d in s:
                    self.creds.set(u, p, d, remember=rem)

        def edit_notes(self):
            s = self._need_selection()
            if not s:
                return
            txt = simpledialog.askstring("Notes", f"Notes for {len(s)} device(s):",
                                         initialvalue=s[0].notes, parent=self.root)
            if txt is not None:
                for d in s:
                    d.notes = txt
                self.refresh_tree()

        def remove_selected(self):
            for d in self.selected():
                self.devices.pop(d.key, None)
            self.refresh_tree()

        def ping_selected(self):
            s = self._need_selection()
            if not s:
                return
            self.status.set(f"Pinging {len(s)} device(s)…")

            def work():
                return [(d, core.ping(d.ip)) for d in s]

            def done(res):
                for d, ok in res:
                    d.online = ok
                self.refresh_tree()
                up = sum(1 for _, ok in res if ok)
                self.status.set(f"Ping: {up}/{len(res)} responded.")
            self.worker.run(work, done, lambda e: messagebox.showerror("Ping", str(e)))

        def portscan_selected(self):
            s = self._need_selection()[:10]
            if not s:
                return
            self.status.set("Scanning ports…")

            def work():
                return [(d, core.port_scan(d.ip)) for d in s]

            def done(res):
                lines = []
                for d, ports in res:
                    lines.append(f"{d.hostname or d.ip} ({d.ip})")
                    lines += [f"    {'OPEN  ' if v else 'closed'}  {k}" for k, v in ports.items()]
                self.status.set("Port scan done.")
                TextPopup(self.root, "Port scan", "\n".join(lines))
            self.worker.run(work, done, lambda e: messagebox.showerror("Port scan", str(e)))

        def info_report_selected(self):
            s = self._need_selection()
            if not s or not self.ensure_credentials(None):
                return
            dest = filedialog.asksaveasfilename(
                title="Save info report", defaultextension=".txt",
                initialdir=core.config_dir() / "reports",
                initialfile=f"device_report_{time.strftime('%Y%m%d_%H%M')}.txt")
            if not dest:
                return
            self.busy_start(f"Collecting info from {len(s)} device(s)…", total=len(s))

            def work():
                results, errors = {}, []
                for d in s:
                    try:
                        results[d] = core.collect_info(d, self.creds, self.settings, self.profile)
                        self._update_from_info(d, results[d])
                    except core.ConsoleError as e:
                        errors.append(f"{d.ip}: {e}")
                    self.worker.ui(self.busy_step, 1, f"Collected {len(results) + len(errors)}/{len(s)}…")
                core.write_info_report(results, dest)
                return results, errors

            def done(r):
                results, errors = r
                self.refresh_tree()
                msg = f"Report saved for {len(results)} device(s):\n{dest}"
                if errors:
                    msg += "\n\nFailed:\n" + "\n".join(errors)
                self.busy_end("Info report complete.")
                messagebox.showinfo("Info report", msg)

            def err(e):
                self.busy_end("Info report failed.")
                messagebox.showerror("Info report", str(e))
            self.worker.run(work, done, err)

        @staticmethod
        def _update_from_info(d: Device, res: dict):
            r = res.get("Hostname")
            if r and r.ok:
                for ln in r.output.splitlines():
                    if ":" in ln and "host" in ln.lower():
                        d.hostname = ln.split(":", 1)[1].strip() or d.hostname
            r = res.get("Version")
            if r and r.ok and not d.firmware:
                info = core.parse_description(r.output)
                d.firmware = info["firmware"] or d.firmware
                d.model = d.model or info["model"]

        # ---------------- project / export ----------------
        def save_project(self):
            p = filedialog.asksaveasfilename(defaultextension=".avtk.json",
                                             filetypes=[("Toolkit project", "*.avtk.json"), ("JSON", "*.json")])
            if p:
                core.save_project(list(self.devices.values()), p)
                self.status.set(f"Saved project: {p}")

        def open_project(self):
            p = filedialog.askopenfilename(filetypes=[("Toolkit project", "*.avtk.json *.json")])
            if not p:
                return
            try:
                devs = core.load_project(p)
            except Exception as e:  # noqa: BLE001
                messagebox.showerror("Open project", str(e))
                return
            for d in devs:
                d.online = False
                self.devices[d.key] = d
            self.refresh_tree()
            self.status.set(f"Loaded {len(devs)} device(s). Run discovery to refresh their status.")

        def export_csv(self):
            p = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")],
                                             initialfile=f"devices_{time.strftime('%Y%m%d')}.csv")
            if p:
                core.export_devices_csv(list(self.devices.values()), p)
                self.status.set(f"Exported {len(self.devices)} device(s) to {p}")

        def export_log(self):
            p = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")],
                                             initialfile=f"changelog_{time.strftime('%Y%m%d')}.csv")
            if p:
                n = self.log.export_csv(p)
                self.status.set(f"Exported {n} log entries to {p}")

        @staticmethod
        def _open_path(p):
            p = str(p)
            if sys.platform.startswith("win"):
                os.startfile(p)  # type: ignore[attr-defined]
            elif sys.platform == "darwin":
                subprocess.Popen(["open", p])
            else:
                subprocess.Popen(["xdg-open", p])

        # ---------------- bulk tab ----------------
        def _build_bulk_tab(self):
            frm = ttk.Frame(self.nb, padding=6)
            self.nb.add(frm, text="  Bulk Configure  ")
            left = ttk.LabelFrame(frm, text="Templates", padding=6)
            left.pack(side="left", fill="y")
            self.tpl_list = tk.Listbox(left, width=34, height=18, exportselection=False)
            self.tpl_list.pack(fill="y", expand=True)
            self.tpl_list.bind("<<ListboxSelect>>", lambda e: self._tpl_load())
            tb = ttk.Frame(left)
            tb.pack(fill="x", pady=4)
            ttk.Button(tb, text="New", command=self._tpl_new).pack(side="left")
            ttk.Button(tb, text="Save", command=self._tpl_save).pack(side="left", padx=2)
            ttk.Button(tb, text="Delete", command=self._tpl_delete).pack(side="left")
            ttk.Button(tb, text="Import…", command=self._tpl_import).pack(side="left", padx=2)

            mid = ttk.Frame(frm, padding=(8, 0))
            mid.pack(side="left", fill="both", expand=True)
            r = ttk.Frame(mid)
            r.pack(fill="x")
            ttk.Label(r, text="Name:").pack(side="left")
            self.tpl_name = tk.StringVar()
            ttk.Entry(r, textvariable=self.tpl_name, width=40).pack(side="left", padx=4)
            ttk.Label(mid, text="Commands (one per line).  Placeholders: {ip} {hostname} {model} {mac} "
                                "{mac_short} {serial} {last_octet} {index} {index:02d} {now}=PC time\n"
                                "Start a line with ! if it drops the connection (e.g. !REBOOT).  "
                                "Append  ?> Y  to auto-answer a y/n prompt.  A || B = try A, else B.  # = comment.",
                      foreground="#555").pack(anchor="w", pady=(4, 2))
            self.tpl_text = tk.Text(mid, height=12, font=("Consolas", 10), undo=True)
            self.tpl_text.pack(fill="both", expand=True)
            opts = ttk.Frame(mid)
            opts.pack(fill="x", pady=4)
            self.bulk_keep = tk.BooleanVar(value=False)
            ttk.Checkbutton(opts, text="Continue on error", variable=self.bulk_keep).pack(side="left")
            self.bulk_scope = tk.StringVar(value="selected")
            ttk.Radiobutton(opts, text="Selected devices", value="selected",
                            variable=self.bulk_scope).pack(side="left", padx=(12, 0))
            ttk.Radiobutton(opts, text="All visible (filtered) devices", value="visible",
                            variable=self.bulk_scope).pack(side="left", padx=6)
            ttk.Button(opts, text="Preview", command=self._bulk_preview).pack(side="right")
            self.bulk_stop_btn = ttk.Button(opts, text="Stop", command=self.bulk_stop.set, state="disabled")
            self.bulk_stop_btn.pack(side="right", padx=4)
            self.bulk_run_btn = ttk.Button(opts, text="Run ▶", command=self._bulk_run)
            self.bulk_run_btn.pack(side="right")

            self.bulk_tree = ttk.Treeview(mid, columns=("ip", "host", "status", "out"), show="headings", height=8)
            for c, t, w in (("ip", "IP", 120), ("host", "Hostname", 160), ("status", "Status", 120),
                            ("out", "Output (last command)", 600)):
                self.bulk_tree.heading(c, text=t)
                self.bulk_tree.column(c, width=w, stretch=c == "out")
            self.bulk_tree.pack(fill="both", expand=True, pady=(4, 0))
            self.bulk_tree.tag_configure("bad", foreground="#b00020")
            self.bulk_tree.tag_configure("good", foreground="#1b7a1b")
            self.bulk_tree.bind("<Double-1>", self._bulk_detail)
            self.bulk_results: dict[str, list] = {}
            self._tpl_refresh()

        def _tpl_refresh(self):
            self.templates = core.list_templates()
            self.tpl_list.delete(0, "end")
            for t in self.templates:
                self.tpl_list.insert("end", t.get("name", "?"))

        def _tpl_current(self):
            sel = self.tpl_list.curselection()
            return self.templates[sel[0]] if sel else None

        def _tpl_load(self):
            t = self._tpl_current()
            if not t:
                return
            self.tpl_name.set(t.get("name", ""))
            self.tpl_text.delete("1.0", "end")
            body = ""
            if t.get("description"):
                body += "# " + t["description"].replace("\n", "\n# ") + "\n"
            body += "\n".join(t.get("commands", []))
            self.tpl_text.insert("1.0", body)

        def _tpl_new(self):
            self.tpl_list.selection_clear(0, "end")
            self.tpl_name.set("New template")
            self.tpl_text.delete("1.0", "end")

        def _tpl_commands(self) -> list[str]:
            return [ln.rstrip() for ln in self.tpl_text.get("1.0", "end").splitlines()
                    if ln.strip() and not ln.strip().startswith("#")]

        def _tpl_save(self):
            name = self.tpl_name.get().strip()
            if not name:
                messagebox.showerror("Template", "Give the template a name.")
                return
            lines = self.tpl_text.get("1.0", "end").splitlines()
            desc = " ".join(ln.strip()[1:].strip() for ln in lines if ln.strip().startswith("#"))
            old = self._tpl_current()
            if old and old.get("name") != name:
                core.delete_template(old)
            core.save_template({"name": name, "description": desc, "commands": self._tpl_commands()})
            self._tpl_refresh()
            for i, t in enumerate(self.templates):
                if t.get("name") == name:
                    self.tpl_list.selection_set(i)
            self.status.set(f"Template saved: {name}")

        def _tpl_delete(self):
            t = self._tpl_current()
            if t and messagebox.askyesno("Delete template", f"Delete '{t.get('name')}'?"):
                core.delete_template(t)
                self._tpl_refresh()

        def _tpl_import(self):
            p = filedialog.askopenfilename(filetypes=[("Template JSON", "*.json")])
            if p:
                try:
                    t = json.loads(Path(p).read_text())
                    assert isinstance(t.get("commands"), list)
                    core.save_template(t)
                    self._tpl_refresh()
                except Exception as e:  # noqa: BLE001
                    messagebox.showerror("Import", f"Not a valid template: {e}")

        def _bulk_targets(self) -> list[Device]:
            if self.bulk_scope.get() == "selected":
                return self.selected()
            return [self.devices[k] for k in self.tree.get_children() if k in self.devices]

        def _bulk_preview(self):
            devs, cmds = self._bulk_targets(), self._tpl_commands()
            if not devs:
                messagebox.showinfo("Preview", "No target devices (select some on the Devices tab).")
                return
            out = []
            for i, d in enumerate(devs, 1):
                out.append(f"== {d.hostname or '?'}  {d.ip}")
                for c in cmds:
                    try:
                        out.append("   " + core.fill_placeholders(c, d, i))
                    except ValueError as e:
                        out.append(f"   !! {e}")
            TextPopup(self.root, f"Preview - {len(devs)} device(s)", "\n".join(out))

        def _bulk_run(self):
            devs, cmds = self._bulk_targets(), self._tpl_commands()
            if not devs or not cmds:
                messagebox.showinfo("Bulk", "Need target devices and at least one command.")
                return
            for i, d in enumerate(devs, 1):
                for c in cmds:
                    try:
                        core.fill_placeholders(c, d, i)
                    except ValueError as e:
                        messagebox.showerror("Placeholder error", f"{d.ip}: {e}")
                        return
            risky = [c for c in cmds if any(w in c.upper() for w in
                                            ("RESTORE", "REBOOT", "IPADDRESS", "DHCP", "IPMASK", "DEFROUTER",
                                             "PROGRESET", "ERASE", "DEL "))]
            msg = f"Run {len(cmds)} command(s) on {len(devs)} device(s)?"
            if risky:
                msg += "\n\nThese can disconnect devices or restart programs:\n  " + "\n  ".join(risky)
            if not messagebox.askyesno("Confirm bulk run", msg, icon="warning" if risky else "question"):
                return
            if not self.ensure_credentials(None):
                return
            self.bulk_tree.delete(*self.bulk_tree.get_children())
            self.bulk_results.clear()
            for d in devs:
                self.bulk_tree.insert("", "end", iid=d.key, values=(d.ip, d.hostname, "Queued…", ""))
            self.bulk_stop.clear()
            self.busy_start(f"Bulk run: 0/{len(devs)} devices done…", total=len(devs))
            self.bulk_run_btn.state(["disabled"])
            self.bulk_stop_btn.state(["!disabled"])

            def on_result(dev, res, status):
                self.worker.ui(self._bulk_row, dev, res, status)

            def work():
                core.bulk_run(devs, cmds, self.creds, self.settings, self.profile, self.log,
                              on_result=on_result, stop_event=self.bulk_stop,
                              stop_on_error=not self.bulk_keep.get())
                return len(devs)

            def done(n):
                self.bulk_run_btn.state(["!disabled"])
                self.bulk_stop_btn.state(["disabled"])
                ok = sum(1 for k in self.bulk_tree.get_children()
                         if self.bulk_tree.set(k, "status") == "OK")
                self.busy_end(f"Bulk run finished: {ok}/{n} OK.")

            def err(e):
                done(len(devs))
                messagebox.showerror("Bulk", str(e))
            self.worker.run(work, done, err)

        def _bulk_row(self, dev, res, status):
            self.bulk_results[dev.key] = res or []
            self.busy_step(1, f"Bulk run: {len(self.bulk_results)} device(s) done…")
            last = ""
            if res:
                last = (res[-1].output or "").strip().replace("\n", " ⏎ ")[:300]
            elif status.startswith("ERROR"):
                last = status
            tag = "good" if status == "OK" else "bad"
            if self.bulk_tree.exists(dev.key):
                self.bulk_tree.item(dev.key, values=(dev.ip, dev.hostname, status.split(":")[0], last), tags=[tag])

        def _bulk_detail(self, ev):
            k = self.bulk_tree.identify_row(ev.y)
            if not k:
                return
            res = self.bulk_results.get(k) or []
            body = "\n\n".join(f"> {r.command}   [{'OK' if r.ok else 'FAILED'}]\n{r.output}" for r in res)
            TextPopup(self.root, f"Bulk output - {self.bulk_tree.set(k, 'ip')}",
                      body or self.bulk_tree.set(k, "out"))

        # ---------------- change log tab ----------------
        def _build_log_tab(self):
            frm = ttk.Frame(self.nb, padding=6)
            self.nb.add(frm, text="  Change Log  ")
            top = ttk.Frame(frm)
            top.pack(fill="x")
            ttk.Button(top, text="Reload", command=self._log_reload).pack(side="left")
            ttk.Button(top, text="Export CSV…", command=self.export_log).pack(side="left", padx=4)
            ttk.Label(top, text=f"  Stored in {self.log.path}", foreground="#666").pack(side="left")
            cols = (("time", "Time", 140), ("user", "User", 80), ("ip", "IP", 110), ("hostname", "Hostname", 140),
                    ("kind", "Kind", 70), ("command", "Command", 260), ("ok", "Result", 60),
                    ("output", "Output", 500))
            self.log_tree = ttk.Treeview(frm, columns=[c[0] for c in cols], show="headings")
            for c, t, w in cols:
                self.log_tree.heading(c, text=t)
                self.log_tree.column(c, width=w, stretch=c == "output")
            self.log_tree.tag_configure("bad", foreground="#b00020")
            vs = ttk.Scrollbar(frm, orient="vertical", command=self.log_tree.yview)
            self.log_tree.configure(yscrollcommand=vs.set)
            vs.pack(side="right", fill="y")
            self.log_tree.pack(fill="both", expand=True, pady=(6, 0))
            self.log_tree.bind("<Double-1>", self._log_detail)
            self._log_entries: dict[str, dict] = {}
            self._log_reload()

        def _log_add_row(self, e: dict):
            iid = self.log_tree.insert("", 0, values=(
                e["time"].replace("T", " "), e.get("user", ""), e["ip"], e.get("hostname", ""), e.get("kind", ""),
                e["command"], "OK" if e["ok"] else "FAIL", (e.get("output") or "").replace("\n", " ⏎ ")[:300]),
                tags=[] if e["ok"] else ["bad"])
            self._log_entries[iid] = e

        def _log_reload(self):
            self.log_tree.delete(*self.log_tree.get_children())
            self._log_entries.clear()
            for e in self.log.entries(3000):
                self._log_add_row(e)

        def _log_detail(self, ev):
            k = self.log_tree.identify_row(ev.y)
            e = self._log_entries.get(k)
            if e:
                TextPopup(self.root, "Log entry", json.dumps(e, indent=2))

        # ---------------- settings tab ----------------
        def _build_settings_tab(self):
            frm = ttk.Frame(self.nb, padding=10)
            self.nb.add(frm, text="  Settings  ")
            g = ttk.LabelFrame(frm, text="General", padding=8)
            g.grid(row=0, column=0, sticky="nw", padx=(0, 10))
            self.set_vars = {}
            fields = [("default_username", "Default username", "str"),
                      ("preferred_protocol", "Preferred protocol (auto/ssh/ctp)", "str"),
                      ("discovery_timeout", "Discovery timeout (s)", "float"),
                      ("command_timeout", "Command timeout (s)", "float"),
                      ("max_parallel", "Bulk: devices in parallel", "int"),
                      ("ssh_port", "SSH port", "int"), ("ctp_port", "CTP port", "int"),
                      ("sender_name", "Name sent in discovery packet (blank = PC name)", "str"),
                      ("update_source", "Update source (folder, share or http URL)", "str")]
            for r, (k, label, typ) in enumerate(fields):
                ttk.Label(g, text=label).grid(row=r, column=0, sticky="w", pady=2)
                v = tk.StringVar(value=str(self.settings.data.get(k, "")))
                self.set_vars[k] = (v, typ)
                if k == "preferred_protocol":
                    ttk.Combobox(g, textvariable=v, values=["auto", "ssh", "ctp"], width=26,
                                 state="readonly").grid(row=r, column=1, sticky="w", padx=6)
                else:
                    ttk.Entry(g, textvariable=v, width=28).grid(row=r, column=1, sticky="w", padx=6)
            rr = len(fields)
            ttk.Button(g, text="Save settings", command=self._save_settings).grid(row=rr, column=1, sticky="e",
                                                                                  pady=6)
            ttk.Button(g, text="Set default password…",
                       command=lambda: self.ensure_credentials(None, force=True)).grid(row=rr, column=0,
                                                                                       sticky="w")
            ttk.Label(g, text=core.environment_summary(), wraplength=420, foreground="#555").grid(
                row=rr + 1, column=0, columnspan=2, sticky="w", pady=(10, 0))

            fw = ttk.LabelFrame(frm, text="Firmware rules  (model prefix → minimum version)", padding=8)
            fw.grid(row=1, column=0, sticky="nsew", padx=(0, 10), pady=(10, 0))
            ttk.Label(fw, text='JSON, e.g. {"CP4": "2.8001.00056", "TSW-": "3.002.1060"}',
                      foreground="#555").pack(anchor="w")
            self.fw_text = tk.Text(fw, height=8, width=56, font=("Consolas", 10))
            self.fw_text.pack(fill="both", expand=True)
            self.fw_text.insert("1.0", json.dumps(self.settings.data.get("firmware_rules", {}), indent=2))
            ttk.Button(fw, text="Save rules & re-check", command=self._save_fw).pack(anchor="e", pady=4)

            pf = ttk.LabelFrame(frm, text="Command profile  (console commands used by forms & buttons)", padding=8)
            pf.grid(row=0, column=1, rowspan=2, sticky="nsew")
            self.prof_text = tk.Text(pf, font=("Consolas", 9), wrap="none")
            ps = ttk.Scrollbar(pf, orient="vertical", command=self.prof_text.yview)
            self.prof_text.configure(yscrollcommand=ps.set)
            pb = ttk.Frame(pf)
            pb.pack(side="bottom", fill="x", pady=4)
            ps.pack(side="right", fill="y")
            self.prof_text.pack(fill="both", expand=True)
            self.prof_text.insert("1.0", json.dumps(self.profile, indent=2))
            ttk.Button(pb, text="Save profile", command=self._save_profile).pack(side="right")
            ttk.Button(pb, text="Reset to defaults", command=self._reset_profile).pack(side="right", padx=4)
            frm.columnconfigure(1, weight=1)
            frm.rowconfigure(1, weight=1)

        def _save_settings(self):
            try:
                for k, (v, typ) in self.set_vars.items():
                    raw = v.get().strip()
                    self.settings.data[k] = {"int": int, "float": float}.get(typ, str)(raw)
            except ValueError as e:
                messagebox.showerror("Settings", f"Invalid number: {e}")
                return
            self.settings.save()
            self.status.set("Settings saved.")

        def _save_fw(self):
            try:
                rules = json.loads(self.fw_text.get("1.0", "end") or "{}")
                assert isinstance(rules, dict)
            except Exception as e:  # noqa: BLE001
                messagebox.showerror("Firmware rules", f"Invalid JSON: {e}")
                return
            self.settings.data["firmware_rules"] = rules
            self.settings.save()
            for d in self.devices.values():
                d.firmware_flag = core.check_firmware(d, rules)
            self.refresh_tree()
            self.status.set("Firmware rules saved.")

        def _save_profile(self):
            try:
                prof = json.loads(self.prof_text.get("1.0", "end"))
                assert isinstance(prof.get("settings"), list) and isinstance(prof.get("info"), dict)
            except Exception as e:  # noqa: BLE001
                messagebox.showerror("Command profile", f"Invalid profile: {e}")
                return
            self.profile = prof
            core.save_profile(prof)
            self.status.set("Command profile saved (re-open device windows to see changes).")

        def _reset_profile(self):
            if messagebox.askyesno("Reset", "Replace the command profile with the built-in defaults?"):
                self.profile = json.loads(json.dumps(core.DEFAULT_PROFILE))
                core.save_profile(self.profile)
                self.prof_text.delete("1.0", "end")
                self.prof_text.insert("1.0", json.dumps(self.profile, indent=2))

        def _on_close(self):
            self.stop_event.set()
            self.bulk_stop.set()
            for w in list(self.device_windows.values()):
                w.close()
            self.root.destroy()

    # ------------------------------------------------------------------
    class TextPopup:
        def __init__(self, parent, title, text):
            top = tk.Toplevel(parent)
            top.title(title)
            top.geometry("820x520")
            t = tk.Text(top, font=("Consolas", 10), wrap="none")
            vs = ttk.Scrollbar(top, orient="vertical", command=t.yview)
            t.configure(yscrollcommand=vs.set)
            bar = ttk.Frame(top)
            bar.pack(side="bottom", fill="x")
            vs.pack(side="right", fill="y")
            t.pack(fill="both", expand=True)
            t.insert("1.0", text)

            def save():
                p = filedialog.asksaveasfilename(parent=top, defaultextension=".txt")
                if p:
                    Path(p).write_text(t.get("1.0", "end"), encoding="utf-8")

            def copy():
                top.clipboard_clear()
                top.clipboard_append(t.get("1.0", "end"))
            ttk.Button(bar, text="Close", command=top.destroy).pack(side="right", padx=4, pady=4)
            ttk.Button(bar, text="Save…", command=save).pack(side="right")
            ttk.Button(bar, text="Copy", command=copy).pack(side="right", padx=4)

    # ------------------------------------------------------------------
    class ProxyWindow:
        """Developer tool: run ssh_capture_proxy from the GUI to log what Toolbox sends."""

        def __init__(self, app, target=""):
            self.app, self.proxy = app, None
            top = self.top = tk.Toplevel(app.root)
            top.title(f"{core.APP_NAME} - SSH Capture Proxy (developer)")
            top.geometry("900x560")
            top.protocol("WM_DELETE_WINDOW", self.close)
            f = ttk.Frame(top, padding=8)
            f.pack(fill="x")
            ttk.Label(f, text="Processor IP").grid(row=0, column=0, sticky="w")
            self.target = tk.StringVar(value=target)
            ips = sorted({d.ip for d in app.devices.values()},
                         key=lambda ip: tuple(int(x) for x in ip.split(".")) if ip.count(".") == 3 else (999,))
            ttk.Combobox(f, textvariable=self.target, values=ips, width=18).grid(row=0, column=1, padx=4)
            ttk.Label(f, text="SSH port").grid(row=0, column=2, sticky="w", padx=(10, 0))
            self.tport = tk.StringVar(value="22")
            ttk.Entry(f, textvariable=self.tport, width=6).grid(row=0, column=3, padx=4)
            ttk.Label(f, text="Toolbox connects to").grid(row=1, column=0, sticky="w", pady=(6, 0))
            self.listen = tk.StringVar(value="127.0.0.1")
            ttk.Entry(f, textvariable=self.listen, width=18).grid(row=1, column=1, padx=4, pady=(6, 0))
            ttk.Label(f, text="port").grid(row=1, column=2, sticky="w", padx=(10, 0), pady=(6, 0))
            self.lport = tk.StringVar(value="22")
            ttk.Entry(f, textvariable=self.lport, width=6).grid(row=1, column=3, padx=4, pady=(6, 0))
            self.btn = ttk.Button(f, text="▶ Start", command=self.toggle, width=12)
            self.btn.grid(row=0, column=4, rowspan=2, padx=12)
            ttk.Button(f, text="Open captures folder",
                       command=lambda: app._open_path(app._captures_dir())).grid(row=0, column=5, rowspan=2)
            ttk.Label(top, padding=(8, 0), foreground="#555", justify="left", text=(
                "In Toolbox, add an address book entry for the address above, connection type SSH, with your "
                "normal processor login.\nEverything Toolbox sends and receives is logged decrypted (passwords "
                "are not). Only use this on equipment you own or administer.")).pack(anchor="w")
            self.text = tk.Text(top, font=("Consolas", 9), bg="#111", fg="#ddd")
            self.text.pack(fill="both", expand=True, padx=8, pady=8)

        def _event(self, msg):  # called from proxy threads
            self.app.worker.ui(self._write, msg)

        def _write(self, msg):
            try:
                self.text.insert("end", msg + "\n")
                self.text.see("end")
            except tk.TclError:
                pass

        def toggle(self):
            if self.proxy:
                self.proxy.stop()
                self.proxy = None
                self.btn.config(text="▶ Start")
                return
            try:
                import ssh_capture_proxy as scp
            except SystemExit:
                messagebox.showerror("SSH Capture Proxy", "Needs paramiko:  pip install paramiko", parent=self.top)
                return
            except Exception as e:  # noqa: BLE001
                messagebox.showerror("SSH Capture Proxy", str(e), parent=self.top)
                return
            if not self.target.get().strip():
                messagebox.showinfo("SSH Capture Proxy", "Enter the processor IP.", parent=self.top)
                return
            try:
                p = scp.CaptureProxy(self.target.get().strip(), int(self.tport.get()), self.listen.get().strip(),
                                     int(self.lport.get()), self.app._captures_dir(), self._event,
                                     core.config_dir() / "proxy_host_key")
                p.start()
            except (OSError, ValueError) as e:
                messagebox.showerror("SSH Capture Proxy", str(e), parent=self.top)
                return
            self.proxy = p
            self.btn.config(text="■ Stop")

        def close(self):
            if self.proxy:
                self.proxy.stop()
            self.top.destroy()

    # ------------------------------------------------------------------
    class DeviceWindow:
        """Per-device control panel with a persistent console session."""

        def __init__(self, app: App, dev: Device):
            self.app, self.dev = app, dev
            self.session: core.ConsoleSession | None = None
            self.busy = False
            self.history: list[str] = []
            self.hist_idx = 0
            self.pending_reboot = False

            top = self.top = tk.Toplevel(app.root)
            top.title(f"{dev.hostname or dev.ip} - {dev.model} - {dev.ip}")
            top.geometry("1000x700")
            top.protocol("WM_DELETE_WINDOW", self.close)

            hdr = ttk.Frame(top, padding=8)
            hdr.pack(fill="x")
            self.hdr_var = tk.StringVar()
            ttk.Label(hdr, textvariable=self.hdr_var, font=("Segoe UI", 11, "bold")).pack(side="left")
            self.conn_var = tk.StringVar(value="Disconnected")
            ttk.Button(hdr, text="Disconnect", command=self.disconnect).pack(side="right")
            ttk.Button(hdr, text="Connect", command=self.connect).pack(side="right", padx=4)
            ttk.Button(hdr, text="Login…", command=self._login).pack(side="right")
            ttk.Button(hdr, text="Web UI", command=lambda: webbrowser.open(f"https://{dev.ip}/")).pack(
                side="right", padx=4)
            ttk.Label(hdr, textvariable=self.conn_var, foreground="#555").pack(side="right", padx=10)
            self.reboot_bar = ttk.Label(top, text="  ⚠ Settings changed that need a reboot to take effect.  ",
                                        background="#fff1d6")
            self._update_header()

            self.prog_frame = ttk.Frame(top, padding=(8, 0, 8, 2))
            self.prog_text = tk.StringVar()
            ttk.Label(self.prog_frame, textvariable=self.prog_text, width=60).pack(side="left")
            self.prog = ttk.Progressbar(self.prog_frame, mode="determinate", length=360)
            self.prog.pack(side="left", fill="x", expand=True, padx=6)
            self.nb = ttk.Notebook(top)
            self.nb.pack(fill="both", expand=True, padx=6, pady=6)
            self._build_info()
            self._build_settings()
            self._build_actions()
            self._build_console()
            self._build_files()
            self._build_debug()
            self.current: dict[str, str] = {}
            self._read_once = False
            self.connect()

        def _prog_show(self, text, total=0):
            self.prog_text.set(text)
            if not self.prog_frame.winfo_ismapped():
                self.prog_frame.pack(fill="x", before=self.nb)
            if total:
                self.prog.stop()
                self.prog.config(mode="determinate", maximum=total, value=0)
            else:
                self.prog.config(mode="indeterminate")
                self.prog.start(12)
            try:
                self.top.config(cursor="watch")
            except tk.TclError:
                pass

        def _prog_step(self, i, total, text):
            self.prog.config(mode="determinate", maximum=total, value=i)
            self.prog_text.set(text)

        def _prog_hide(self):
            self.prog.stop()
            self.prog_frame.pack_forget()
            try:
                self.top.config(cursor="")
            except tk.TclError:
                pass

        def _update_header(self):
            d = self.dev
            self.hdr_var.set(f"{d.hostname or '(no hostname)'}   {d.ip}   {d.model}   fw {d.firmware or '?'}   "
                             f"{d.mac}")

        # ---------- connection ----------
        def _login(self):
            if self.app.ensure_credentials(self.dev, force=True, parent=self.top):
                self.disconnect()
                self._read_once = False
                self.connect()

        def connect(self, then=None):
            if self.session:
                if then:
                    then()
                return
            if not self.app.ensure_credentials(self.dev, parent=self.top):
                return
            self.conn_var.set("Connecting…")
            self._prog_show(f"Connecting to {self.dev.ip}…")

            def work():
                return core.open_session(self.dev, self.app.creds, self.app.settings, self.app.profile)

            def ok(sess):
                self.session = sess
                self._prog_hide()
                self.conn_var.set(f"Connected via {sess.protocol.upper()}  (prompt {sess.prompt}>)")
                self._con_write(sess.banner.strip() + "\n", "dim")
                if not self._read_once:
                    self._read_once = True
                    self._load_all(then)
                elif then:
                    then()

            def err(e):
                self._prog_hide()
                self.conn_var.set("Disconnected")
                self._con_write(f"[connect failed] {e}\n", "err")
                if "login failed" in str(e).lower():
                    if messagebox.askyesno("Login failed", f"{e}\n\nEnter different credentials?", parent=self.top):
                        self._login()
                else:
                    messagebox.showerror("Connect", str(e), parent=self.top)
            self.app.worker.run(work, ok, err)

        def disconnect(self):
            if self.session:
                s, self.session = self.session, None
                threading.Thread(target=s.close, daemon=True).start()
            self.conn_var.set("Disconnected")

        def close(self):
            self._watch_stop_now()
            self.disconnect()
            self.app.device_windows.pop(self.dev.key, None)
            try:
                self.top.destroy()
            except tk.TclError:
                pass

        def run(self, commands: list[tuple[str, dict]], on_done=None, log_kind="command", label=None):
            """commands: [(cmd, {"drops": bool, "answer": str|None, "log": bool})]"""
            if self.busy:
                messagebox.showinfo("Busy", "Wait for the current command to finish.", parent=self.top)
                return
            if not self.session:
                self.connect(then=lambda: self.run(commands, on_done, log_kind, label))
                return
            self.busy = True
            sess = self.session
            n = len(commands)
            show_bar = label is not None or n > 1
            if show_bar:
                self._prog_show(label or f"Running {n} commands…", total=n)
            ui = self.app.worker.ui

            def work():
                results = []
                for i, (cmd, opt) in enumerate(commands):
                    if show_bar:
                        ui(self._prog_step, i, n, f"{label or 'Running'}  ({i + 1}/{n})  {cmd}")
                    try:
                        r = sess.run(cmd, expect_prompt=not opt.get("drops"), answer=opt.get("answer"))
                    except core.ConsoleError as e:
                        if opt.get("drops"):  # connection dropping is the expected outcome
                            r = core.CommandResult(cmd, "(connection closed by device - expected)", True)
                            results.append(r)
                            if opt.get("log", True):
                                self.app.log.add(self.dev, cmd, True, r.output, log_kind)
                            break
                        r = core.CommandResult(cmd, str(e), False)
                        results.append(r)
                        if opt.get("log", True):
                            self.app.log.add(self.dev, cmd, r.ok, r.output, log_kind)
                        raise _Partial(results) from e
                    results.append(r)
                    if opt.get("log", True):
                        self.app.log.add(self.dev, cmd, r.ok, r.output, log_kind)
                    if opt.get("drops"):
                        break
                    if not r.ok and opt.get("stop_on_error", True):
                        break
                return results

            def ok(results):
                self.busy = False
                if show_bar:
                    self._prog_hide()
                for r in results:
                    self._con_write(f"{sess.prompt}> {r.command}\n", "cmd")
                    self._con_write((r.output or "") + "\n", None if r.ok else "err")
                if any(opt.get("drops") for _, opt in commands[:len(results)]):
                    self.disconnect()
                    self.pending_reboot = False
                    self.reboot_bar.pack_forget()
                if on_done:
                    on_done(results)

            def err(e):
                self.busy = False
                if show_bar:
                    self._prog_hide()
                partial = e.results if isinstance(e, _Partial) else []
                for r in partial:
                    self._con_write(f"{sess.prompt}> {r.command}\n{r.output}\n", "err")
                self.disconnect()
                if not any(opt.get("drops") for _, opt in commands):
                    self._con_write(f"[connection lost] {e.__cause__ or e}\n", "err")
                if on_done:
                    on_done(partial)
            self.app.worker.run(work, ok, err)

        # ---------- info tab ----------
        def _build_info(self):
            f = ttk.Frame(self.nb, padding=6)
            self.nb.add(f, text="Info")
            left = ttk.Frame(f)
            left.pack(side="left", fill="y")
            self.info_list = tk.Listbox(left, width=24, exportselection=False)
            for k in self.app.profile.get("info", {}):
                self.info_list.insert("end", k)
            self.info_list.pack(fill="y", expand=True)
            self.info_list.bind("<<ListboxSelect>>", lambda e: self._info_one())
            ttk.Button(left, text="Get ALL info", command=self._info_all).pack(fill="x", pady=(6, 2))
            ttk.Button(left, text="Save as report…", command=self._info_save).pack(fill="x")
            self.info_text = tk.Text(f, font=("Consolas", 10), wrap="none")
            vs = ttk.Scrollbar(f, orient="vertical", command=self.info_text.yview)
            self.info_text.configure(yscrollcommand=vs.set)
            vs.pack(side="right", fill="y")
            self.info_text.pack(fill="both", expand=True, padx=(6, 0))
            self.info_text.tag_configure("h", font=("Consolas", 10, "bold"), foreground="#1f4e9c")

        def _info_show(self, results):
            self.info_text.delete("1.0", "end")
            labels = {v: k for k, v in self.app.profile.get("info", {}).items()}
            for r in results:
                self.info_text.insert("end", f"--- {labels.get(r.command, r.command)}  ({r.command})\n", "h")
                self.info_text.insert("end", (r.output or "").strip() + "\n\n")
            res_map = {labels.get(r.command, r.command): r for r in results}
            App._update_from_info(self.dev, res_map)
            self._update_header()
            self.app.refresh_tree()

        def _info_one(self):
            sel = self.info_list.curselection()
            if sel:
                label = self.info_list.get(sel[0])
                cmd = self.app.profile["info"][label]
                self.run([(cmd, {"log": False, "stop_on_error": False})], self._info_show)

        def _info_all(self):
            cmds = [(c, {"log": False, "stop_on_error": False}) for c in self.app.profile.get("info", {}).values()]
            self.run(cmds, self._info_show, label="Getting device info")

        def _info_save(self):
            p = filedialog.asksaveasfilename(parent=self.top, defaultextension=".txt",
                                             initialdir=core.config_dir() / "reports",
                                             initialfile=f"{self.dev.hostname or self.dev.ip}_"
                                                         f"{time.strftime('%Y%m%d_%H%M')}.txt")
            if p:
                Path(p).write_text(f"{self.hdr_var.get()}\n\n" + self.info_text.get("1.0", "end"), encoding="utf-8")

        # ---------- settings tab ----------
        def _build_settings(self):
            outer = ttk.Frame(self.nb)
            self.nb.add(outer, text="Settings")
            canvas = tk.Canvas(outer, highlightthickness=0)
            vs = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
            f = ttk.Frame(canvas, padding=8)
            f.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
            canvas.create_window((0, 0), window=f, anchor="nw")
            canvas.configure(yscrollcommand=vs.set)
            vs.pack(side="right", fill="y")
            canvas.pack(fill="both", expand=True)

            rb = ttk.Frame(f)
            rb.pack(fill="x", pady=(0, 6))
            ttk.Button(rb, text="⟳ Read current values from device", command=self._read_current).pack(side="left")
            self.read_status = tk.StringVar(value="Values load automatically after connecting.")
            ttk.Label(rb, textvariable=self.read_status, foreground="#555").pack(side="left", padx=8)
            self.dev_vars: dict[str, tuple] = {}

            # Network wizard: ordered, validated, one click
            nw = ttk.LabelFrame(f, text="Network wizard", padding=8)
            nw.pack(fill="x", pady=(0, 8))
            self.nw_mode = tk.StringVar(value="static")
            ttk.Radiobutton(nw, text="DHCP", value="dhcp", variable=self.nw_mode).grid(row=0, column=0, sticky="w")
            ttk.Radiobutton(nw, text="Static", value="static", variable=self.nw_mode).grid(row=0, column=1,
                                                                                           sticky="w")
            self.nw = {}
            for i, (k, lbl) in enumerate((("hostname", "Hostname"), ("ip", "IP address"), ("mask", "Subnet mask"),
                                          ("gateway", "Gateway"), ("dns", "DNS server (optional)"))):
                ttk.Label(nw, text=lbl).grid(row=i + 1, column=0, sticky="w", pady=2)
                v = tk.StringVar(value={"hostname": self.dev.hostname, "ip": self.dev.ip}.get(k, ""))
                ttk.Entry(nw, textvariable=v, width=24).grid(row=i + 1, column=1, sticky="w", padx=6)
                self.nw[k] = v
            self.nw_reboot = tk.BooleanVar(value=True)
            ttk.Checkbutton(nw, text="Reboot after applying", variable=self.nw_reboot).grid(row=6, column=1,
                                                                                         sticky="w")
            ttk.Button(nw, text="Apply network settings…", command=self._apply_network).grid(row=7, column=1,
                                                                                         sticky="w", pady=4)

            groups: dict[str, ttk.LabelFrame] = {}
            for s in self.app.profile.get("settings", []):
                g = s.get("group", "Other")
                if g not in groups:
                    groups[g] = ttk.LabelFrame(f, text=g, padding=8)
                    groups[g].pack(fill="x", pady=(0, 8))
                lf = groups[g]
                r = len(lf.grid_slaves()) // 3
                ttk.Label(lf, text=s.get("label", s["key"]) + (" *" if s.get("reboot") else ""),
                          width=38).grid(row=r, column=0, sticky="w", pady=2)
                v = tk.StringVar()
                widget = None
                if s.get("novalue"):
                    ttk.Label(lf, text="").grid(row=r, column=1)
                elif s.get("list_cmd"):
                    widget = ttk.Combobox(lf, textvariable=v, values=[], width=44)
                    widget.grid(row=r, column=1, sticky="w", padx=6)
                elif s.get("choices"):
                    ttk.Combobox(lf, textvariable=v, values=s["choices"], width=22,
                                 state="readonly").grid(row=r, column=1, sticky="w", padx=6)
                else:
                    ttk.Entry(lf, textvariable=v, width=24).grid(row=r, column=1, sticky="w", padx=6)
                self.dev_vars[s["key"]] = (v, widget, s)
                ttk.Button(lf, text="Run" if s.get("novalue") else "Apply",
                           command=lambda s=s, v=v: self._apply_setting(s, v.get().strip())).grid(
                    row=r, column=2, padx=4)
            ttk.Label(f, text="* needs a reboot to take effect.  Commands come from Settings → Command profile.",
                      foreground="#666").pack(anchor="w")

        def _load_all(self, then=None):
            """First load after connecting: Info tab + current settings in one pass."""
            prof = self.app.profile
            info_cmds = list(prof.get("info", {}).values())
            cmds = list(dict.fromkeys(info_cmds + core.read_commands(prof)))
            self.read_status.set("Loading…")

            def done(results):
                info_set = set(info_cmds)
                self._info_show([r for r in results if r.command in info_set])
                self._apply_read(results)
                self.app.status.set(f"{self.dev.hostname or self.dev.ip}: loaded {len(results)} items.")
                if then:
                    then()
            self.run([(c, {"log": False, "stop_on_error": False}) for c in cmds], done,
                     label=f"Loading {self.dev.hostname or self.dev.ip}")

        def _read_current(self):
            prof = self.app.profile
            cmds = core.read_commands(prof)
            if not cmds:
                self.read_status.set("No read commands in the command profile.")
                return
            self.read_status.set("Reading current values…")
            self.run([(c, {"log": False, "stop_on_error": False}) for c in cmds], self._apply_read,
                     label="Reading current values")

        def _apply_read(self, results):
            prof = self.app.profile
            outputs = {r.command: r.output for r in results if r.ok}
            cur = core.parse_current(outputs, prof)
            read_set = set(core.read_commands(prof))
            failed = [r.command for r in results if not r.ok and r.command in read_set]
            for key, (var, widget, s) in self.dev_vars.items():
                if s.get("list_cmd") and widget is not None:
                    items = core.parse_list(outputs.get(s["list_cmd"], ""), s.get("list_regex", ""))
                    widget["values"] = [f"{n}  {d}" for n, d in items]
                    if key in cur:
                        cur[key] = core.match_list_item(cur[key], items) or cur[key]
                if key in cur and not key.startswith("dns_remove"):
                    var.set(cur[key])
            self.current = cur
            # network wizard
            if cur.get("dhcp"):
                self.nw_mode.set("dhcp" if cur["dhcp"] == "ON" else "static")
            for k_w, k_s in (("hostname", "hostname"), ("ip", "ip"), ("mask", "mask"),
                             ("gateway", "gateway"), ("dns", "dns_add")):
                if cur.get(k_s):
                    self.nw[k_w].set(cur[k_s])
            if cur.get("hostname") and cur["hostname"] != self.dev.hostname:
                self.dev.hostname = cur["hostname"]
                self._update_header()
                self.app.refresh_tree()
            msg = f"Read {len(cur)} value(s) at {time.strftime('%H:%M:%S')}."
            if failed:
                msg += "  Not supported here: " + ", ".join(failed)
            self.read_status.set(msg)

        def _mark_reboot(self):
            if not self.pending_reboot:
                self.pending_reboot = True
                self.reboot_bar.pack(fill="x", before=self.nb)

        def _apply_setting(self, s: dict, value: str):
            if not s.get("novalue"):
                if not value:
                    messagebox.showinfo("Setting", "Enter a value first.", parent=self.top)
                    return
                err = core.validate_value(s.get("validate"), value)
                if err:
                    messagebox.showerror("Invalid value", err, parent=self.top)
                    return
            if s.get("list_cmd") and value:
                m = re.match(r"\s*(\d{1,3})\b", value)
                if not m:
                    messagebox.showerror("Setting", "Pick an entry from the list (it starts with a number).",
                                         parent=self.top)
                    return
                value = m.group(1)
            if not s.get("novalue") and self.current.get(s["key"], "").split("  ")[0] == value:
                if not messagebox.askyesno("No change", f"The device already reports '{value}'. Send anyway?",
                                           parent=self.top):
                    return
            cmd = s["cmd"].replace("{value}", value)
            if not messagebox.askyesno("Apply setting", f"Send to {self.dev.ip}:\n\n    {cmd}", parent=self.top):
                return

            def done(results):
                if results and results[-1].ok:
                    if not s.get("novalue"):
                        self.current[s["key"]] = value
                    if s.get("reboot"):
                        self._mark_reboot()
                    if s["key"] == "hostname":
                        self.dev.hostname = value
                        self._update_header()
                        self.app.refresh_tree()
                elif results:
                    messagebox.showerror("Setting failed", results[-1].output or "No response", parent=self.top)
            self.run([(cmd, {"log": True})], done, "setting")

        def _apply_network(self):
            p = {s["key"]: s["cmd"] for s in self.app.profile.get("settings", [])}
            v = {k: var.get().strip() for k, var in self.nw.items()}
            cmds = []
            if v["hostname"] and v["hostname"] != self.dev.hostname:
                e = core.validate_value("hostname", v["hostname"])
                if e:
                    messagebox.showerror("Hostname", e, parent=self.top)
                    return
                cmds.append(p["hostname"].replace("{value}", v["hostname"]))
            if self.nw_mode.get() == "dhcp":
                cmds.append(p["dhcp"].replace("{value}", "ON"))
            else:
                for k in ("ip", "mask", "gateway"):
                    e = core.validate_value("ipv4", v[k])
                    if e:
                        messagebox.showerror("Network", f"{k}: {e}", parent=self.top)
                        return
                import ipaddress as _ip
                net = _ip.IPv4Network(f"{v['ip']}/{v['mask']}", strict=False)
                if _ip.IPv4Address(v["gateway"]) not in net:
                    if not messagebox.askyesno("Gateway", "The gateway is not inside that subnet. Continue anyway?",
                                               parent=self.top):
                        return
                cmds.append(p["dhcp"].replace("{value}", "OFF"))
                cmds.append(p["ip"].replace("{value}", v["ip"]))
                cmds.append(p["mask"].replace("{value}", v["mask"]))
                cmds.append(p["gateway"].replace("{value}", v["gateway"]))
            if v["dns"]:
                e = core.validate_value("ipv4", v["dns"])
                if e:
                    messagebox.showerror("DNS", e, parent=self.top)
                    return
                cmds.append(p["dns_add"].replace("{value}", v["dns"]))
            if not cmds:
                messagebox.showinfo("Network", "Nothing to change.", parent=self.top)
                return
            reboot = self.nw_reboot.get()
            msg = "Send these commands?\n\n    " + "\n    ".join(cmds)
            if reboot:
                msg += "\n    REBOOT"
            if self.nw_mode.get() == "static" and v["ip"] != self.dev.ip:
                msg += f"\n\nThe device will move to {v['ip']}. Make sure this PC can reach that subnet."
            if not messagebox.askyesno("Apply network settings", msg, icon="warning", parent=self.top):
                return
            seq = [(c, {"log": True}) for c in cmds]
            if reboot:
                seq.append(("REBOOT", {"log": True, "drops": True}))

            def done(results):
                if len(results) == len(seq) and all(r.ok for r in results):
                    if v["hostname"]:
                        self.dev.hostname = v["hostname"]
                        self._update_header()
                        self.app.refresh_tree()
                    if not reboot:
                        self._mark_reboot()
                    messagebox.showinfo("Network", "Network settings sent." +
                                        (" Device is rebooting - run discovery in a minute." if reboot else ""),
                                        parent=self.top)
                    if self.nw_mode.get() == "static" and reboot:
                        self.dev.ip = v["ip"]
                        self.app.refresh_tree()
                else:
                    bad = next((r for r in results if not r.ok), None)
                    messagebox.showerror("Network", f"Stopped at: {bad.command if bad else '?'}\n\n"
                                                    f"{bad.output if bad else ''}", parent=self.top)
            self.run(seq, done, "network")

        # ---------- actions tab ----------
        def _build_actions(self):
            f = ttk.Frame(self.nb, padding=10)
            self.nb.add(f, text="Actions")
            for a in self.app.profile.get("actions", []):
                style = "Danger.TButton" if a.get("confirm") == "danger" else "TButton"
                ttk.Button(f, text=a["label"], style=style, width=32,
                           command=lambda a=a: self._action(a)).pack(anchor="w", pady=3)
            ttk.Separator(f).pack(fill="x", pady=10)
            ttk.Label(f, text="Quick tools").pack(anchor="w")
            row = ttk.Frame(f)
            row.pack(anchor="w", pady=4)
            ttk.Button(row, text="Ping", command=self._ping).pack(side="left")
            ttk.Button(row, text="Port scan", command=self._ports).pack(side="left", padx=4)
            ttk.Button(row, text="TIMEZONE LIST", command=lambda: self._quick("TIMEZONE LIST")).pack(side="left")
            ttk.Button(row, text="HELP", command=lambda: self._quick("HELP")).pack(side="left", padx=4)
            self.act_text = tk.Text(f, height=14, font=("Consolas", 10))
            self.act_text.pack(fill="both", expand=True, pady=6)

        def _act_out(self, s):
            self.act_text.insert("end", s + "\n")
            self.act_text.see("end")

        def _quick(self, cmd):
            self.run([(cmd, {"log": False, "stop_on_error": False})],
                     lambda res: [self._act_out(f"> {r.command}\n{r.output}") for r in res])

        def _action(self, a):
            if a.get("confirm") == "danger":
                ans = simpledialog.askstring("Dangerous action",
                                             f"{a['label']} on {self.dev.hostname or self.dev.ip}.\n"
                                             f"Type the device IP ({self.dev.ip}) to confirm:", parent=self.top)
                if ans != self.dev.ip:
                    return
            elif a.get("confirm") and not messagebox.askyesno(
                    a["label"], f"{a['label']} on {self.dev.hostname or self.dev.ip}?", parent=self.top):
                return
            cmd = a["cmd"].replace("{now}", core.pc_time(self.app.profile))
            self.run([(cmd, {"drops": a.get("drops_connection", False), "answer": a.get("answer"),
                                  "log": True})],
                     lambda res: [self._act_out(f"> {r.command}  [{'OK' if r.ok else 'FAILED'}]\n{r.output}")
                                  for r in res], "action")

        def _ping(self):
            self.app.worker.run(lambda: core.ping(self.dev.ip),
                                lambda ok: self._act_out(f"ping {self.dev.ip}: {'reply' if ok else 'no reply'}"))

        def _ports(self):
            self.app.worker.run(lambda: core.port_scan(self.dev.ip),
                                lambda res: self._act_out("\n".join(f"{'OPEN  ' if v else 'closed'} {k}"
                                                                    for k, v in res.items())))

        # ---------- console tab ----------
        def _build_console(self):
            f = ttk.Frame(self.nb, padding=6)
            self.nb.add(f, text="Console")
            self.con = tk.Text(f, font=("Consolas", 10), bg="#111", fg="#ddd", insertbackground="#ddd",
                               wrap="char")
            vs = ttk.Scrollbar(f, orient="vertical", command=self.con.yview)
            self.con.configure(yscrollcommand=vs.set)
            self.con.tag_configure("cmd", foreground="#7fd1ff")
            self.con.tag_configure("err", foreground="#ff7b7b")
            self.con.tag_configure("dim", foreground="#888")
            bar = ttk.Frame(f)
            bar.pack(side="bottom", fill="x", pady=(6, 0))
            vs.pack(side="right", fill="y")
            self.con.pack(fill="both", expand=True)
            self.con_entry = ttk.Entry(bar, font=("Consolas", 10))
            self.con_entry.pack(side="left", fill="x", expand=True)
            self.con_entry.bind("<Return>", lambda e: self._con_send())
            self.con_entry.bind("<Up>", lambda e: self._hist(-1))
            self.con_entry.bind("<Down>", lambda e: self._hist(1))
            self.con_log = tk.BooleanVar(value=True)
            ttk.Checkbutton(bar, text="Log", variable=self.con_log).pack(side="left", padx=4)
            ttk.Button(bar, text="Send", command=self._con_send).pack(side="left")
            ttk.Button(bar, text="Clear", command=lambda: self.con.delete("1.0", "end")).pack(side="left", padx=4)
            ttk.Button(bar, text="Save…", command=self._con_save).pack(side="left")

        def _con_write(self, s, tag=None):
            self.con.insert("end", s, tag)
            self.con.see("end")

        def _con_send(self):
            cmd = self.con_entry.get().strip()
            if not cmd:
                return
            self.history.append(cmd)
            self.hist_idx = len(self.history)
            self.con_entry.delete(0, "end")
            drops = cmd.upper() in ("REBOOT", "RESTORE", "BYE")
            if drops and not messagebox.askyesno("Confirm", f"Send {cmd}? The connection will drop.",
                                                 parent=self.top):
                return
            self.run([(cmd, {"log": self.con_log.get(), "drops": drops, "stop_on_error": False})],
                     None, "console")

        def _hist(self, d):
            if not self.history:
                return "break"
            self.hist_idx = max(0, min(len(self.history), self.hist_idx + d))
            self.con_entry.delete(0, "end")
            if self.hist_idx < len(self.history):
                self.con_entry.insert(0, self.history[self.hist_idx])
            return "break"

        def _con_save(self):
            p = filedialog.asksaveasfilename(parent=self.top, defaultextension=".txt",
                                             initialfile=f"{self.dev.hostname or self.dev.ip}_console.txt")
            if p:
                Path(p).write_text(self.con.get("1.0", "end"), encoding="utf-8")

        # ---------- debug tab ----------
        def _build_debug(self):
            dbg = self.app.profile.get("debug", core.DEFAULT_PROFILE["debug"])
            self.dbg_cfg = dbg
            f = ttk.Frame(self.nb, padding=6)
            self.nb.add(f, text="Debug")
            top = ttk.Frame(f)
            top.pack(fill="x")
            ttk.Label(top, text="Program slot:").pack(side="left")
            self.dbg_slot = tk.StringVar(value="1")
            ttk.Spinbox(top, from_=1, to=10, width=4, textvariable=self.dbg_slot).pack(side="left", padx=(4, 10))
            ttk.Button(top, text="Program info", command=self._dbg_prog_info).pack(side="left")
            ttk.Button(top, text="IP table", command=self._dbg_ip_table).pack(side="left", padx=4)
            ttk.Button(top, text="Error log", command=self._dbg_errlog).pack(side="left")
            ttk.Button(top, text="Restart program", command=lambda: self._dbg_prog_cmd("restart_program")).pack(
                side="left", padx=(16, 4))
            ttk.Button(top, text="Stop program", style="Danger.TButton",
                       command=lambda: self._dbg_prog_cmd("stop_program")).pack(side="left")
            ttk.Button(top, text="🔍 Signal Debugger (.sig)…", command=self._open_sig_debugger).pack(
                side="right")

            self.dbg_nb = ttk.Notebook(f)
            self.dbg_nb.pack(fill="both", expand=True, pady=(6, 0))

            # Program info
            pi = ttk.Frame(self.dbg_nb)
            self.dbg_nb.add(pi, text="Program")
            self.dbg_prog_text = tk.Text(pi, font=("Consolas", 10), wrap="none")
            self.dbg_prog_text.pack(fill="both", expand=True)

            # IP table
            ipf = ttk.Frame(self.dbg_nb)
            self.dbg_nb.add(ipf, text="IP Table")
            self.dbg_ipt = ttk.Treeview(ipf, columns=("ipid", "type", "status", "rest"), show="headings")
            for c, t, w in (("ipid", "IP ID", 60), ("type", "Type", 80), ("status", "Status", 80),
                            ("rest", "Device / Address", 500)):
                self.dbg_ipt.heading(c, text=t)
                self.dbg_ipt.column(c, width=w, stretch=c == "rest")
            self.dbg_ipt.tag_configure("off", foreground="#b00020")
            self.dbg_ipt.tag_configure("on", foreground="#1b7a1b")
            self.dbg_ipt.pack(fill="both", expand=True)
            self.dbg_ipt_sum = tk.StringVar()
            ttk.Label(ipf, textvariable=self.dbg_ipt_sum).pack(anchor="w")
            self.dbg_ipt_raw = tk.Text(ipf, height=5, font=("Consolas", 9))
            self.dbg_ipt_raw.pack(fill="x")

            # Error log
            ef = ttk.Frame(self.dbg_nb)
            self.dbg_nb.add(ef, text="Error Log")
            eb = ttk.Frame(ef)
            eb.pack(fill="x")
            ttk.Label(eb, text="Show:").pack(side="left")
            self.dbg_err_filter = tk.StringVar(value="All")
            cb = ttk.Combobox(eb, textvariable=self.dbg_err_filter, width=16, state="readonly",
                              values=["All", "Errors", "Errors + Warnings"])
            cb.pack(side="left", padx=4)
            cb.bind("<<ComboboxSelected>>", lambda e: self._dbg_err_render())
            ttk.Label(eb, text="Search:").pack(side="left", padx=(8, 2))
            self.dbg_err_search = tk.StringVar()
            se = ttk.Entry(eb, textvariable=self.dbg_err_search, width=24)
            se.pack(side="left")
            se.bind("<Return>", lambda e: self._dbg_err_render())
            self.dbg_follow = tk.BooleanVar(value=False)
            ttk.Checkbutton(eb, text="Follow (every 10 s)", variable=self.dbg_follow,
                            command=self._dbg_follow_tick).pack(side="left", padx=10)
            ttk.Button(eb, text="Save…", command=lambda: self._save_text(self.dbg_err_text, "errlog")).pack(
                side="right")
            self.dbg_err_text = tk.Text(ef, font=("Consolas", 10), wrap="none")
            evs = ttk.Scrollbar(ef, orient="vertical", command=self.dbg_err_text.yview)
            self.dbg_err_text.configure(yscrollcommand=evs.set)
            evs.pack(side="right", fill="y")
            self.dbg_err_text.pack(fill="both", expand=True)
            for tag, col in (("error", "#b00020"), ("warning", "#b36b00"), ("notice", "#1f4e9c"),
                             ("info", "#333333")):
                self.dbg_err_text.tag_configure(tag, foreground=col)
            self.dbg_err_text.tag_configure("new", background="#fff6c2")
            self.dbg_err_lines: list[str] = []
            self.dbg_err_seen: set[str] = set()

            # Watch
            wf = ttk.Frame(self.dbg_nb)
            self.dbg_nb.add(wf, text="Watch")
            left = ttk.Frame(wf)
            left.pack(side="left", fill="y", padx=(0, 6))
            ttk.Label(left, text="Commands to poll:").pack(anchor="w")
            self.watch_vars = []
            for w in dbg.get("watch", []):
                v = tk.BooleanVar(value=w.get("cmd") in ("UPTIME", "ERR"))
                ttk.Checkbutton(left, text=f"{w.get('label')}  ({w.get('cmd')})", variable=v).pack(anchor="w")
                self.watch_vars.append((w, v))
            ttk.Label(left, text="Extra commands (one per line),\ne.g. your SIMPL# console commands:").pack(
                anchor="w", pady=(8, 0))
            self.watch_extra = tk.Text(left, height=5, width=32, font=("Consolas", 9))
            self.watch_extra.pack(fill="x")
            r = ttk.Frame(left)
            r.pack(fill="x", pady=6)
            ttk.Label(r, text="Every").pack(side="left")
            self.watch_interval = tk.StringVar(value="5")
            ttk.Spinbox(r, from_=1, to=600, width=5, textvariable=self.watch_interval).pack(side="left", padx=4)
            ttk.Label(r, text="s").pack(side="left")
            self.watch_only_changes = tk.BooleanVar(value=True)
            ttk.Checkbutton(left, text="Only print when output changes", variable=self.watch_only_changes).pack(
                anchor="w")
            self.watch_btn = ttk.Button(left, text="▶ Start watching", command=self._watch_toggle)
            self.watch_btn.pack(fill="x", pady=4)
            ttk.Button(left, text="Clear", command=lambda: self.watch_text.delete("1.0", "end")).pack(fill="x")
            ttk.Button(left, text="Save…", command=lambda: self._save_text(self.watch_text, "watch")).pack(
                fill="x", pady=2)
            ttk.Label(left, text="Watch uses its own connection,\nso the other tabs stay usable.",
                      foreground="#666").pack(anchor="w", pady=(8, 0))
            self.watch_text = tk.Text(wf, font=("Consolas", 10), wrap="none", bg="#111", fg="#ddd")
            wvs = ttk.Scrollbar(wf, orient="vertical", command=self.watch_text.yview)
            self.watch_text.configure(yscrollcommand=wvs.set)
            wvs.pack(side="right", fill="y")
            self.watch_text.pack(fill="both", expand=True)
            self.watch_text.tag_configure("hdr", foreground="#7fd1ff")
            self.watch_text.tag_configure("chg", foreground="#111", background="#ffd84d")
            self.watch_text.tag_configure("err", foreground="#ff7b7b")
            self.watch_stop: threading.Event | None = None

        def _open_sig_debugger(self):
            def get_sftp():
                if isinstance(self.session, core.SSHSession):
                    return self.session.sftp()
                return None
            self.app.open_signal_debugger(self.dev.ip, f"{self.dev.hostname or self.dev.ip}", get_sftp)

        def _slot_cmd(self, key):
            try:
                slot = str(int(self.dbg_slot.get()))
            except ValueError:
                slot = "1"
            return self.dbg_cfg.get(key, core.DEFAULT_PROFILE["debug"][key]).replace("{slot}", slot)

        def _save_text(self, widget, name):
            p = filedialog.asksaveasfilename(parent=self.top, defaultextension=".txt",
                                             initialfile=f"{self.dev.hostname or self.dev.ip}_{name}_"
                                                         f"{time.strftime('%Y%m%d_%H%M')}.txt")
            if p:
                Path(p).write_text(widget.get("1.0", "end"), encoding="utf-8")

        def _dbg_prog_info(self):
            cmd = self._slot_cmd("program_info")

            def done(res):
                self.dbg_prog_text.delete("1.0", "end")
                for r in res:
                    self.dbg_prog_text.insert("end", f"> {r.command}\n{r.output}\n")
                self.dbg_nb.select(0)
            self.run([(cmd, {"log": False, "stop_on_error": False})], done)

        def _dbg_ip_table(self):
            cmd = self._slot_cmd("ip_table")

            def done(res):
                out = res[0].output if res else ""
                rows = core.parse_ip_table(out)
                self.dbg_ipt.delete(*self.dbg_ipt.get_children())
                for row in rows:
                    self.dbg_ipt.insert("", "end", values=(row["ipid"], row["type"], row["status"], row["rest"]),
                                        tags=["on" if row["status"] == "ONLINE" else "off"])
                off = sum(1 for r in rows if r["status"] != "ONLINE")
                self.dbg_ipt_sum.set(f"{len(rows)} entries, {off} offline" if rows
                                     else "Could not parse a table - raw output below.")
                self.dbg_ipt_raw.delete("1.0", "end")
                self.dbg_ipt_raw.insert("1.0", out)
                self.dbg_nb.select(1)
            self.run([(cmd, {"log": False, "stop_on_error": False})], done)

        def _dbg_errlog(self, quiet=False):
            cmd = self.dbg_cfg.get("error_log", "ERR")

            def done(res):
                out = res[0].output if res else ""
                self.dbg_err_lines = [ln for ln in out.splitlines() if ln.strip()]
                self._dbg_err_render()
                if not quiet:
                    self.dbg_nb.select(2)
            self.run([(cmd, {"log": False, "stop_on_error": False})], done)

        def _dbg_err_render(self):
            flt = self.dbg_err_filter.get()
            q = self.dbg_err_search.get().strip().lower()
            t = self.dbg_err_text
            t.delete("1.0", "end")
            first_load = not self.dbg_err_seen
            counts = {"error": 0, "warning": 0}
            for ln in self.dbg_err_lines:
                kind = core.classify_log_line(ln)
                if kind in counts:
                    counts[kind] += 1
                if flt == "Errors" and kind != "error":
                    continue
                if flt == "Errors + Warnings" and kind not in ("error", "warning"):
                    continue
                if q and q not in ln.lower():
                    continue
                tags = [kind] + (["new"] if not first_load and ln not in self.dbg_err_seen else [])
                t.insert("end", ln + "\n", tags)
            self.dbg_err_seen.update(self.dbg_err_lines)
            t.see("end")
            self.app.status.set(f"{self.dev.hostname or self.dev.ip}: {counts['error']} error(s), "
                                f"{counts['warning']} warning(s) in log.")

        def _dbg_follow_tick(self):
            if not self.dbg_follow.get() or not self.top.winfo_exists():
                return
            if not self.busy and self.session:
                self._dbg_errlog(quiet=True)
            self.top.after(10000, self._dbg_follow_tick)

        def _dbg_prog_cmd(self, key):
            cmd = self._slot_cmd(key)
            what = "Restart" if key == "restart_program" else "STOP"
            if not messagebox.askyesno(f"{what} program", f"{what} the program on {self.dev.hostname or self.dev.ip}?"
                                       f"\n\n    {cmd}", icon="warning", parent=self.top):
                return
            self.run([(cmd, {"log": True})],
                     lambda res: self.dbg_prog_text.insert("end", "".join(f"> {r.command}\n{r.output}\n"
                                                                          for r in res)), "program")

        # watch (separate session in a background thread)
        def _watch_toggle(self):
            if self.watch_stop:
                self._watch_stop_now()
                return
            cmds = [w["cmd"] for w, v in self.watch_vars if v.get()]
            cmds += [ln.strip() for ln in self.watch_extra.get("1.0", "end").splitlines() if ln.strip()]
            danger = [c for c in cmds if c.split()[0].upper() in ("REBOOT", "RESTORE", "PROGRESET", "STOPPROG",
                                                                    "CLEARERR", "BYE")]
            if danger:
                messagebox.showerror("Watch", "These commands change the device and can't be polled:\n  "
                                     + "\n  ".join(danger), parent=self.top)
                return
            if not cmds:
                messagebox.showinfo("Watch", "Tick at least one command.", parent=self.top)
                return
            try:
                interval = max(1.0, float(self.watch_interval.get()))
            except ValueError:
                interval = 5.0
            only_changes = self.watch_only_changes.get()
            stop = self.watch_stop = threading.Event()
            self.watch_btn.config(text="■ Stop watching")
            app, dev = self.app, self.dev
            ui = app.worker.ui

            def loop():
                sess = None
                last: dict[str, str] = {}
                try:
                    sess = core.open_session(dev, app.creds, app.settings, app.profile)
                    ui(self._watch_write, f"[{time.strftime('%H:%M:%S')}] watching {len(cmds)} command(s) "
                                          f"every {interval:g}s via {sess.protocol.upper()}\n", "hdr")
                    while not stop.is_set():
                        for c in cmds:
                            if stop.is_set():
                                break
                            r = sess.run(c)
                            prev = last.get(c)
                            last[c] = r.output
                            if only_changes and prev == r.output:
                                continue
                            ui(self._watch_block, c, r.output, prev, r.ok)
                        stop.wait(interval)
                except Exception as e:  # noqa: BLE001
                    ui(self._watch_write, f"[watch stopped] {e}\n", "err")
                finally:
                    if sess:
                        sess.close()
                    ui(self._watch_ended, stop)
            threading.Thread(target=loop, daemon=True).start()

        def _watch_block(self, cmd, out, prev, ok):
            self._watch_write(f"[{time.strftime('%H:%M:%S')}] {cmd}\n", "hdr")
            old = set((prev or "").splitlines())
            for ln in out.splitlines():
                tag = "err" if not ok else ("chg" if prev is not None and ln not in old else None)
                self._watch_write(ln + "\n", tag)
            # keep the widget from growing forever
            lines = int(self.watch_text.index("end-1c").split(".")[0])
            if lines > 5000:
                self.watch_text.delete("1.0", f"{lines - 4000}.0")

        def _watch_write(self, s, tag=None):
            self.watch_text.insert("end", s, tag)
            self.watch_text.see("end")

        def _watch_ended(self, stop):
            if self.watch_stop is stop:
                self.watch_stop = None
                try:
                    self.watch_btn.config(text="▶ Start watching")
                except tk.TclError:
                    pass

        def _watch_stop_now(self):
            if getattr(self, "watch_stop", None):
                self.watch_stop.set()
                self.watch_stop = None
                try:
                    self.watch_btn.config(text="▶ Start watching")
                except tk.TclError:
                    pass

        # ---------- files (SFTP) ----------
        def _build_files(self):
            f = ttk.Frame(self.nb, padding=6)
            self.nb.add(f, text="Files (SFTP)")
            top = ttk.Frame(f)
            top.pack(fill="x")
            ttk.Button(top, text="↑ Up", command=self._sftp_up).pack(side="left")
            self.sftp_path = tk.StringVar(value="/")
            e = ttk.Entry(top, textvariable=self.sftp_path, width=60)
            e.pack(side="left", padx=4, fill="x", expand=True)
            e.bind("<Return>", lambda ev: self._sftp_list())
            for t, c in (("List", self._sftp_list), ("Download…", self._sftp_get), ("Upload…", self._sftp_put)):
                ttk.Button(top, text=t, command=c).pack(side="left", padx=2)
            self.sftp_tree = ttk.Treeview(f, columns=("name", "size", "mtime"), show="headings")
            for c, t, w in (("name", "Name", 380), ("size", "Size", 110), ("mtime", "Modified", 170)):
                self.sftp_tree.heading(c, text=t)
                self.sftp_tree.column(c, width=w)
            self.sftp_tree.pack(fill="both", expand=True, pady=6)
            self.sftp_tree.bind("<Double-1>", self._sftp_open)
            ttk.Label(f, text="Needs an SSH connection (pip install paramiko). Uploads are logged. "
                             "Typical folders on 3/4-Series: /USER, /HTML, /ROMDISK/user, /program01",
                      foreground="#666").pack(anchor="w")

        def _sftp(self):
            if not isinstance(self.session, core.SSHSession):
                messagebox.showinfo("SFTP", "Connect over SSH first (set protocol to SSH or AUTO).", parent=self.top)
                return None
            return self.session

        def _sftp_list(self):
            s = self._sftp()
            if not s:
                return
            path = self.sftp_path.get() or "/"

            def work():
                sf = s.sftp()
                try:
                    return sorted(sf.listdir_attr(path), key=lambda a: (not _isdir(a), a.filename.lower()))
                finally:
                    sf.close()

            def ok(items):
                self.sftp_tree.delete(*self.sftp_tree.get_children())
                for a in items:
                    name = a.filename + ("/" if _isdir(a) else "")
                    mt = time.strftime("%Y-%m-%d %H:%M", time.localtime(a.st_mtime or 0))
                    self.sftp_tree.insert("", "end", values=(name, "" if _isdir(a) else a.st_size, mt))
            self.app.worker.run(work, ok, lambda e: messagebox.showerror("SFTP", str(e), parent=self.top))

        def _sftp_join(self, name):
            base = self.sftp_path.get().rstrip("/")
            return f"{base}/{name}" if base else f"/{name}"

        def _sftp_open(self, ev):
            k = self.sftp_tree.identify_row(ev.y)
            if k:
                name = self.sftp_tree.set(k, "name")
                if name.endswith("/"):
                    self.sftp_path.set(self._sftp_join(name.rstrip("/")))
                    self._sftp_list()

        def _sftp_up(self):
            p = self.sftp_path.get().rstrip("/")
            self.sftp_path.set(p.rsplit("/", 1)[0] or "/")
            self._sftp_list()

        def _sftp_get(self):
            s = self._sftp()
            sel = self.sftp_tree.selection()
            if not s or not sel:
                return
            name = self.sftp_tree.set(sel[0], "name")
            if name.endswith("/"):
                return
            dest = filedialog.asksaveasfilename(parent=self.top, initialfile=name)
            if not dest:
                return
            remote = self._sftp_join(name)

            def work():
                sf = s.sftp()
                try:
                    sf.get(remote, dest)
                finally:
                    sf.close()
            self.app.worker.run(work, lambda _: self.app.status.set(f"Downloaded {remote}"),
                                lambda e: messagebox.showerror("Download", str(e), parent=self.top))

        def _sftp_put(self):
            s = self._sftp()
            if not s:
                return
            src = filedialog.askopenfilename(parent=self.top)
            if not src:
                return
            remote = self._sftp_join(Path(src).name)
            if not messagebox.askyesno("Upload", f"Upload {Path(src).name} to {remote}?", parent=self.top):
                return

            def work():
                sf = s.sftp()
                try:
                    sf.put(src, remote)
                finally:
                    sf.close()
                self.app.log.add(self.dev, f"SFTP PUT {remote}", True, src, "file")

            def ok(_):
                self._sftp_list()
            self.app.worker.run(work, ok, lambda e: messagebox.showerror("Upload", str(e), parent=self.top))

    class _Partial(Exception):
        def __init__(self, results):
            super().__init__("partial")
            self.results = results

    def _isdir(attr) -> bool:
        import stat
        return stat.S_ISDIR(attr.st_mode or 0)

    root = tk.Tk()
    App(root)
    root.mainloop()
    return 0


# ==========================================================================


def main(argv=None) -> int:
    args = build_cli().parse_args(argv)
    cmd = args.cmd_name or "gui"
    if cmd == "gui":
        return run_gui()
    return {"discover": cli_discover, "cmd": cli_cmd, "info": cli_info, "bulk": cli_bulk}[cmd](args)


if __name__ == "__main__":
    sys.exit(main())
