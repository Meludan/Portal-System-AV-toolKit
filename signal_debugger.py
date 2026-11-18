"""
signal_debugger.py - SIMPL-Debugger-style window: signal tree from a .sig file, live trace, stimulus.

The window is source-agnostic. A "trace source" delivers (signal number, value) changes and
accepts stimulus. Included sources:

  * Simulator / JSON  - talks to fake_crestron.py (or anything speaking the same JSON-lines
                        protocol on TCP, default port 41900). Lets you use the whole UI today.
  * Crestron native   - placeholder until the processor's debugger protocol is decoded from a
                        packet capture; plugs in here without touching the UI.

JSON-lines protocol (one JSON object per line, UTF-8):
  client -> {"op": "watch", "nums": [1, 2, 3]}        only report these signals
  client -> {"op": "set", "n": 42, "v": 1}            stimulus (digital 0/1, analog int, serial str)
  server -> {"n": 42, "v": 1}                         a signal changed
  server -> {"info": "text"}                          status line
"""

from __future__ import annotations

import collections
import csv
import json
import queue
import re
import socket
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

import sigfile

CHECK, UNCHECK, PARTIAL = "☑", "☐", "◩"   # state keys (also used as text fallback)


def make_checkbox_images(widget, size: int) -> dict:
    """Draw crisp checkbox images (no image files needed). size in pixels."""
    blue, border, white = "#1a73e8", "#5f6368", "#ffffff"
    imgs = {}
    for state in (CHECK, UNCHECK, PARTIAL):
        img = tk.PhotoImage(master=widget, width=size, height=size)
        m = max(1, size // 9)                       # margin
        img.put(border if state == UNCHECK else blue, to=(m, m, size - m, size - m))
        if state != CHECK:
            img.put(white, to=(m + 1, m + 1, size - m - 1, size - m - 1))
        if state == PARTIAL:
            q = size // 4 + m
            img.put(blue, to=(q, q, size - q, size - q))
        if state == CHECK:                          # white tick, ~2 px thick
            th = max(2, size // 8)
            pts = []
            x0, y0 = int(size * 0.24), int(size * 0.52)
            xm, ym = int(size * 0.42), int(size * 0.70)
            x1, y1 = int(size * 0.78), int(size * 0.30)
            for i in range(xm - x0 + 1):
                pts.append((x0 + i, y0 + (ym - y0) * i // max(1, xm - x0)))
            for i in range(x1 - xm + 1):
                pts.append((xm + i, ym - (ym - y1) * i // max(1, x1 - xm)))
            for x, y in pts:
                img.put(white, to=(x, y - th // 2, x + 1, y - th // 2 + th))
        imgs[state] = img
    return imgs
KIND_ICON = {"D": "D", "A": "A", "S": "S", "C": "C", "?": "?"}
MAX_TRACE_ROWS = 20000
JSON_PORT = 41900


# ---------------------------------------------------------------------------
# Trace sources
# ---------------------------------------------------------------------------

class TraceSource:
    name = "None"
    can_stimulate = False

    def __init__(self, events: "queue.Queue"):
        self.events = events  # puts ("change", num, value, t) / ("status", text) / ("closed", text)

    def start(self) -> None: ...
    def watch(self, nums: set[int]) -> None: ...
    def set_value(self, num: int, value, kind: str = "") -> None: ...
    def stop(self) -> None: ...


class JsonTraceSource(TraceSource):
    name = "Simulator / JSON"
    can_stimulate = True

    def __init__(self, events, host: str, port: int = JSON_PORT):
        super().__init__(events)
        self.host, self.port = host, port
        self.sock: socket.socket | None = None
        self._stop = threading.Event()
        self._wlock = threading.Lock()

    def start(self):
        self.sock = socket.create_connection((self.host, self.port), timeout=5)
        self.sock.settimeout(0.5)
        threading.Thread(target=self._reader, daemon=True).start()
        self.events.put(("status", f"Connected to {self.host}:{self.port}"))

    def _send(self, obj):
        if not self.sock:
            return
        data = (json.dumps(obj) + "\n").encode()
        with self._wlock:
            try:
                self.sock.sendall(data)
            except OSError as e:
                self.events.put(("closed", f"Send failed: {e}"))

    def watch(self, nums):
        self._send({"op": "watch", "nums": sorted(nums)})

    def set_value(self, num, value, kind=""):
        self._send({"op": "set", "n": num, "v": value})

    def _reader(self):
        buf = b""
        while not self._stop.is_set():
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                continue
            except OSError as e:
                if not self._stop.is_set():
                    self.events.put(("closed", f"Connection lost: {e}"))
                return
            if not chunk:
                self.events.put(("closed", "Connection closed by the other end"))
                return
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                if "n" in msg:
                    self.events.put(("change", int(msg["n"]), msg.get("v"), time.time()))
                elif "info" in msg:
                    self.events.put(("status", str(msg["info"])))

    def stop(self):
        self._stop.set()
        try:
            if self.sock:
                self.sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Window
# ---------------------------------------------------------------------------

class CrestronConsoleSource(TraceSource):
    """Live signals from a real processor over its console (SSH or CTP), the same way
    Toolbox's SIMPL Debugger does it: DBGSIGNAL:<slot> ALL ON / ALL SYNC, then parse reports."""
    name = "Crestron processor"

    def __init__(self, events, sess, slot: int):
        super().__init__(events)
        import crestron_core as core
        self.sess, self.slot = sess, slot
        self._stop = threading.Event()
        self.universe: set[int] | None = None   # every traceable signal (from the .sig), set by the window
        self.wanted: set[int] | None = None     # signals ticked in the tree
        self.mode = ""                          # "global" (ALL ON + IGNOREs) or "specific" (per-signal ON)
        self.flagged: set[int] = set()          # per-signal ON (specific) or IGNORE ON (global)
        self._cmdq: queue.Queue = queue.Queue()
        # Stimulus command isn't known yet; it comes from Settings -> Command profile -> debug.stimulus
        self.templates = core.load_profile().get("debug", {}).get("stimulus", {})
        self.can_stimulate = any(self.templates.get(k) for k in ("digital", "analog", "serial"))
        self.why_no_stimulus = ("No stimulus command is set for this processor. Check Settings → Command "
                                "profile → debug → stimulus (default: SETSIGNAL:{slot} {num} {value}).")

    def set_value(self, num, value, kind=""):
        import crestron_core as core
        key = {"D": "digital", "A": "analog", "S": "serial"}.get(kind, "digital")
        tpl = self.templates.get(key)
        if not tpl:
            raise core.ConsoleError(f"no {key} stimulus command set in the command profile")
        text = value if isinstance(value, str) else ""
        # inside "...": escape quotes, backslashes and control characters as \xHH
        qtext = "".join(c if 32 <= ord(c) < 127 and c not in '"\\' else f"\\x{ord(c):02X}" for c in text)
        cmd = tpl.format(slot=self.slot, num=num, numhex=f"{num:08X}",
                         value=value if not isinstance(value, str) else "",
                         hexvalue="".join(f"[{ord(c):02X}]" for c in text), text=text, qtext=qtext)
        self._cmdq.put(cmd)   # same queue as the DBGSIGNAL flag commands, so order is kept

    # DBGSIGNAL[:prog] RESET | ALL ON/OFF/SYNC | {signum} ON/OFF | {signum} IGNORE ON/OFF  (from DBGSIGNAL ?)
    def _cmd(self, text: str) -> None:
        self._cmdq.put(f"DBGSIGNAL:{self.slot} {text}")


    def _sender(self):
        """Feed console commands at a gentle pace so a big re-flag doesn't swamp the console."""
        while not self._stop.is_set():
            try:
                c = self._cmdq.get(timeout=0.3)
            except queue.Empty:
                continue
            try:
                self.sess._send(c + "\r\n")
            except Exception:  # noqa: BLE001
                return
            time.sleep(0.004)

    def _plan(self, wanted: set[int]) -> tuple[str, set[int]]:
        if self.universe is None:
            return "global", set()
        unwanted = self.universe - wanted
        if len(unwanted) <= len(wanted):
            return "global", unwanted          # report everything except a few
        return "specific", set(wanted)         # report only a few

    def watch(self, nums):
        self.wanted = set(nums)
        if self.mode:
            self._apply()

    def _apply(self):
        mode, flags = self._plan(self.wanted if self.wanted is not None else (self.universe or set()))
        if mode != self.mode:
            self._cmd("RESET")
            self._cmd("ALL ON" if mode == "global" else "ALL OFF")
            self.mode, self.flagged = mode, set()
        verb_on, verb_off = (("IGNORE ON", "IGNORE OFF") if mode == "global" else ("ON", "OFF"))
        for n in sorted(flags - self.flagged):
            self._cmd(f"0x{n:04X} {verb_on}")
        for n in sorted(self.flagged - flags):
            self._cmd(f"0x{n:04X} {verb_off}")
        self.flagged = flags

    def start(self):
        import crestron_core as core
        r = self.sess.run(f"DBGSIGNAL:{self.slot} RESET")
        if not r.ok:
            raise core.ConsoleError(f"DBGSIGNAL refused: {r.output.strip() or 'no response'}")
        threading.Thread(target=self._sender, daemon=True).start()
        self._apply()
        # ALL SYNC only reports non-zero digital/analog and non-transient serials, so everything
        # it leaves out is 0 / empty: tell the window before the sync arrives.
        self.events.put(("defaults",))
        self._cmd("ALL SYNC")
        threading.Thread(target=self._reader, daemon=True).start()
        self.events.put(("status", f"Live: program {self.slot} on {self.sess.host} via {self.sess.protocol.upper()}"))

    def _reader(self):
        import crestron_core as core
        buf = ""
        while not self._stop.is_set():
            try:
                chunk = self.sess._recv(0.3)
            except core.ConsoleError as e:
                if not self._stop.is_set():
                    self.events.put(("closed", f"Connection lost: {e}"))
                return
            if not chunk:
                continue
            buf += chunk
            reports, buf = core.parse_debug_reports(buf)
            now = time.time()
            for num, slot, value in reports:
                if slot == self.slot:
                    self.events.put(("change", num, value, now))
            if len(buf) > 1_000_000:
                buf = buf[-10000:]

    def stop(self):
        self._stop.set()
        try:
            self.sess._send(f"DBGSIGNAL:{self.slot} RESET\r\n")   # clears global, per-signal and ignore flags
        except Exception:  # noqa: BLE001
            pass
        try:
            self.sess.close()
        except Exception:  # noqa: BLE001
            pass


def _natural_key(s: str):
    return [int(t) if t.isdigit() else t.lower() for t in re.split(r"(\d+)", s)]


class SignalDebugger:
    def __init__(self, root, host: str = "", title_hint: str = "", get_sftp=None,
                 settings=None, config_dir: Path | None = None, session_factory=None, ensure_login=None,
                 autoconnect: bool = False):
        self.root = root
        self.host = host
        self.get_sftp = get_sftp          # callable -> paramiko SFTPClient or None
        self.session_factory = session_factory  # callable(host) -> connected console session
        self.ensure_login = ensure_login        # callable(host) -> bool, asks for credentials on UI thread
        self.settings = settings          # crestron_core.Settings (optional)
        self.config_dir = config_dir or Path.home()
        self.sig: sigfile.SigFile | None = None
        self.checked: set[int] = set()
        self.values: dict[int, object] = {}
        self.folder_nums: dict[str, list[int]] = {}
        self.source: TraceSource | None = None
        self.events: queue.Queue = queue.Queue()
        self.t0 = time.time()
        self.paused = False
        self.stamp_no = 1
        self.rate = collections.deque()
        self.selected_sig: sigfile.Signal | None = None
        self.sig_slot: tuple | None = None

        top = self.top = tk.Toplevel(root)
        top.title("Portal System - Signal Debugger" + (f" - {title_hint}" if title_hint else ""))
        top.geometry("1500x820")
        top.protocol("WM_DELETE_WINDOW", self.close)

        pw = ttk.PanedWindow(top, orient="horizontal")
        pw.pack(fill="both", expand=True)
        left = ttk.Frame(pw)
        right = ttk.Frame(pw)
        pw.add(left, weight=2)
        pw.add(right, weight=3)
        self._build_left(left)
        self._build_right(right)
        self._poll()

        last = (self.settings.data.get("sig_files", {}) if self.settings else {}).get(host)
        if last and Path(last).exists():
            self.load(last)
        if autoconnect and session_factory:
            self.src_var.set("Crestron processor")
            self.top.after(300, self.toggle_connect)

    # ---------------- left: stimulus + tree ----------------
    def _build_left(self, f):
        st = self.stim = ttk.Frame(f, padding=(6, 4))
        st.pack(fill="x")
        self.stim_title = tk.StringVar(value="Signal Stimulus Unavailable")
        ttk.Label(st, textvariable=self.stim_title, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        self.stim_body = ttk.Frame(st)
        self.stim_body.pack(fill="x", pady=(2, 0))
        self.stim_widgets: list = []      # enabled/disabled together

        def btn(parent, text, cmd=None, width=12):
            b = ttk.Button(parent, text=text, width=width, command=cmd)
            self.stim_widgets.append(b)
            return b

        # digital: Toolbox-style edge buttons
        self.stim_d = ttk.Frame(self.stim_body)
        row = ttk.Frame(self.stim_d)
        row.pack(anchor="w")
        b = btn(row, "👆 Press")
        b.pack(side="left", padx=1)
        b.bind("<ButtonPress-1>", lambda e: self._press(True), add="+")
        b.bind("<ButtonRelease-1>", lambda e: self._press(False), add="+")
        btn(row, "↑ Go High", lambda: self._stim(1)).pack(side="left", padx=1)
        btn(row, "↓ Go Low", lambda: self._stim(0)).pack(side="left", padx=1)
        btn(row, "⎍ High → Low", lambda: self._pulse(1)).pack(side="left", padx=1)
        btn(row, "⎎ Low → High", lambda: self._pulse(0)).pack(side="left", padx=1)
        btn(row, "⇅ Toggle", self._toggle, width=9).pack(side="left", padx=1)
        row2 = ttk.Frame(self.stim_d)
        row2.pack(anchor="w", pady=(3, 0))
        ttk.Label(row2, text="Pulse length (ms):").pack(side="left")
        self.pulse_ms = tk.StringVar(value="100")
        sp = ttk.Spinbox(row2, from_=10, to=10000, increment=50, width=7, textvariable=self.pulse_ms)
        sp.pack(side="left", padx=4)
        ttk.Label(row2, text="Press = high while the mouse button is held, low when released",
                  foreground="#666").pack(side="left", padx=6)

        # analog: type a value, drag the slider, or step it
        self.stim_a = ttk.Frame(self.stim_body)
        row = ttk.Frame(self.stim_a)
        row.pack(anchor="w")
        self.stim_a_val = tk.StringVar()
        e = ttk.Entry(row, textvariable=self.stim_a_val, width=12)
        e.pack(side="left")
        e.bind("<Return>", lambda ev: self._stim_analog())
        btn(row, "Set", self._stim_analog, width=6).pack(side="left", padx=3)
        for lbl, d in (("−10", -10), ("−1", -1), ("+1", 1), ("+10", 10)):
            btn(row, lbl, lambda d=d: self._analog_step(d), width=4).pack(side="left", padx=1)
        for lbl, v in (("0", 0), ("50%", 32768), ("100%", 65535)):
            btn(row, lbl, lambda v=v: self._analog_set(v), width=5).pack(side="left", padx=1)
        row2 = ttk.Frame(self.stim_a)
        row2.pack(fill="x", pady=(3, 0))
        self.stim_a_scale = tk.IntVar(value=0)
        sc = ttk.Scale(row2, from_=0, to=65535, orient="horizontal", length=360,
                       command=lambda v: self.stim_a_val.set(str(int(float(v)))))
        sc.configure(variable=self.stim_a_scale)
        sc.pack(side="left")
        sc.bind("<ButtonRelease-1>", lambda e: self._stim_analog())
        self.stim_widgets.append(sc)
        ttk.Label(row2, text="  type 45, 45d, 0x2D or 50%;  slider sends on release",
                  foreground="#666").pack(side="left")

        # serial: change the string
        self.stim_s = ttk.Frame(self.stim_body)
        row = ttk.Frame(self.stim_s)
        row.pack(anchor="w")
        self.stim_s_val = tk.StringVar()
        self.stim_s_entry = ttk.Combobox(row, textvariable=self.stim_s_val, width=46, values=[])
        self.stim_s_entry.pack(side="left")
        self.stim_s_entry.bind("<Return>", lambda ev: self._stim_serial())
        btn(row, "Send", self._stim_serial, width=6).pack(side="left", padx=3)
        btn(row, "Send empty", lambda: self._stim(""), width=10).pack(side="left", padx=1)
        row2 = ttk.Frame(self.stim_s)
        row2.pack(anchor="w", pady=(3, 0))
        self.stim_s_cr = tk.BooleanVar(value=False)
        ttk.Checkbutton(row2, text="Add \\x0D (CR) at the end", variable=self.stim_s_cr).pack(side="left")
        ttk.Label(row2, text="   escapes: \\x0D  \\x0A  \\r  \\n  — previous strings are in the dropdown",
                  foreground="#666").pack(side="left")
        self.stim_reason = tk.StringVar()
        ttk.Label(st, textvariable=self.stim_reason, foreground="#b36b00").pack(anchor="w")

        bar = ttk.Frame(f, padding=(6, 2))
        bar.pack(fill="x")
        ttk.Button(bar, text="Open .sig…", command=self.open_file).pack(side="left")
        self.get_btn = ttk.Button(bar, text="Get .sig from processor", command=self.fetch_from_processor)
        self.get_btn.pack(side="left", padx=4)
        if not self.get_sftp:
            self.get_btn.state(["disabled"])
        ttk.Label(bar, text="Find:").pack(side="left", padx=(8, 2))
        self.find_var = tk.StringVar()
        fe = ttk.Entry(bar, textvariable=self.find_var, width=22)
        fe.pack(side="left")
        fe.bind("<Return>", lambda e: self.populate())
        self.kind_vars = {k: tk.BooleanVar(value=True) for k in "DAS"}
        for k, lbl in (("D", "Dig"), ("A", "Ana"), ("S", "Ser")):
            ttk.Checkbutton(bar, text=lbl, variable=self.kind_vars[k], command=self.populate).pack(side="left")

        bar2 = ttk.Frame(f, padding=(6, 0))
        bar2.pack(fill="x")
        ttk.Button(bar2, text="Check all", command=lambda: self._set_all(True)).pack(side="left")
        ttk.Button(bar2, text="Uncheck all", command=lambda: self._set_all(False)).pack(side="left", padx=4)
        self.show_mod = tk.BooleanVar(value=True)
        self.show_com = tk.BooleanVar(value=False)
        ttk.Checkbutton(bar2, text="Module signals", variable=self.show_mod, command=self.populate).pack(side="left")
        ttk.Checkbutton(bar2, text="// signals", variable=self.show_com, command=self.populate).pack(side="left")
        self.sig_info = tk.StringVar(value="No .sig loaded - open one, or get it from the processor.")
        ttk.Label(f, textvariable=self.sig_info, foreground="#555", padding=(6, 2)).pack(anchor="w")

        tf = ttk.Frame(f)
        tf.pack(fill="both", expand=True)
        try:
            scaling = float(self.top.tk.call("tk", "scaling"))     # 1.33 at 100%, 2.0 at 150%...
        except Exception:  # noqa: BLE001
            scaling = 1.33
        box = max(16, int(round(13 * scaling)))
        self.box_imgs = make_checkbox_images(self.top, box)
        style = ttk.Style(self.top)
        style.configure("Dbg.Treeview", rowheight=box + 8, font=("Segoe UI", 10))
        style.configure("Dbg.Treeview.Heading", font=("Segoe UI", 10, "bold"))
        self.tree = ttk.Treeview(tf, show="tree", selectmode="browse", style="Dbg.Treeview")
        self.tree.column("#0", width=560)
        self.folder_label: dict[str, str] = {}
        vs = ttk.Scrollbar(tf, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vs.set)
        vs.pack(side="right", fill="y")
        self.tree.pack(fill="both", expand=True)
        self.tree.tag_configure("folder", foreground="#1f2fbf")
        self.tree.tag_configure("D", foreground="#000000")
        self.tree.tag_configure("A", foreground="#7a1b7a")
        self.tree.tag_configure("S", foreground="#1b5e20")
        self.tree.bind("<Button-1>", self._on_click, add="+")
        self.tree.bind("<space>", lambda e: self._toggle_item(self.tree.focus()))
        self.tree.bind("<<TreeviewSelect>>", lambda e: self._on_select())
        self.tree.bind("<Double-1>", lambda e: self._toggle_item(self.tree.focus()) or "break")

    # ---------------- right: trace ----------------
    def _build_right(self, f):
        bar = ttk.Frame(f, padding=(6, 4))
        bar.pack(fill="x")
        ttk.Label(bar, text="Source:").pack(side="left")
        self.src_var = tk.StringVar(value="Crestron processor" if session_factory_present(self) else
                                    "Simulator / JSON")
        ttk.Combobox(bar, textvariable=self.src_var, state="readonly", width=20,
                     values=["Crestron processor", "Simulator / JSON"]).pack(side="left", padx=4)
        ttk.Label(bar, text="Host:").pack(side="left")
        self.host_var = tk.StringVar(value=self.host or "127.0.0.2")
        ttk.Entry(bar, textvariable=self.host_var, width=16).pack(side="left", padx=2)
        self.port_var = tk.StringVar(value=str(JSON_PORT))
        self.port_entry = ttk.Entry(bar, textvariable=self.port_var, width=6)
        self.port_entry.pack(side="left")
        self.port_hint = tk.StringVar()
        ttk.Label(bar, textvariable=self.port_hint, foreground="#666").pack(side="left", padx=4)
        self.src_var.trace_add("write", lambda *a: self._on_source_change())
        self.conn_btn = ttk.Button(bar, text="Connect", command=self.toggle_connect)
        self.conn_btn.pack(side="left", padx=6)
        self._on_source_change()

        bar2 = ttk.Frame(f, padding=(6, 0))
        bar2.pack(fill="x")
        self.stamp_btn = ttk.Button(bar2, text="Insert Timestamp 1 (Alt-T)", command=self.insert_stamp)
        self.stamp_btn.pack(side="left")
        ttk.Button(bar2, text="Clear Trace (Alt-C)", command=self.clear_trace).pack(side="left", padx=4)
        self.pause_btn = ttk.Button(bar2, text="Pause Scroll", command=self.toggle_pause)
        self.pause_btn.pack(side="left")
        ttk.Button(bar2, text="Export…", command=self.export).pack(side="left", padx=4)
        self.rate_var = tk.StringVar(value="Signal Change Reporting Rate: 0.0 Changes per Second")
        ttk.Label(f, textvariable=self.rate_var, padding=(6, 2)).pack(anchor="w")
        self.status_var = tk.StringVar(value="Not connected.")
        ttk.Label(f, textvariable=self.status_var, foreground="#555", padding=(6, 0)).pack(anchor="w")

        tf = ttk.Frame(f)
        tf.pack(fill="both", expand=True, pady=(4, 0))
        self.trace = ttk.Treeview(tf, columns=("k", "sig", "val", "time"), show="headings")
        for c, t, w, st in (("k", "", 34, False), ("sig", "Signal", 420, True), ("val", "Value", 420, True),
                            ("time", "Time", 120, False)):
            self.trace.heading(c, text=t)
            self.trace.column(c, width=w, stretch=st, anchor="center" if c == "k" else "w")
        vs = ttk.Scrollbar(tf, orient="vertical", command=self.trace.yview)
        self.trace.configure(yscrollcommand=vs.set)
        vs.pack(side="right", fill="y")
        self.trace.pack(fill="both", expand=True)
        self.trace.tag_configure("stamp", background="#444444", foreground="white")
        self.trace.tag_configure("A", foreground="#7a1b7a")
        self.trace.tag_configure("S", foreground="#1b5e20")
        self.trace.tag_configure("rise", foreground="#0b3d91")
        self.trace.bind("<Double-1>", self._trace_jump)
        self.top.bind("<Alt-t>", lambda e: self.insert_stamp())
        self.top.bind("<Alt-c>", lambda e: self.clear_trace())

    # ---------------- .sig loading ----------------
    def open_file(self):
        p = filedialog.askopenfilename(parent=self.top, title="Open SIMPL signal file",
                                       filetypes=[("SIMPL signal file", "*.sig"), ("All files", "*.*")])
        if p:
            self.load(p)

    def load(self, path):
        try:
            self.sig = sigfile.load_sig(path)
        except Exception as e:  # noqa: BLE001
            messagebox.showerror("Open .sig", str(e), parent=self.top)
            return
        self.checked = {s.num for s in self.sig.signals if s.kind in "DAS"}
        c = self.sig.counts()
        nmod = sum(1 for s in self.sig.signals if s.module)
        self.sig_info.set(f"{Path(path).name}:  {len(self.sig.signals)} signals  -  {c.get('D', 0)} digital, "
                          f"{c.get('A', 0)} analog, {c.get('S', 0)} serial  ({nmod} inside modules)")
        if self.settings is not None:
            self.settings.data.setdefault("sig_files", {})[self.host_var.get()] = str(path)
            self.settings.save()
        self.populate()
        self._send_watch()

    def fetch_from_processor(self):
        if not self.get_sftp:
            return
        try:
            sftp = self.get_sftp()
        except Exception as e:  # noqa: BLE001
            sftp = None
            err = e
        if not sftp:
            messagebox.showinfo("Get .sig", "Needs an SSH connection to the processor (Files/SFTP)."
                                + (f"\n\n{err}" if 'err' in locals() else ""), parent=self.top)
            return
        found = []
        try:
            for d in ("/program01", "/PROGRAM01", "/program10", "/simpl/app01", "/SIMPL/app01", "/user", "/USER", "/"):
                try:
                    for n in sftp.listdir(d):
                        if n.lower().endswith((".sig", ".zig")):
                            found.append(f"{d.rstrip('/')}/{n}")
                except OSError:
                    continue
            if not found:
                messagebox.showinfo("Get .sig", "No .sig file found in the usual program folders.\n"
                                    "Use Open .sig… with the one from your SIMPL project folder.", parent=self.top)
                return
            remote = found[0]
            if len(found) > 1:
                pick = simpledialog.askstring("Get .sig", "Several found - type the number:\n\n" +
                                              "\n".join(f"{i + 1}. {p}" for i, p in enumerate(found)),
                                              parent=self.top, initialvalue="1")
                if not pick or not pick.strip().isdigit() or not 1 <= int(pick) <= len(found):
                    return
                remote = found[int(pick) - 1]
            dest_dir = self.config_dir / "sig"
            dest_dir.mkdir(parents=True, exist_ok=True)
            dest = dest_dir / f"{self.host_var.get()}_{Path(remote).name}"
            sftp.get(remote, str(dest))
            if dest.suffix.lower() == ".zig":          # zip that holds the .sig
                import zipfile
                with zipfile.ZipFile(dest) as z:
                    inner = next((n for n in z.namelist() if n.lower().endswith(".sig")), None)
                    if not inner:
                        raise ValueError(f"{remote} has no .sig inside")
                    real = dest.with_suffix(".sig")
                    real.write_bytes(z.read(inner))
                dest = real
        finally:
            try:
                sftp.close()
            except Exception:  # noqa: BLE001
                pass
        self.load(dest)

    # ---------------- tree ----------------
    def _kinds(self):
        return {k for k, v in self.kind_vars.items() if v.get()}

    def populate(self):
        t = self.tree
        t.delete(*t.get_children())
        self.folder_nums.clear()
        if not self.sig:
            return
        kinds = self._kinds()
        q = self.find_var.get().strip()
        if q:
            hits = [s for s in sigfile.search(self.sig, q, kinds) if s.kind in "DAS"]
            fid = "f:search"
            t.insert("", "end", iid=fid, open=True, tags=["folder"])
            for s in sorted(hits, key=lambda s: _natural_key(s.name)):
                self._insert_sig(fid, s, full=True)
            self.folder_nums[fid] = [s.num for s in hits]
            self._refresh_folder(fid, f"Search: '{q}'")
            return
        root = sigfile.build_tree(self.sig, include_commented=self.show_com.get(),
                                  include_modules=self.show_mod.get())

        def add(node, parent, path, open_=False):
            fid = "f:" + path
            t.insert(parent, "end", iid=fid, open=open_, tags=["folder"])
            nums = []
            for label in sorted(node.children, key=_natural_key):
                nums += add(node.children[label], fid, path + "/" + label)
            for s in sorted(node.signals, key=lambda s: _natural_key(s.display)):
                if s.kind in kinds:
                    self._insert_sig(fid, s)
                    nums.append(s.num)
            if not nums:
                t.delete(fid)
                return []
            self.folder_nums[fid] = nums
            self._refresh_folder(fid, node.label)
            return nums
        add(root, "", "All", open_=True)

    def _insert_sig(self, parent, s, full=False):
        iid = f"s:{s.num}"
        if self.tree.exists(iid):
            return
        self.tree.insert(parent, "end", iid=iid, text=self._sig_text(s, full), tags=[s.kind],
                         image=self.box_imgs[CHECK if s.num in self.checked else UNCHECK])

    def _draw_sig(self, iid, s, full=False):
        self.tree.item(iid, text=self._sig_text(s, full),
                       image=self.box_imgs[CHECK if s.num in self.checked else UNCHECK])

    def _sig_text(self, s, full=False):
        name = s.name if full else s.display
        val = ""
        if s.num in self.checked and s.num in self.values:
            val = " = " + sigfile.format_value(s.kind, self.values[s.num])
        return f" [{KIND_ICON[s.kind]}] {name}{val}"

    def _refresh_folder(self, fid, label=None):
        nums = self.folder_nums.get(fid, [])
        n = sum(1 for x in nums if x in self.checked)
        box = CHECK if n == len(nums) and nums else (UNCHECK if n == 0 else PARTIAL)
        if label is not None:
            self.folder_label[fid] = label
        label = self.folder_label.get(fid, fid)
        self.tree.item(fid, text=f" {label} ({n} / {len(nums)})", image=self.box_imgs[box])

    def _refresh_ancestors(self, iid):
        p = self.tree.parent(iid)
        while p:
            self._refresh_folder(p)
            p = self.tree.parent(p)

    def _on_click(self, ev):
        iid = self.tree.identify_row(ev.y)
        if not iid or self.tree.identify_element(ev.x, ev.y) in ("Treeitem.indicator", "indicator"):
            return
        if "image" in str(self.tree.identify_element(ev.x, ev.y)):   # clicked the checkbox
            self._toggle_item(iid)
            return "break"

    def _toggle_item(self, iid):
        if not iid:
            return
        if iid.startswith("s:"):
            num = int(iid[2:])
            on = num not in self.checked
            (self.checked.add if on else self.checked.discard)(num)
            self._draw_sig(iid, self.sig.by_num[num], self.find_var.get().strip() != "")
            self._refresh_ancestors(iid)
        else:
            nums = self.folder_nums.get(iid, [])
            on = not all(n in self.checked for n in nums)
            for n in nums:
                (self.checked.add if on else self.checked.discard)(n)
            self._redraw_subtree(iid)
            self._refresh_folder(iid)
            self._refresh_ancestors(iid)
        self._send_watch()

    def _redraw_subtree(self, fid):
        full = self.find_var.get().strip() != ""
        for c in self.tree.get_children(fid):
            if c.startswith("s:"):
                self._draw_sig(c, self.sig.by_num[int(c[2:])], full)
            else:
                self._redraw_subtree(c)
                self._refresh_folder(c)

    def _set_all(self, on):
        if not self.sig:
            return
        self.checked = {s.num for s in self.sig.signals if s.kind in "DAS"} if on else set()
        for top in self.tree.get_children():
            self._redraw_subtree(top)
            self._refresh_folder(top)
        self._send_watch()

    # ---------------- stimulus ----------------
    def _on_select(self):
        iid = self.tree.focus()
        for fr in (self.stim_d, self.stim_a, self.stim_s):
            fr.pack_forget()
        self.selected_sig = None
        self.stim_reason.set("")
        if not iid or not iid.startswith("s:") or not self.sig:
            self.stim_title.set("Signal Stimulus Unavailable")
            return
        s = self.selected_sig = self.sig.by_num[int(iid[2:])]
        kind_name = sigfile.KIND_NAMES.get(s.kind, "")
        self.stim_title.set(f"Stimulus: {s.name}   ({kind_name})")
        {"D": self.stim_d, "A": self.stim_a, "S": self.stim_s}.get(s.kind, self.stim_d).pack(anchor="w")
        if s.kind == "A":
            v = self.values.get(s.num, 0)
            self.stim_a_val.set(str(v))
            try:
                self.stim_a_scale.set(int(v))
            except (TypeError, ValueError):
                pass
        if s.kind == "S" and isinstance(self.values.get(s.num), str):
            self.stim_s_val.set(sigfile.format_value("S", self.values[s.num]).replace("<empty>", ""))
        ok = self.source is not None and self.source.can_stimulate
        for w in self.stim_widgets:
            try:
                w.state(["!disabled"] if ok else ["disabled"])
            except tk.TclError:
                pass
        if self.source is None:
            self.stim_reason.set("Connect a source to send stimulus.")
        elif not ok:
            self.stim_reason.set(getattr(self.source, "why_no_stimulus", "This source can't send stimulus."))

    def _stim(self, value, sig=None):
        s = sig or self.selected_sig
        if not s or not self.source or not self.source.can_stimulate:
            return
        try:
            self.source.set_value(s.num, value, s.kind)
        except Exception as e:  # noqa: BLE001
            self.status_var.set(f"Stimulus failed: {e}")

    def _pulse_ms(self) -> int:
        try:
            return max(10, min(10000, int(float(self.pulse_ms.get()))))
        except ValueError:
            return 100

    def _pulse(self, first):
        """first=1: High then Low.  first=0: Low then High."""
        s = self.selected_sig
        if not s:
            return
        self._stim(first, s)
        self.top.after(self._pulse_ms(), lambda: self._stim(1 - first, s))

    def _press(self, down):
        s = self.selected_sig
        if s and s.kind == "D":
            self._stim(1 if down else 0, s)

    def _toggle(self):
        s = self.selected_sig
        if s:
            self._stim(0 if self.values.get(s.num) in (1, True) else 1, s)

    def _analog_value(self) -> int | None:
        raw = self.stim_a_val.get().strip().lower()
        try:
            if raw.endswith("%"):
                v = round(float(raw[:-1]) / 100 * 65535)
            elif raw.startswith("0x"):
                v = int(raw, 16)
            else:
                v = int(raw.rstrip("d"))
            if not 0 <= v <= 65535:
                raise ValueError
            return v
        except ValueError:
            messagebox.showerror("Analog", "Enter 0-65535 (e.g. 45, 45d, 0x2D or 50%).", parent=self.top)
            return None

    def _analog_set(self, v: int):
        self.stim_a_val.set(str(v))
        self.stim_a_scale.set(v)
        self._stim(v)

    def _analog_step(self, d: int):
        try:
            cur = int(self.values.get(self.selected_sig.num, 0)) if self.selected_sig else 0
        except (TypeError, ValueError):
            cur = 0
        self._analog_set(max(0, min(65535, cur + d)))

    def _stim_analog(self):
        v = self._analog_value()
        if v is not None:
            self.stim_a_scale.set(v)
            self._stim(v)

    def _stim_serial(self):
        raw = self.stim_s_val.get()
        text = sigfile.parse_serial_input(raw) + ("\r" if self.stim_s_cr.get() else "")
        hist = [raw] + [h for h in self.stim_s_entry["values"] if h != raw]
        self.stim_s_entry["values"] = hist[:20]
        self._stim(text)

    # ---------------- source ----------------
    def toggle_connect(self):
        if self.source:
            self.disconnect("Disconnected.")
            return
        if self.src_var.get().startswith("Crestron"):
            self._connect_processor()
            return
        try:
            port = int(self.port_var.get())
        except ValueError:
            port = JSON_PORT
        src = JsonTraceSource(self.events, self.host_var.get().strip(), port)
        self.status_var.set(f"Connecting to {src.host}:{port}…")

        def work():
            try:
                src.start()
                self.events.put(("connected", src))
            except Exception as e:  # noqa: BLE001
                self.events.put(("closed", f"Connect failed: {e}"))
        threading.Thread(target=work, daemon=True).start()

    def _on_source_change(self):
        """The port box is only for the simulator. A processor is reached through its console:
        SSH 22 (or CTP 41795), the same login Toolbox's SIMPL Debugger used in the capture."""
        if self.src_var.get().startswith("Crestron"):
            ssh = (self.settings.data.get("ssh_port", 22) if self.settings else 22)
            self.port_var.set(str(ssh))
            try:
                self.port_entry.state(["disabled"])
            except tk.TclError:
                pass
            self.port_hint.set("console: SSH (or CTP 41795) - ports set in Settings")
        else:
            if self.port_var.get() in ("", "22", str(self.settings.data.get("ssh_port", 22) if self.settings else 22)):
                self.port_var.set(str(JSON_PORT))
            try:
                self.port_entry.state(["!disabled"])
            except tk.TclError:
                pass
            self.port_hint.set("simulator feed port")

    def _connect_processor(self):
        host = self.host_var.get().strip()
        if not self.session_factory:
            messagebox.showinfo("Signal Debugger", "Open the debugger from the main window (Tools menu) or a "
                                "device window to connect to a processor.", parent=self.top)
            return
        if self.ensure_login and not self.ensure_login(host):
            return
        self.status_var.set(f"Connecting to {host}…")
        self.conn_btn.state(["disabled"])

        def work():
            import crestron_core as core
            try:
                sess = self.session_factory(host)
                progs = core.list_programs(sess)
                self.events.put(("programs", sess, progs))
            except Exception as e:  # noqa: BLE001
                self.events.put(("closed", f"Connect failed: {e}"))
        threading.Thread(target=work, daemon=True).start()

    def _choose_program(self, sess, progs):
        """Like Toolbox: ask which program when more than one is loaded."""
        self.conn_btn.state(["!disabled"])
        if not progs:
            slot = 1
        elif len(progs) == 1:
            slot = progs[0][0]
        else:
            txt = "\n".join(f"{n:>3}   {name}" for n, name in progs)
            ans = simpledialog.askstring("Choose program", f"Programs loaded on {sess.host}:\n\n{txt}\n\n"
                                         "Program number to debug:", initialvalue=str(progs[0][0]),
                                         parent=self.top)
            if not ans or not ans.strip().isdigit():
                sess.close()
                self.status_var.set("Cancelled.")
                return
            slot = int(ans)
        name = dict(progs).get(slot, "")
        self.status_var.set(f"Program {slot} {name}: getting signal names…")

        def work():
            import crestron_core as core
            try:
                got = None
                if not self.sig or self.sig_slot != (sess.host, slot):
                    got = core.fetch_program_sig(sess, slot)
                self.events.put(("sigdata", sess, slot, got))
            except Exception as e:  # noqa: BLE001
                self.events.put(("sigdata", sess, slot, None))
                self.events.put(("status", f"Couldn't download signal names: {e}"))
        threading.Thread(target=work, daemon=True).start()

    def _start_processor_source(self, sess, slot, got):
        if got:
            name, data = got
            dest_dir = self.config_dir / "sig"
            dest_dir.mkdir(parents=True, exist_ok=True)
            dest = dest_dir / f"{sess.host}_p{slot:02d}_{Path(name).name}"
            dest.write_bytes(data)
            self.load(str(dest))
            self.sig_slot = (sess.host, slot)
        elif not self.sig:
            messagebox.showinfo("Signal names", "Couldn't download this program's signal names (needs SSH). "
                                "Values will show as signal numbers - use Open .sig… to add names.",
                                parent=self.top)
        src = CrestronConsoleSource(self.events, sess, slot)
        if self.sig:
            src.universe = {x.num for x in self.sig.signals if x.kind in "DAS"}
            src.wanted = set(self.checked)

        def work():
            try:
                src.start()
                self.events.put(("connected", src))
            except Exception as e:  # noqa: BLE001
                try:
                    sess.close()
                except Exception:  # noqa: BLE001
                    pass
                self.events.put(("closed", f"Debug start failed: {e}"))
        threading.Thread(target=work, daemon=True).start()

    def disconnect(self, msg):
        if self.source:
            self.source.stop()
            self.source = None
        self.conn_btn.config(text="Connect")
        try:
            self.conn_btn.state(["!disabled"])
        except tk.TclError:
            pass
        self.status_var.set(msg)
        self._on_select()

    def _send_watch(self):
        if self.source:
            self.source.watch(self.checked)

    # ---------------- event pump ----------------
    def _poll(self):
        try:
            n = 0
            while n < 2000:
                ev = self.events.get_nowait()
                n += 1
                kind = ev[0]
                if kind == "change":
                    self._on_change(ev[1], ev[2], ev[3])
                elif kind == "status":
                    self.status_var.set(ev[1])
                elif kind == "connected":
                    self.source = ev[1]
                    self.t0 = time.time()
                    self.conn_btn.config(text="Disconnect")
                    self._send_watch()
                    self._on_select()
                elif kind == "closed":
                    self.disconnect(ev[1])
                elif kind == "defaults":
                    self._apply_defaults()
                elif kind == "programs":
                    self._choose_program(ev[1], ev[2])
                elif kind == "sigdata":
                    self._start_processor_source(ev[1], ev[2], ev[3])
        except queue.Empty:
            pass
        now = time.time()
        while self.rate and now - self.rate[0] > 5:
            self.rate.popleft()
        self.rate_var.set(f"Signal Change Reporting Rate: {len(self.rate) / 5:.1f} Changes per Second")
        try:
            self.top.after(50, self._poll)
        except tk.TclError:
            pass

    def _apply_defaults(self):
        """Signals ALL SYNC doesn't mention are 0 (digital/analog) or empty (serial)."""
        if not self.sig:
            return
        full = self.find_var.get().strip() != ""
        for s in self.sig.signals:
            if s.kind in "DAS" and s.num not in self.values:
                self.values[s.num] = "" if s.kind == "S" else 0
        for iid in self._all_leaf_ids():
            sg = self.sig.by_num.get(int(iid[2:]))
            if sg and sg.num in self.checked:
                self._draw_sig(iid, sg, full)

    def _all_leaf_ids(self):
        stack = list(self.tree.get_children())
        while stack:
            i = stack.pop()
            if i.startswith("s:"):
                yield i
            else:
                stack.extend(self.tree.get_children(i))

    def _fmt_time(self, t):
        dt = max(0.0, t - self.t0)
        h, rem = divmod(dt, 3600)
        m, s = divmod(rem, 60)
        return f"{int(h):02d}:{int(m):02d}:{s:06.3f}"

    def _on_change(self, num, value, t):
        self.rate.append(t)
        self.values[num] = value
        s = self.sig.by_num.get(num) if self.sig else None
        if s is None:
            name, kind = f"<signal #{num}>", "?"
        else:
            name, kind = s.name, s.kind
            if num not in self.checked:
                return
            iid = f"s:{num}"
            if self.tree.exists(iid):
                self._draw_sig(iid, s, self.find_var.get().strip() != "")
        tags = [kind] + (["rise"] if kind == "D" and value in (1, True) else [])
        icon = {"D": "↑" if value in (1, True) else "↓", "A": "∿", "S": "abc"}.get(kind, "?")
        self.trace.insert("", "end", values=(icon, name, sigfile.format_value(kind, value), self._fmt_time(t)),
                          tags=tags)
        kids = self.trace.get_children()
        if len(kids) > MAX_TRACE_ROWS:
            self.trace.delete(*kids[:len(kids) - MAX_TRACE_ROWS])
        if not self.paused:
            self.trace.see(self.trace.get_children()[-1])

    # ---------------- trace tools ----------------
    def insert_stamp(self):
        self.trace.insert("", "end", values=("⏱", f"──── Timestamp {self.stamp_no} ────", "",
                                             self._fmt_time(time.time())), tags=["stamp"])
        self.stamp_no += 1
        self.stamp_btn.config(text=f"Insert Timestamp {self.stamp_no} (Alt-T)")
        if not self.paused:
            self.trace.see(self.trace.get_children()[-1])

    def clear_trace(self):
        self.trace.delete(*self.trace.get_children())

    def toggle_pause(self):
        self.paused = not self.paused
        self.pause_btn.config(text="Resume Scroll" if self.paused else "Pause Scroll")

    def export(self):
        p = filedialog.asksaveasfilename(parent=self.top, defaultextension=".csv",
                                         filetypes=[("CSV", "*.csv"), ("Text", "*.txt")],
                                         initialfile=f"trace_{time.strftime('%Y%m%d_%H%M%S')}.csv")
        if not p:
            return
        with open(p, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["type", "signal", "value", "time"])
            for iid in self.trace.get_children():
                w.writerow(self.trace.item(iid, "values"))

    def _trace_jump(self, ev):
        iid = self.trace.identify_row(ev.y)
        if not iid or not self.sig:
            return
        name = self.trace.set(iid, "sig")
        s = next((x for x in self.sig.signals if x.name == name), None)
        if s and self.tree.exists(f"s:{s.num}"):
            self.tree.see(f"s:{s.num}")
            self.tree.selection_set(f"s:{s.num}")
            self.tree.focus(f"s:{s.num}")

    def close(self):
        if self.source:
            self.source.stop()
        self.top.destroy()


def session_factory_present(dbg) -> bool:
    return dbg.session_factory is not None


def open_debugger(root, **kw) -> SignalDebugger:
    return SignalDebugger(root, **kw)
