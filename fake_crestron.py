#!/usr/bin/env python3
"""
fake_crestron.py - simulated Crestron devices for testing the toolkit without hardware.

Each fake device answers UDP discovery on 41794 and offers a CTP console on 41795.
On Linux every 127.0.0.x address works out of the box, so this starts three devices:

    python fake_crestron.py               # 127.0.0.2 .. 127.0.0.4, auth off
    python fake_crestron.py --auth        # require admin / password

Then:  python crestron_toolkit.py discover --sweep 127.0.0.2-4
(On Windows/macOS use --ips with addresses that exist on your PC.)
"""
import argparse
import sys
import socket
import socketserver
import threading

DEVICES = [
    ("CP4-LOBBY", "CP4", "2.8001.00056", "Jan 10 2025", "8A2B3C4D", "00107fa1b2c3"),
    ("TSW-1070-RM101", "TSW-1070", "3.002.1061", "Mar 03 2024", "1F2E3D4C", "00107fd4e5f6"),
    ("DM-NVX-360-TX1", "DM-NVX-360", "6.1.4878.00080", "Aug 22 2023", "77AA88BB", "00107f0a0b0c"),
]


class State:
    def __init__(self, host, model, fw, date, tsid, mac):
        self.host, self.model, self.fw, self.date, self.tsid, self.mac = host, model, fw, date, tsid, mac
        self.settings = {"DHCP": "ON", "IPMASK": "255.255.255.0", "DEFROUTER": "172.20.254.1",
                         "TIMEZONE": "010", "AUTODISCOVERY": "ON", "SNTP": "time.google.com"}

    def description(self):
        return f"{self.model} Control System [v{self.fw} ({self.date}), #{self.tsid}] @E-{self.mac}"


def discovery_server(ip, st: State):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, 41794))
    while True:
        data, addr = s.recvfrom(2048)
        if data[:1] != b"\x14":
            continue
        host = st.host.encode()
        reply = b"\x15\x00\x00\x00\x01\x00\x00\x00\x00\x00" + host + b"\x00" * (256 - len(host))
        reply += st.description().encode() + b"\x00" * 64
        s.sendto(reply, addr)


SIG_PATH = None


def make_handler(ip, st: State, auth):
    class H(socketserver.StreamRequestHandler):
        def w(self, s):
            self.wfile.write(s.encode())

        def readline(self):
            line = self.rfile.readline()
            if not line:
                raise ConnectionError
            return line.decode(errors="ignore").strip()

        def _report(self, num, v):
            if isinstance(v, str):
                v = "".join(f"[{ord(c):02X}]" for c in v)
            with self.lock:
                self.w(f"\x01\r\n{num:08X}:1={v}\r\n\x03")

        def _dbg(self, W, arg):
            """DBGSIGNAL behaviour as described by a real AV3's 'DBGSIGNAL ?'."""
            import random, time
            if not SIG_PATH:
                return "Bad or Incomplete Command"
            import sigfile
            if not hasattr(self, "sigs"):
                self.sigs = [x for x in sigfile.load_sig(SIG_PATH).signals if x.kind in "DAS"]
                self.vals = {x.num: (0 if x.kind != "S" else "") for x in self.sigs}
                self.flag_on, self.ignore = set(), set()
                self.cmd_count = 0
            self.cmd_count += 1
            a = arg.upper().split()
            if a == ["RESET"]:
                self.dbg_on = False; self.flag_on.clear(); self.ignore.clear(); return ""
            if a == ["ALL", "ON"]:
                self.dbg_on = True; return ""
            if a == ["ALL", "OFF"]:
                self.dbg_on = False; return ""
            def reporting(n):
                return (self.dbg_on and n not in self.ignore) or n in self.flag_on
            if a == ["ALL", "SYNC"]:
                for x in self.sigs:              # only non-zero / non-empty, like the real thing
                    if self.vals[x.num] not in (0, ""):
                        self._report(x.num, self.vals[x.num])
                if not getattr(self, "streaming", False):
                    self.streaming = True
                    def stream():
                        rnd = random.Random(2)
                        while True:
                            time.sleep(rnd.uniform(0.05, 0.2))
                            x = rnd.choice(self.sigs)
                            self.vals[x.num] = (1 - self.vals[x.num]) if x.kind == "D" else (
                                rnd.randint(0, 65535) if x.kind == "A" else f"Stream{rnd.randint(1,9)},C-SPAN\r")
                            if reporting(x.num):
                                try:
                                    self._report(x.num, self.vals[x.num])
                                except OSError:
                                    return
                    threading.Thread(target=stream, daemon=True).start()
                return ""
            if len(a) >= 2:
                try:
                    n = int(a[0], 16) if a[0].startswith("0X") else int(a[0])
                except ValueError:
                    return "invalid argument(s)"
                rest = a[1:]
                if rest == ["ON"]: self.flag_on.add(n); return ""
                if rest == ["OFF"]: self.flag_on.discard(n); return ""
                if rest == ["IGNORE", "ON"]: self.ignore.add(n); return ""
                if rest == ["IGNORE", "OFF"]: self.ignore.discard(n); return ""
                if rest == ["SYNC"] and n in self.vals: self._report(n, self.vals[n]); return ""
            return "invalid argument(s)"

        def _setsig(self, arg):
            """SETSIGNAL:1 96 1 | SETSIGNAL:1 169 555 | SETSIGNAL:1 193 "text" (as captured from Toolbox)."""
            import re
            if not hasattr(self, "vals"):
                self._dbg("DBGSIGNAL:1", "RESET")
            m = re.match(r'\s*(\d+)\s+(?:"(.*)"|(\d+))\s*$', arg)
            if not m:
                return "invalid argument(s)"
            n = int(m.group(1))
            if n not in self.vals:
                return "invalid argument(s)"
            if m.group(2) is not None:
                v = re.sub(r"\\x([0-9A-Fa-f]{2})", lambda h: chr(int(h.group(1), 16)), m.group(2))
            else:
                v = int(m.group(3))
            self.vals[n] = v
            if (self.dbg_on and n not in self.ignore) or n in self.flag_on:
                threading.Timer(0.02, self._report, (n, v)).start()
            return ""

        def handle(self):
            self.lock = threading.Lock()
            self.dbg_on = False
            p = f"\r\n{st.model}>"
            try:
                if auth:
                    self.w("Username: ")
                    u = self.readline()
                    self.w("Password: ")
                    pw = self.readline()
                    if (u, pw) != ("admin", "password"):
                        self.w("\r\nLogin failed\r\nUsername: ")
                        return
                self.w(f"{st.model} Console" + p)
                while True:
                    cmd = self.readline()
                    if not cmd:
                        self.w(p)
                        continue
                    self.w(cmd + "\r\n")   # echo like a real console
                    word, _, arg = cmd.partition(" ")
                    W = word.upper()
                    if W in ("DHCP", "IPADDRESS", "IPMASK", "DEFROUTER") and arg.startswith("0 "):
                        arg = arg[2:]          # documented "<cmd> 0 <value>" adapter form
                    if W == "TIMEDATE":
                        W = "TIME"
                    if W == "TIME":
                        if arg:
                            out = ""
                            st.settings["TIME"] = arg
                        else:
                            import datetime
                            out = " Current Time/Date: " + st.settings.get(
                                "TIME", datetime.datetime.now().strftime("%H:%M:%S %m-%d-%Y"))
                    elif W == "TIMEZONE" and not arg:
                        out = ("Central Standard Time  (UTC-06:00)\r\nDST Entry: 2nd Sunday in March at 02:00:00.000"
                               "\r\nDST Exit:  1st Sunday in November at 02:00:00.000\r\n"
                               "System is not currently in Daylight Savings Time mode.")
                    elif W == "IPTABLE":
                        out = ("IP Table:\r\nCIP_ID  Type    Status    DevID   Port   IP Address/SiteName\r\n"
                               "     3  Gway    ONLINE            41794  127.0.0.1\r\n"
                               "    1A  Peer    OFFLINE           41794  10.1.1.55\r\n"
                               "    1B  Peer    ONLINE            41794  10.1.1.56")
                    elif W == "ERR":
                        out = ("1. Notice: App 1 # 2026-11-18 07:55:01 # Program started\r\n"
                               "2. Warning: SimplSharpPro[App01] # 2026-11-18 07:58:12 # Device 1A went offline\r\n"
                               "3. Error: SimplSharpPro[App01] # 2026-11-18 08:01:44 # Exception in RoomLogic")
                    elif W == "PROGCOMMENTS":
                        out = "Program File: ICS_Training.lpz\r\nCompiler Rev: 4.2\r\nProgrammer: Training"
                    elif W in ("RAMFREE", "TASKSTAT", "ESTATUS"):
                        out = f"{W} ok"
                    elif W == "PROGREG":
                        out = " Program 1 is registered: VC4 Brightsign \r\n Program 10 is registered: Color "
                    elif W.startswith("SETSIGNAL:"):
                        out = self._setsig(arg)
                    elif W.startswith("DBGSIGNAL:"):
                        out = self._dbg(W, arg)
                    elif W == "DATE":
                        out = "ERROR: Bad or Incomplete Command"

                    elif W == "VER":
                        out = f"{st.description()}"
                    elif W == "HOSTNAME":
                        if arg:
                            st.host = arg
                            out = ""
                        else:
                            out = f"Host Name: {st.host}"
                    elif W == "IPCONFIG":
                        out = (f"Ethernet Adapter [LAN]:\r\n   DHCP ....... : {st.settings['DHCP']}\r\n"
                               f"   IP Address . : {ip}\r\n   Subnet Mask  : {st.settings['IPMASK']}\r\n"
                               f"   Default Gateway : {st.settings['DEFROUTER']}")
                    elif W == "TIMEZONE" and arg.upper() == "LIST":
                        out = ("004 (UTC-08:00) Pacific Time (US & Canada)\r\n"
                               "010 (UTC-06:00) Central Time (US & Canada)\r\n"
                               "011 (UTC-05:00) Eastern Time (US & Canada)")
                    elif W in ("DHCP", "IPMASK", "DEFROUTER", "TIMEZONE", "AUTODISCOVERY", "IPADDRESS"):
                        if arg:
                            st.settings[W] = arg
                            out = f"{W} set to {arg}. Reboot required." if W != "TIMEZONE" else ""
                        else:
                            out = f"{W}: {st.settings.get(W, '?')}"
                    elif W == "SNTP":
                        if arg.upper().startswith("SERVER:"):
                            st.settings["SNTP"] = arg.split(":", 1)[1]
                            out = ""
                        else:
                            out = f"SNTP: Enabled\r\nSNTP Server: {st.settings['SNTP']}"
                    elif W == "UPTIME":
                        out = "The system has been running for 12 days, 4 hours, 2 minutes"
                    elif W == "INFO":
                        out = f"{st.model} Cntrl Eng [v{st.fw}, #{st.tsid}]"
                    elif W == "REBOOT":
                        self.w("Rebooting system.  Please wait...\r\n")
                        return
                    elif W == "RESTORE":
                        self.w("Restore will erase all settings. Are you sure? (y/n)")
                        ans = self.readline()
                        out = "Restoring defaults..." if ans.upper().startswith("Y") else "Cancelled"
                        if ans.upper().startswith("Y"):
                            self.w(out + "\r\n")
                            return
                    elif W in ("BYE", "EXIT"):
                        return
                    else:
                        out = "Bad or Incomplete Command"
                    with self.lock:
                        self.w((out + "\r\n" if out else "") + p)
            except (ConnectionError, BrokenPipeError, ConnectionResetError):
                pass
    return H


def trace_server(ip, sig_path):
    """JSON-lines live-signal feed for the Signal Debugger (port 41900)."""
    import json, random, time
    sys.path.insert(0, __import__("os").path.dirname(__file__))
    import sigfile
    sf = sigfile.load_sig(sig_path)
    sigs = [x for x in sf.signals if x.kind in "DAS"]
    values = {x.num: (0 if x.kind != "S" else "") for x in sigs}
    by_num = {x.num: x for x in sigs}

    class T(socketserver.StreamRequestHandler):
        def handle(self):
            watched = set(by_num)
            lock = threading.Lock()
            alive = [True]

            def send(obj):
                with lock:
                    self.wfile.write((json.dumps(obj) + "\n").encode())

            def chatter():  # random program activity, ~3 changes/s
                rnd = random.Random(1)
                while alive[0]:
                    time.sleep(rnd.uniform(0.1, 0.6))
                    pool = [n for n in watched if n in by_num] or list(by_num)
                    s = by_num[rnd.choice(pool)]
                    v = (1 - values[s.num]) if s.kind == "D" else (
                        rnd.randint(0, 65535) if s.kind == "A" else f"sim {time.strftime('%H:%M:%S')}\r")
                    values[s.num] = v
                    if s.num in watched:
                        try:
                            send({"n": s.num, "v": v})
                        except OSError:
                            return
            send({"info": f"fake processor {ip}: {len(sigs)} signals from {sig_path}"})
            threading.Thread(target=chatter, daemon=True).start()
            try:
                for line in self.rfile:
                    msg = json.loads(line)
                    if msg.get("op") == "watch":
                        watched = set(msg.get("nums", []))
                        for n in list(watched)[:300]:      # current values, like Debugger on connect
                            if n in values:
                                send({"n": n, "v": values[n]})
                    elif msg.get("op") == "set" and msg.get("n") in values:
                        values[msg["n"]] = msg["v"]
                        send({"n": msg["n"], "v": msg["v"]})
            except (OSError, ValueError):
                pass
            finally:
                alive[0] = False
    srv = TS((ip, 41900), T)
    srv.serve_forever()


class TS(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ips", default="127.0.0.2,127.0.0.3,127.0.0.4")
    ap.add_argument("--auth", action="store_true", help="require admin/password")
    ap.add_argument("--sig", help=".sig file - also serve a live signal feed on port 41900 for the Signal Debugger")
    a = ap.parse_args()
    for ip, spec in zip(a.ips.split(","), DEVICES):
        st = State(*spec)
        threading.Thread(target=discovery_server, args=(ip, st), daemon=True).start()
        srv = TS((ip, 41795), make_handler(ip, st, a.auth))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        print(f"fake {st.model:<12} {st.host:<18} on {ip}  (discovery 41794, CTP 41795)")
        if a.sig:
            global SIG_PATH
            SIG_PATH = a.sig
            threading.Thread(target=trace_server, args=(ip, a.sig), daemon=True).start()
            print(f"     live signal feed on {ip}:41900 from {a.sig}")
    print("Ctrl+C to stop")
    threading.Event().wait()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
