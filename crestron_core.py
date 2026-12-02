"""
crestron_core.py - engine for Portal System - AV Toolkit

Everything that talks to the network lives here; no GUI code. The GUI
(crestron_toolkit.py) and the CLI both sit on top of this module.

Features
  * Crestron UDP autodiscovery (port 41794) - broadcast per NIC + unicast sweep
  * Q-SYS discovery listener (QDP multicast 224.0.23.175:2467) - experimental
  * Console sessions over SSH (paramiko, optional) or CTP/Telnet (41795)
  * Editable command profile (JSON) so command syntax can be fixed without code
  * Device templates with per-device placeholders for bulk configuration
  * Change log (JSON lines) + CSV export
  * Credential store (OS keychain via `keyring` if installed, else memory only)
  * Firmware minimum-version rules per model
  * SFTP file browse / upload / download (SSH devices that allow it)
"""

from __future__ import annotations

import csv
import datetime as _dt
import getpass
import ipaddress
import json
import os
import platform
import queue
import re
import select
import socket
import struct
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Iterable

try:  # optional: real SSH support
    import paramiko  # type: ignore
except Exception:  # pragma: no cover
    paramiko = None

try:  # optional: OS keychain for passwords
    import keyring  # type: ignore
except Exception:  # pragma: no cover
    keyring = None

try:  # optional: accurate NIC list with netmasks
    import psutil  # type: ignore
except Exception:  # pragma: no cover
    psutil = None

APP_NAME = "Portal System - AV Toolkit"
APP_VERSION = "2.1.1"
APP_ID = "PortalSystemAVToolkit"

CRESTRON_DISCOVERY_PORT = 41794
CRESTRON_CTP_PORT = 41795
QSYS_QDP_GROUP = "224.0.23.175"
QSYS_QDP_PORT = 2467

# --------------------------------------------------------------------------
# Paths / config
# --------------------------------------------------------------------------


def config_dir() -> Path:
    if sys.platform.startswith("win"):
        base = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    d = base / APP_ID
    old = base / "AVDeviceToolkit"            # folder used before the rename
    if not d.exists() and old.exists():
        import shutil
        try:
            shutil.copytree(old, d)               # keep settings, templates, log, known_hosts
        except OSError:
            pass
    (d / "templates").mkdir(parents=True, exist_ok=True)
    (d / "reports").mkdir(parents=True, exist_ok=True)
    return d


def _now_iso() -> str:
    return _dt.datetime.now().isoformat(timespec="seconds")


# --------------------------------------------------------------------------
# Device model
# --------------------------------------------------------------------------


@dataclass(eq=False)  # identity-hashed so devices can be dict keys
class Device:
    ip: str
    hostname: str = ""
    model: str = ""
    firmware: str = ""
    build_date: str = ""
    serial: str = ""          # TSID / serial shown in the description (#XXXXXXXX)
    mac: str = ""
    description: str = ""     # full description string from the reply
    vendor: str = "Crestron"  # Crestron / Q-SYS
    first_seen: str = field(default_factory=_now_iso)
    last_seen: str = field(default_factory=_now_iso)
    online: bool = True
    notes: str = ""
    username: str = ""        # per-device login override (password lives in keyring)
    protocol: str = "auto"    # auto / ssh / ctp
    last_protocol: str = ""   # what worked last time in auto mode (tried first next time)
    category: str = ""        # Control / Camera / Access control / Audio / DSP ...
    found_by: str = ""        # CIP / QDP / ONVIF / UPnP / Bonjour / MAC / Manual
    firmware_flag: str = ""   # "", "OK", "OUTDATED"

    @property
    def key(self) -> str:
        return (self.mac or self.ip).lower()

    def to_row(self) -> dict:
        return asdict(self)


# --------------------------------------------------------------------------
# Crestron discovery protocol
# --------------------------------------------------------------------------
#
# Request : 0x14 00 00 00 01 04 00 03 00 00 + sender hostname, zero padded to 256
# Reply   : 0x15 ...  hostname at offset 10 (null terminated, 256 bytes),
#           description string at offset 266, e.g.
#           "CP4 Control System [v2.8001.00056 (Jan 10 2025), #8A2B3C4D] @E-00107fabcdef"
#
# The parser below is deliberately forgiving: if the fixed offsets do not
# hold for some model it falls back to pulling printable strings out of the
# packet, so odd firmware still shows up in the list.

_DISC_HEADER = b"\x14\x00\x00\x00\x01\x04\x00\x03\x00\x00"
_MAC_RE = re.compile(r"@E-([0-9A-Fa-f]{12})")
_FW_RE = re.compile(r"\[\s*v?([0-9][0-9A-Za-z\.\-_]*)")
_DATE_RE = re.compile(r"\(([A-Za-z]{3}\s+\d{1,2}\s+\d{4})\)")
_SERIAL_RE = re.compile(r"#\s*([0-9A-Fa-f]{6,})")


def build_discovery_packet(sender_name: str | None = None) -> bytes:
    name = (sender_name or socket.gethostname() or "TOOLKIT")[:255]
    raw = name.encode("ascii", "ignore")
    return _DISC_HEADER + raw + b"\x00" * (256 - len(raw))


def _cstr(b: bytes) -> str:
    return b.split(b"\x00", 1)[0].decode("ascii", "ignore").strip()


def parse_description(desc: str) -> dict:
    out = {"model": "", "firmware": "", "build_date": "", "serial": "", "mac": ""}
    if not desc:
        return out
    m = _MAC_RE.search(desc)
    if m:
        h = m.group(1).lower()
        out["mac"] = ":".join(h[i:i + 2] for i in range(0, 12, 2))
    m = _FW_RE.search(desc)
    if m:
        out["firmware"] = m.group(1).rstrip(".")
    m = _DATE_RE.search(desc)
    if m:
        out["build_date"] = m.group(1)
    m = _SERIAL_RE.search(desc)
    if m:
        out["serial"] = m.group(1).upper()
    model = desc.split("[", 1)[0].strip()
    # "CP4 Control System" -> keep the first token as model, that is what Toolbox shows
    out["model"] = model.split()[0] if model else ""
    return out


def parse_discovery_reply(data: bytes, ip: str) -> Device | None:
    if not data or data[0] != 0x15:
        return None
    hostname, desc = "", ""
    if len(data) >= 266:
        hostname = _cstr(data[10:266])
        desc = _cstr(data[266:])
    if not desc or not hostname:
        strings = [s.decode("ascii", "ignore") for s in re.findall(rb"[\x20-\x7e]{3,}", data[1:])]
        if not hostname and strings:
            hostname = strings[0]
        if not desc:
            desc = next((s for s in strings if "[" in s or "@E-" in s), strings[-1] if strings else "")
    info = parse_description(desc)
    return Device(ip=ip, hostname=hostname, description=desc, vendor="Crestron", category="Control",
                  found_by="CIP", **info)


# --------------------------------------------------------------------------
# Network interfaces
# --------------------------------------------------------------------------


@dataclass
class Interface:
    name: str
    ip: str
    netmask: str = "255.255.255.0"

    @property
    def network(self) -> ipaddress.IPv4Network:
        return ipaddress.IPv4Network(f"{self.ip}/{self.netmask}", strict=False)

    @property
    def broadcast(self) -> str:
        return str(self.network.broadcast_address)

    def label(self) -> str:
        return f"{self.name}  {self.ip}/{self.network.prefixlen}"


def list_interfaces() -> list[Interface]:
    result: list[Interface] = []
    if psutil is not None:
        try:
            for name, addrs in psutil.net_if_addrs().items():
                for a in addrs:
                    if a.family == socket.AF_INET and not a.address.startswith("127."):
                        result.append(Interface(name, a.address, a.netmask or "255.255.255.0"))
            if result:
                return result
        except Exception:
            pass
    # Fallback without psutil: every IPv4 the hostname resolves to, plus default route IP.
    ips: set[str] = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(info[4][0])
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ips.add(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    for ip in sorted(ips):
        if not ip.startswith("127."):
            result.append(Interface("adapter", ip, "255.255.255.0"))
    return result


def expand_targets(spec: str) -> list[str]:
    """'192.168.1.0/24', '10.0.0.10-10.0.0.50', '10.0.0.5', comma separated."""
    out: list[str] = []
    for part in [p.strip() for p in spec.replace(";", ",").split(",") if p.strip()]:
        if "/" in part:
            net = ipaddress.IPv4Network(part, strict=False)
            hosts = list(net.hosts()) or [net.network_address]
            if len(hosts) > 4096:
                raise ValueError(f"{part} is too large (max 4096 hosts per range)")
            out += [str(h) for h in hosts]
        elif "-" in part:
            a, b = [x.strip() for x in part.split("-", 1)]
            start = ipaddress.IPv4Address(a)
            if "." not in b:  # 10.0.0.10-50
                b = a.rsplit(".", 1)[0] + "." + b
            end = ipaddress.IPv4Address(b)
            if int(end) - int(start) > 4096:
                raise ValueError(f"{part} is too large (max 4096 hosts per range)")
            out += [str(ipaddress.IPv4Address(i)) for i in range(int(start), int(end) + 1)]
        else:
            out.append(str(ipaddress.IPv4Address(part)))
    return out


# --------------------------------------------------------------------------
# Discovery engine
# --------------------------------------------------------------------------


def discover_crestron(
    interfaces: Iterable[Interface] | None = None,
    timeout: float = 3.0,
    unicast_targets: Iterable[str] = (),
    extra_broadcasts: Iterable[str] = (),
    on_device: Callable[[Device], None] | None = None,
    sender_name: str | None = None,
    stop_event: threading.Event | None = None,
    broadcast: bool = True,
) -> list[Device]:
    """Broadcast (per NIC) and optionally unicast the discovery packet; collect replies."""
    interfaces = list(interfaces) if interfaces is not None else list_interfaces()
    packet = build_discovery_packet(sender_name)
    socks: list[socket.socket] = []

    def _mk(bind_ip: str, port: int) -> socket.socket | None:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.bind((bind_ip, port))
            s.setblocking(False)
            return s
        except OSError:
            return None

    # Listener on 41794 (some devices answer to the well-known port). Optional:
    # fails quietly if Toolbox already owns it.
    listener = _mk("", CRESTRON_DISCOVERY_PORT)
    if listener:
        socks.append(listener)

    per_if: list[tuple[socket.socket, Interface]] = []
    for itf in interfaces:
        s = _mk(itf.ip, 0)
        if s:
            per_if.append((s, itf))
            socks.append(s)
    generic = _mk("", 0)
    if generic:
        socks.append(generic)

    def _send(s: socket.socket, addr: str) -> None:
        try:
            s.sendto(packet, (addr, CRESTRON_DISCOVERY_PORT))
        except OSError:
            pass

    if broadcast:
        for s, itf in per_if:
            _send(s, itf.broadcast)
            _send(s, "255.255.255.255")
        if generic:
            for b in extra_broadcasts:
                _send(generic, b)
            if not per_if:
                _send(generic, "255.255.255.255")

    found: dict[str, Device] = {}
    own_ips = {i.ip for i in interfaces}
    targets = list(unicast_targets)
    sender = generic or (per_if[0][0] if per_if else None)
    deadline = time.time() + timeout
    t_idx = 0

    while time.time() < deadline and socks:
        if stop_event and stop_event.is_set():
            break
        # trickle unicast probes so we do not flood the network (~500 pps)
        if sender and t_idx < len(targets):
            for _ in range(25):
                if t_idx >= len(targets):
                    break
                _send(sender, targets[t_idx])
                t_idx += 1
            if t_idx < len(targets):
                deadline = max(deadline, time.time() + 1.0)
        r, _, _ = select.select(socks, [], [], 0.05)
        for s in r:
            try:
                while True:
                    data, (ip, _port) = s.recvfrom(4096)
                    if ip in own_ips and data[:1] == b"\x14":
                        continue  # our own broadcast echoed back
                    dev = parse_discovery_reply(data, ip)
                    if dev and dev.key not in found:
                        found[dev.key] = dev
                        if on_device:
                            on_device(dev)
            except (BlockingIOError, OSError):
                pass
    for s in socks:
        s.close()
    return list(found.values())


QSYS_QDP_QUERY_PORTS = (2467, 2468)
# Same query format Q-SYS software sends (seen in a capture: device.ioframe.* to 2467 and 2468).
# Cores also announce on their own every ~1 s, so these only speed things up / wake quiet devices.
QSYS_QUERIES = ("device.*", "device.core.*", "device.ioframe.*")


def send_qdp_queries(interfaces: Iterable[Interface] | None = None) -> int:
    sent = 0
    for itf in list(interfaces) if interfaces is not None else list_interfaces():
        try:
            q = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            q.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 4)
            q.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(itf.ip))
            for ref in QSYS_QUERIES:
                msg = f"<QDP><query_ref>{ref}</query_ref></QDP>".encode()
                for port in QSYS_QDP_QUERY_PORTS:
                    q.sendto(msg, (QSYS_QDP_GROUP, port))
                    sent += 1
            q.close()
        except OSError:
            continue
    return sent


def parse_qdp(data: bytes, ip: str) -> Device | None:
    """Parse a Q-SYS QDP announcement (XML). Format checked against a real Core 110f:
    <QDP><control><design_pretty>..</design_pretty>..</control>
         <device><name>..</name><part_number>Core 110f</part_number><lan_a_ip>..</lan_a_ip>..</device></QDP>
    Query packets (<QDP><query_ref>) carry no device and are ignored."""
    try:
        root = ET.fromstring(data.decode("utf-8", "ignore").strip("\x00").strip())
    except ET.ParseError:
        return None
    node = root if root.tag == "device" else root.find(".//device")
    if node is None:
        return None

    def g(el, tag: str) -> str:
        x = el.find(tag) if el is not None else None
        return (x.text or "").strip() if x is not None and x.text else ""
    ctrl = root.find(".//control")
    design = g(ctrl, "design_pretty")
    role = g(ctrl, "role")
    extras = [f"Design: {design}" if design else "", f"role {role}" if role else "",
              "primary" if g(ctrl, "primary") == "1" else "",
              "redundant" if g(ctrl, "redundant") == "1" else "",
              "secure comms" if g(node, "secure_comm") == "enabled" else ""]
    return Device(
        ip=g(node, "lan_a_ip") or ip,
        hostname=g(node, "name"),
        model=g(node, "part_number") or g(node, "type"),
        firmware=g(node, "version") or g(node, "firmware"),
        mac=g(node, "lan_a_mac").lower(),
        description=" | ".join(x for x in extras if x) or g(node, "type"),
        vendor="Q-SYS", category="Audio / DSP", found_by="QDP",
    )


def discover_qsys(timeout: float = 5.0, on_device: Callable[[Device], None] | None = None,
                  stop_event: threading.Event | None = None) -> list[Device]:
    """EXPERIMENTAL: passively listen for Q-SYS QDP announcements (XML over multicast)."""
    found: dict[str, Device] = {}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("", QSYS_QDP_PORT))
        s.settimeout(0.25)
    except OSError:
        return []
    joined = 0
    for itf in list_interfaces() or [Interface("any", "0.0.0.0")]:   # join on every adapter
        try:
            mreq = socket.inet_aton(QSYS_QDP_GROUP) + socket.inet_aton(itf.ip)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            joined += 1
        except OSError:
            pass
    if not joined:
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                         struct.pack("4sl", socket.inet_aton(QSYS_QDP_GROUP), socket.INADDR_ANY))
        except OSError:
            s.close()
            return []
    send_qdp_queries()
    end = time.time() + timeout
    while time.time() < end:
        if stop_event and stop_event.is_set():
            break
        try:
            data, (ip, _) = s.recvfrom(8192)
        except socket.timeout:
            continue
        except OSError:
            break
        dev = parse_qdp(data, ip)
        if dev and dev.key not in found:
            found[dev.key] = dev
            if on_device:
                on_device(dev)
    s.close()
    return list(found.values())


# --------------------------------------------------------------------------
# Firmware rules
# --------------------------------------------------------------------------


def _ver_tuple(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v or ""))


def check_firmware(dev: Device, rules: dict[str, str]) -> str:
    """rules: {"CP4": "2.8001.00056", "TSW-*": "3.002"}. Longest matching prefix wins."""
    if not dev.firmware or not dev.model:
        return ""
    best = None
    for pattern, minv in rules.items():
        p = pattern.rstrip("*").upper()
        if dev.model.upper().startswith(p) and (best is None or len(p) > len(best[0])):
            best = (p, minv)
    if not best:
        return ""
    return "OUTDATED" if _ver_tuple(dev.firmware) < _ver_tuple(best[1]) else "OK"


# --------------------------------------------------------------------------
# Command profile (editable JSON)
# --------------------------------------------------------------------------

DEFAULT_PROFILE: dict = {
    "_comment": (
        "Console command definitions. Edit freely - if a command's syntax differs on "
        "your firmware, fix it here. {value} is replaced by what you type in the form. "
        "Verify unfamiliar commands on a device with HELP <command> first."
    ),
    "profile_version": 7,
    "time_format": "%H:%M:%S %m-%d-%Y",
    "error_patterns": ["Bad or Incomplete Command", "ERROR:", "Invalid", "not recognized"],
    "info": {
        "Version": "VER",
        "Info": "INFO",
        "Hostname": "HOSTNAME",
        "IP Config": "IPCONFIG",
        "Ethernet status": "ESTATUS",
        "Uptime": "UPTIME",
        "Time": "TIME",
        "Time zone": "TIMEZONE",
        "SNTP": "SNTP",
        "Auto discovery": "AUTODISCOVERY",
        "SSL": "SSL",
        "Program info": "PROGCOMMENTS:1 || PROGCOMMENTS",
        "Error log": "ERR",
        "Licenses": "SHOWLICENSE",
        "Free disk": "FREE",
    },
    "settings": [
        {"key": "hostname", "group": "Network", "label": "Hostname", "cmd": "HOSTNAME {value}",
         "validate": "hostname", "reboot": True,
         "read": "HOSTNAME", "regex": "Host\\s*Name\\s*[:=]\\s*(\\S+)"},
        {"key": "dhcp", "group": "Network", "label": "DHCP", "cmd": "DHCP 0 {value} || DHCP {value}",
         "choices": ["ON", "OFF"], "reboot": True,
         "read": "IPCONFIG", "regex": "DHCP[\\s\\.]*:\\s*(\\w+)"},
        {"key": "ip", "group": "Network", "label": "Static IP address", "cmd": "IPADDRESS 0 {value} || IPADDRESS {value}",
         "validate": "ipv4", "reboot": True,
         "read": "IPCONFIG", "regex": "^\\s*IP\\s*Address[\\s\\.]*:\\s*([\\d\\.]+)"},
        {"key": "mask", "group": "Network", "label": "Subnet mask", "cmd": "IPMASK 0 {value} || IPMASK {value}",
         "validate": "ipv4", "reboot": True,
         "read": "IPCONFIG", "regex": "Subnet\\s*Mask[\\s\\.]*:\\s*([\\d\\.]+)"},
        {"key": "gateway", "group": "Network", "label": "Default gateway", "cmd": "DEFROUTER 0 {value} || DEFROUTER {value}",
         "validate": "ipv4", "reboot": True,
         "read": "IPCONFIG", "regex": "Default\\s*Gateway[\\s\\.]*:\\s*([\\d\\.]+)"},
        {"key": "dns_add", "group": "Network", "label": "Add DNS server", "cmd": "ADDDNS {value}",
         "validate": "ipv4", "reboot": True,
         "read": "IPCONFIG", "regex": "DNS\\s*Servers?[\\s\\.]*:\\s*([\\d\\.]+)"},
        {"key": "dns_remove", "group": "Network", "label": "Remove DNS server", "cmd": "REMDNS {value}",
         "validate": "ipv4", "reboot": True},
        {"key": "domain", "group": "Network", "label": "Domain name", "cmd": "DOMAIN {value}",
         "read": "IPCONFIG", "regex": "Domain\\s*Name[\\s\\.]*:\\s*(\\S+)"},
        {"key": "timezone", "group": "Time", "label": "Time zone", "cmd": "TIMEZONE {value}",
         "read": "TIMEZONE", "regex": "^\\s*(\\S.*?\\(UTC[^)]*\\))",
         "list_cmd": "TIMEZONE LIST", "list_regex": "^\\s*(\\d{1,3})\\b\\s*[-:.)]?\\s*(.+?)\\s*$"},
        {"key": "sntp_server", "group": "Time", "label": "SNTP server", "cmd": "SNTP START SERVER:{value} || SNTP SERVER:{value}",
         "read": "SNTP", "regex": "Server[^:\\n]*:\\s*([\\w\\.\\-]+)"},
        {"key": "sntp_sync", "group": "Time", "label": "SNTP sync now", "cmd": "SNTP SYNC", "novalue": True},
        {"key": "time", "group": "Time", "label": "Time & date (HH:MM:SS MM-DD-YYYY)", "cmd": "TIME {value} || TIMEDATE {value}",
         "read": "TIME", "regex": "Time/Date\\s*:\\s*(\\d{1,2}:\\d{2}:\\d{2}\\s+\\d{1,2}-\\d{1,2}-\\d{4})"},
        {"key": "autodiscovery", "group": "Services", "label": "Auto discovery",
         "cmd": "AUTODISCOVERY {value}", "choices": ["ON", "OFF"],
         "read": "AUTODISCOVERY", "regex": "\\b(ON|OFF|ENABLED|DISABLED)\\b"},
        {"key": "webserver", "group": "Services", "label": "Web server", "cmd": "WEBSERVER {value}",
         "choices": ["ON", "OFF"], "reboot": True,
         "read": "WEBSERVER", "regex": "\\b(ON|OFF|ENABLED|DISABLED)\\b"},
        {"key": "ssl", "group": "Services", "label": "SSL", "cmd": "SSL {value}",
         "choices": ["OFF", "SELF"], "reboot": True,
         "read": "SSL", "regex": "\\b(OFF|SELF|CA)\\b"},
    ],
    "debug": {
        "_comment": "Commands for the Debug tab. {slot} = program slot number.",
        "error_log": "ERR PLOGCURRENT || ERR",
        "program_info": "PROGCOMMENTS:{slot} || PROGCOMMENTS -P:{slot} || PROGCOMMENTS",
        "ip_table": "IPTABLE -P:{slot}",
        "restart_program": "PROGRESET -P:{slot}",
        "stop_program": "STOPPROG -P:{slot}",
        "stimulus": {
            "_comment": ("Console command the Signal Debugger uses to set a signal (captured from Toolbox on an "
                         "AV3). Placeholders: {slot} program, {num} decimal signal number, {numhex} 8-digit hex, "
                         "{value} 0/1 or analog, {qtext} serial with \\xHH escapes for quotes and control "
                         "characters, {text} serial as typed, {hexvalue} serial as [53][74]..."),
            "digital": "SETSIGNAL:{slot} {num} {value}",
            "analog": "SETSIGNAL:{slot} {num} {value}",
            "serial": "SETSIGNAL:{slot} {num} \"{qtext}\""
        },
        "watch": [
            {"label": "Uptime", "cmd": "UPTIME"},
            {"label": "IP table (slot 1)", "cmd": "IPTABLE -P:1"},
            {"label": "Ethernet status", "cmd": "ESTATUS"},
            {"label": "Free RAM", "cmd": "RAMFREE"},
            {"label": "Task status", "cmd": "TASKSTAT"},
            {"label": "Error log", "cmd": "ERR"}
        ]
    },
    "actions": [
        {"label": "Reboot", "cmd": "REBOOT", "confirm": True, "drops_connection": True},
        {"label": "Restart program slot 1", "cmd": "PROGRESET -P:1", "confirm": True},
        {"label": "Sync clock to this PC", "cmd": "TIME {now} || TIMEDATE {now}", "confirm": True},
        {"label": "Clear error log", "cmd": "CLEARERR", "confirm": True},
        {"label": "Factory restore", "cmd": "RESTORE", "confirm": "danger",
         "answer": "Y", "drops_connection": True},
    ],
}


def load_profile() -> dict:
    p = config_dir() / "command_profile.json"
    if not p.exists():
        p.write_text(json.dumps(DEFAULT_PROFILE, indent=2))
        return json.loads(json.dumps(DEFAULT_PROFILE))
    try:
        prof = json.loads(p.read_text())
    except Exception:
        return json.loads(json.dumps(DEFAULT_PROFILE))
    changed = _migrate_profile(prof)
    changed = _migrate_v3(prof) or changed
    changed = _migrate_v4(prof) or changed
    changed = _migrate_v5(prof) or changed
    if int(prof.get("profile_version", 1)) < 6:
        prof.setdefault("debug", {}).setdefault("stimulus", json.loads(json.dumps(
            DEFAULT_PROFILE["debug"]["stimulus"])))
        prof["profile_version"] = 6
        changed = True
    if int(prof.get("profile_version", 1)) < 7:
        # v7: SETSIGNAL found in a Toolbox capture - fill in stimulus commands that are still blank
        stim = prof.setdefault("debug", {}).setdefault("stimulus", {})
        for k, v in DEFAULT_PROFILE["debug"]["stimulus"].items():
            if not stim.get(k) or k == "_comment":
                stim[k] = v
        prof["profile_version"] = 7
        changed = True
    if changed:
        save_profile(prof)
    return prof


def _migrate_profile(prof: dict) -> bool:
    """Apply fixes learned from real devices to profiles saved by older versions."""
    if int(prof.get("profile_version", 1)) >= 2:
        return False
    # v2: DATE is not a command on 4-Series panels - TIME shows and sets both.
    if prof.get("info", {}).get("Date") == "DATE":
        del prof["info"]["Date"]
    prof["settings"] = [s for s in prof.get("settings", []) if s.get("cmd") != "DATE {value}"]
    for s in prof["settings"]:
        if s.get("key") == "time" and s.get("cmd") == "TIME {value}":
            s["label"] = "Time & date (HH:MM:SS MM-DD-YYYY)"
    acts = prof.setdefault("actions", [])
    if not any("{now}" in a.get("cmd", "") for a in acts):
        acts.insert(min(1, len(acts)), {"label": "Sync clock to this PC", "cmd": "TIME {now}", "confirm": True})
    prof.setdefault("time_format", DEFAULT_PROFILE["time_format"])
    prof["profile_version"] = 2
    return True


def _migrate_v3(prof: dict) -> bool:
    """v3: settings learn how to read their current value back; Debug tab commands."""
    if int(prof.get("profile_version", 1)) >= 3:
        return False
    defaults = {s["key"]: s for s in DEFAULT_PROFILE["settings"]}
    for s in prof.get("settings", []):
        d = defaults.get(s.get("key"))
        if d:
            for k in ("read", "regex", "list_cmd", "list_regex"):
                if k in d and k not in s:
                    s[k] = d[k]
            if s.get("key") == "timezone" and s.get("label", "").startswith("Time zone (number"):
                s["label"] = d["label"]
    prof.setdefault("debug", json.loads(json.dumps(DEFAULT_PROFILE["debug"])))
    prof["profile_version"] = 3
    return True


def _norm_choice(value: str, choices: list[str] | None) -> str:
    v = value.strip()
    if not choices:
        return v
    up = v.upper()
    if up in [c.upper() for c in choices]:
        return up
    if up in ("ENABLED", "ENABLE", "TRUE", "1", "YES") and "ON" in choices:
        return "ON"
    if up in ("DISABLED", "DISABLE", "FALSE", "0", "NO") and "OFF" in choices:
        return "OFF"
    return v


def read_commands(profile: dict) -> list[str]:
    """Unique console commands needed to read every setting's current value."""
    seen: list[str] = []
    for s in profile.get("settings", []):
        for c in (s.get("read"), s.get("list_cmd")):
            if c and c not in seen:
                seen.append(c)
    return seen


def parse_current(outputs: dict[str, str], profile: dict) -> dict[str, str]:
    """outputs: {command: console output}. Returns {setting key: current value}."""
    cur: dict[str, str] = {}
    for s in profile.get("settings", []):
        cmd, rx = s.get("read"), s.get("regex")
        if not cmd or not rx or cmd not in outputs:
            continue
        try:
            m = re.search(rx, outputs[cmd], re.IGNORECASE | re.MULTILINE)
        except re.error:
            continue
        if m:
            cur[s["key"]] = _norm_choice(m.group(1), s.get("choices"))
    return cur


def parse_list(text: str, regex: str) -> list[tuple[str, str]]:
    """Parse e.g. TIMEZONE LIST into [(number, description)]."""
    out = []
    try:
        rx = re.compile(regex, re.IGNORECASE)
    except re.error:
        return out
    for ln in text.splitlines():
        m = rx.match(ln)
        if m and len(m.groups()) >= 2:
            out.append((m.group(1), m.group(2)))
    return out


def match_list_item(current: str, items: list[tuple[str, str]]) -> str | None:
    """Find the list entry whose description matches the device's current text."""
    c = re.sub(r"\s+", " ", current).strip().lower()
    if not c:
        return None
    for num, desc in items:
        d = re.sub(r"\s+", " ", desc).strip().lower()
        if c in d or d in c:
            return f"{num}  {desc}"
    utc = re.search(r"utc[^)]*", c)
    if utc:  # fall back to the UTC offset plus the first word ("central")
        word = c.split()[0]
        for num, desc in items:
            dl = desc.lower()
            if utc.group(0) in dl and word in dl:
                return f"{num}  {desc}"
    return None


_ERRLINE_RE = re.compile(r"^\s*\d+\.\s*(Error|Warning|Notice|Info|Ok)\b", re.IGNORECASE)


def classify_log_line(line: str) -> str:
    m = _ERRLINE_RE.match(line)
    if m:
        return m.group(1).lower()
    low = line.lower()
    for k in ("error", "warning", "notice"):
        if k in low:
            return k
    return "info"


_IPT_RE = re.compile(r"^\s*([0-9A-Fa-f]{1,2})\s+(\S+)\s+(ONLINE|OFFLINE)\s+(.*)$", re.IGNORECASE)


def parse_ip_table(text: str) -> list[dict]:
    rows = []
    for ln in text.splitlines():
        m = _IPT_RE.match(ln)
        if m:
            rows.append({"ipid": m.group(1).upper(), "type": m.group(2), "status": m.group(3).upper(),
                         "rest": m.group(4).strip()})
    return rows


_V4_UPGRADES = {  # old default -> syntax from Crestron's 3-Series reference guide (Doc. 7150C)
    "DHCP {value}": "DHCP 0 {value} || DHCP {value}",
    "IPADDRESS {value}": "IPADDRESS 0 {value} || IPADDRESS {value}",
    "IPMASK {value}": "IPMASK 0 {value} || IPMASK {value}",
    "DEFROUTER {value}": "DEFROUTER 0 {value} || DEFROUTER {value}",
    "SNTP SERVER:{value}": "SNTP START SERVER:{value} || SNTP SERVER:{value}",
    "TIME {value}": "TIME {value} || TIMEDATE {value}",
    "TIME {now}": "TIME {now} || TIMEDATE {now}",
    "ERR": "ERR PLOGCURRENT || ERR",
}


def _migrate_v4(prof: dict) -> bool:
    """v4: documented syntax with fallbacks. Only replaces entries still at the old default,
    so commands you edited yourself are left alone."""
    if int(prof.get("profile_version", 1)) >= 4:
        return False
    for s in prof.get("settings", []) + prof.get("actions", []):
        if s.get("cmd") in _V4_UPGRADES:
            s["cmd"] = _V4_UPGRADES[s["cmd"]]
    dbg = prof.get("debug", {})
    if dbg.get("error_log") in _V4_UPGRADES:
        dbg["error_log"] = _V4_UPGRADES[dbg["error_log"]]
    prof["profile_version"] = 4
    return True


def _migrate_v5(prof: dict) -> bool:
    """v5: 'PROGCOMMENTS -P:1' returns 'invalid argument(s)' on real hardware."""
    if int(prof.get("profile_version", 1)) >= 5:
        return False
    dbg = prof.get("debug", {})
    if dbg.get("program_info") == "PROGCOMMENTS -P:{slot}":
        dbg["program_info"] = DEFAULT_PROFILE["debug"]["program_info"]
    info = prof.get("info", {})
    if info.get("Program info") == "PROGCOMMENTS":
        info["Program info"] = DEFAULT_PROFILE["info"]["Program info"]
    prof["profile_version"] = 5
    return True


def pc_time(profile: dict | None = None) -> str:
    """This PC's local time in the device's TIME format (seen on TS-1070: 09:06:09 11-18-2026)."""
    fmt = (profile or {}).get("time_format") or DEFAULT_PROFILE["time_format"]
    return _dt.datetime.now().strftime(fmt)


def save_profile(profile: dict) -> None:
    (config_dir() / "command_profile.json").write_text(json.dumps(profile, indent=2))


_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?$")


def validate_value(kind: str | None, value: str) -> str | None:
    """Return an error message, or None if fine."""
    if not kind:
        return None
    if kind == "ipv4":
        try:
            ipaddress.IPv4Address(value)
        except ValueError:
            return f"'{value}' is not a valid IPv4 address"
    if kind == "hostname" and not _HOST_RE.match(value):
        return "Hostname: letters, digits and hyphens only, max 63 chars, no leading/trailing hyphen"
    return None


# --------------------------------------------------------------------------
# Credentials
# --------------------------------------------------------------------------


class CredentialStore:
    """Usernames live in settings.json; passwords in the OS keychain when `keyring`
    is installed, otherwise only in memory for this run (never written to disk)."""

    SERVICE = "AVDeviceToolkit"   # unchanged after the rename so saved passwords keep working

    def __init__(self, settings: "Settings"):
        self.settings = settings
        self._mem: dict[str, str] = {}

    @property
    def persistent(self) -> bool:
        return keyring is not None

    def _id(self, dev: Device | None) -> str:
        return dev.key if dev and dev.username else "__default__"

    def get(self, dev: Device | None = None) -> tuple[str, str]:
        ident = self._id(dev)
        user = dev.username if dev and dev.username else self.settings.data.get("default_username", "admin")
        pw = self._mem.get(ident)
        if pw is None and keyring is not None:
            try:
                pw = keyring.get_password(self.SERVICE, ident)
            except Exception:
                pw = None
        if pw is None and ident != "__default__":
            # per-device username without its own password -> fall back to default password
            return user, self.get(None)[1]
        return user, pw or ""

    def is_set(self, dev: Device | None = None) -> bool:
        """True once a login was entered this run (even a blank one for auth-off devices)."""
        return self._id(dev) in self._mem or "__default__" in self._mem

    def set(self, username: str, password: str, dev: Device | None = None, remember: bool = True) -> None:
        if dev is not None:
            dev.username = username
        else:
            self.settings.data["default_username"] = username
            self.settings.save()
        ident = self._id(dev)
        self._mem[ident] = password
        if remember and keyring is not None:
            try:
                keyring.set_password(self.SERVICE, ident, password)
            except Exception:
                pass


class Settings:
    DEFAULTS = {
        "default_username": "admin",
        "discovery_timeout": 3.0,
        "preferred_protocol": "auto",
        "ssh_port": 22,
        "ctp_port": CRESTRON_CTP_PORT,
        "command_timeout": 8.0,
        "max_parallel": 8,
        "firmware_rules": {},
        "include_qsys": False,
        "auto_refresh_seconds": 0,
        "sweep_ranges": "",
        "sender_name": "",
        "update_source": "",
        "dev_mode": False,
    }

    def __init__(self):
        self.path = config_dir() / "settings.json"
        self.data = dict(self.DEFAULTS)
        if self.path.exists():
            try:
                self.data.update(json.loads(self.path.read_text()))
            except Exception:
                pass

    def save(self) -> None:
        self.path.write_text(json.dumps(self.data, indent=2))


# --------------------------------------------------------------------------
# Change log
# --------------------------------------------------------------------------


class ChangeLog:
    def __init__(self):
        self.path = config_dir() / "changelog.jsonl"
        self._lock = threading.Lock()
        self.listeners: list[Callable[[dict], None]] = []

    def add(self, dev: Device, command: str, ok: bool, output: str, kind: str = "command") -> dict:
        try:
            user = getpass.getuser()
        except Exception:
            user = ""
        entry = {
            "time": _now_iso(), "user": user, "ip": dev.ip, "hostname": dev.hostname,
            "model": dev.model, "mac": dev.mac, "kind": kind, "command": command,
            "ok": ok, "output": output[-2000:],
        }
        with self._lock:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
        for cb in list(self.listeners):
            try:
                cb(entry)
            except Exception:
                pass
        return entry

    def entries(self, limit: int = 5000) -> list[dict]:
        if not self.path.exists():
            return []
        lines = self.path.read_text(encoding="utf-8").splitlines()[-limit:]
        out = []
        for ln in lines:
            try:
                out.append(json.loads(ln))
            except Exception:
                pass
        return out

    def export_csv(self, dest: str | Path) -> int:
        rows = self.entries(10**7)
        cols = ["time", "user", "ip", "hostname", "model", "mac", "kind", "command", "ok", "output"]
        with open(dest, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
            w.writeheader()
            w.writerows(rows)
        return len(rows)


# --------------------------------------------------------------------------
# Console sessions
# --------------------------------------------------------------------------

_PROMPT_RE = re.compile(r"(?:^|\r|\n)([A-Za-z0-9_\-\.]{1,64})>\s*$")
_LOGIN_RE = re.compile(r"(?i)(user\s*name|login)\s*:\s*$")
_PASS_RE = re.compile(r"(?i)password\s*:\s*$")
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


class ConsoleError(Exception):
    pass


@dataclass
class CommandResult:
    command: str
    output: str
    ok: bool
    timed_out: bool = False


class ConsoleSession:
    protocol = "?"

    def __init__(self, host: str, username: str = "", password: str = "", port: int | None = None,
                 timeout: float = 8.0, error_patterns: Iterable[str] = ()):
        self.host, self.username, self.password = host, username, password
        self.port = port
        self.timeout = timeout
        self.prompt = ""
        self.error_patterns = [p.lower() for p in error_patterns]
        self.banner = ""
        self._lock = threading.Lock()

    # transport hooks -------------------------------------------------------
    def _send(self, data: str) -> None: raise NotImplementedError
    def _recv(self, wait: float) -> str: raise NotImplementedError
    def connect(self) -> "ConsoleSession": raise NotImplementedError
    def close(self) -> None: raise NotImplementedError

    def __enter__(self):
        return self.connect()

    def __exit__(self, *a):
        self.close()

    # shared logic ------------------------------------------------------------
    def _read_until(self, patterns: list[re.Pattern], timeout: float) -> tuple[str, int]:
        buf = ""
        end = time.time() + timeout
        while time.time() < end:
            chunk = self._recv(0.2)
            if chunk:
                buf += chunk
                clean = _ANSI_RE.sub("", buf)
                for i, p in enumerate(patterns):
                    if p.search(clean):
                        return clean, i
        return _ANSI_RE.sub("", buf), -1

    def _wait_prompt(self, timeout: float) -> str:
        pats = [_PROMPT_RE, _LOGIN_RE, _PASS_RE]
        # Listen first: a login prompt may already be on its way, and a blind
        # newline would be taken as an empty username.
        text, idx = self._read_until(pats, min(1.5, timeout))
        if idx < 0:
            self._send("\r\n")
            more, idx = self._read_until(pats, timeout)
            text += more
        if idx == 1:  # CTP login
            self._send(self.username + "\r\n")
            text2, idx2 = self._read_until([_PASS_RE, _PROMPT_RE], timeout)
            text += text2
            idx = 2 if idx2 == 0 else (0 if idx2 == 1 else -1)
        if idx == 2:
            self._send(self.password + "\r\n")
            text3, idx3 = self._read_until([_PROMPT_RE, _LOGIN_RE], timeout)
            text += text3
            if idx3 == 1:
                raise ConsoleError("Login failed (bad username/password)")
            idx = 0 if idx3 == 0 else -1
        if idx != 0:
            raise ConsoleError("Connected, but no console prompt was received")
        m = _PROMPT_RE.search(text)
        self.prompt = m.group(1) if m else ""
        self.banner = text
        return text

    def run(self, command: str, timeout: float | None = None, expect_prompt: bool = True,
            answer: str | None = None) -> CommandResult:
        """'CMD_A || CMD_B' tries CMD_A and falls back to CMD_B if the device rejects it,
        so one profile entry can cover 3-Series, 4-Series and panels."""
        alts = [c.strip() for c in command.split("||") if c.strip()] or [command]
        r = None
        for alt in alts:
            r = self._run_one(alt, timeout, expect_prompt, answer)
            if r.ok or r.timed_out:
                break
        return r

    def _run_one(self, command: str, timeout: float | None, expect_prompt: bool,
                 answer: str | None) -> CommandResult:
        with self._lock:
            self._recv(0.05)  # flush
            self._send(command + "\r\n")
            if not expect_prompt:
                text, _ = self._read_until([_PROMPT_RE, re.compile(r"\?\s*$")], 2.0)
                if answer:
                    self._send(answer + "\r\n")
                    text += self._read_until([_PROMPT_RE], 2.0)[0]
                return CommandResult(command, self._clean(command, text), True)
            pats = [_PROMPT_RE]
            if answer:
                pats.append(re.compile(r"(?i)(\(y/n\)|\[y/n\]|yes/no|are you sure)[^\n]*$"))
            text, idx = self._read_until(pats, timeout or self.timeout)
            if idx == 1 and answer:
                self._send(answer + "\r\n")
                t2, idx = self._read_until([_PROMPT_RE], timeout or self.timeout)
                text += t2
                idx = 0 if idx == 0 else -1
            out = self._clean(command, text)
            low = out.lower()
            ok = idx == 0 and not any(p in low for p in self.error_patterns)
            return CommandResult(command, out, ok, timed_out=(idx != 0))

    def _clean(self, command: str, text: str) -> str:
        lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        if lines and lines[0].strip().upper() == command.strip().upper():
            lines = lines[1:]
        elif lines and command and lines[0].strip().upper().endswith(command.strip().upper()):
            lines = lines[1:]
        while lines and (not lines[-1].strip() or _PROMPT_RE.search("\n" + lines[-1])):
            lines.pop()
        while lines and not lines[0].strip():
            lines.pop(0)
        return "\n".join(lines)


class CTPSession(ConsoleSession):
    """Crestron Terminal Protocol: telnet-style console on TCP 41795."""
    protocol = "ctp"
    IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240

    def connect(self):
        port = self.port or CRESTRON_CTP_PORT
        try:
            self.sock = socket.create_connection((self.host, port), timeout=self.timeout)
        except OSError as e:
            raise ConsoleError(f"CTP connect to {self.host}:{port} failed: {e}") from e
        self.sock.setblocking(False)
        self._wait_prompt(self.timeout)
        return self

    def _send(self, data: str) -> None:
        self.sock.sendall(data.encode("latin-1", "ignore"))

    def _recv(self, wait: float) -> str:
        r, _, _ = select.select([self.sock], [], [], wait)
        if not r:
            return ""
        try:
            data = self.sock.recv(65536)
        except (BlockingIOError, InterruptedError):
            return ""
        except OSError as e:
            raise ConsoleError(f"Connection lost: {e}") from e
        if not data:
            raise ConsoleError("Connection closed by device")
        return self._strip_iac(data).decode("latin-1", "ignore")

    def _strip_iac(self, data: bytes) -> bytes:
        out, i, reply = bytearray(), 0, bytearray()
        while i < len(data):
            b = data[i]
            if b == self.IAC and i + 1 < len(data):
                cmd = data[i + 1]
                if cmd in (self.DO, self.DONT, self.WILL, self.WONT) and i + 2 < len(data):
                    opt = data[i + 2]
                    if cmd == self.DO:
                        reply += bytes([self.IAC, self.WONT, opt])
                    elif cmd == self.WILL:
                        reply += bytes([self.IAC, self.DONT, opt])
                    i += 3
                    continue
                if cmd == self.SB:
                    end = data.find(bytes([self.IAC, self.SE]), i)
                    i = len(data) if end < 0 else end + 2
                    continue
                if cmd == self.IAC:
                    out.append(255)
                i += 2
                continue
            out.append(b)
            i += 1
        if reply:
            try:
                self.sock.sendall(bytes(reply))
            except OSError:
                pass
        return bytes(out)

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


def _host_keys_path() -> Path:
    return config_dir() / "known_hosts"


class SSHSession(ConsoleSession):
    protocol = "ssh"

    def connect(self):
        if paramiko is None:
            raise ConsoleError("SSH needs the 'paramiko' package:  pip install paramiko")
        port = self.port or 22
        client = paramiko.SSHClient()
        kh = _host_keys_path()
        if kh.exists():
            try:
                client.load_host_keys(str(kh))
            except Exception:
                pass

        class TOFU(paramiko.MissingHostKeyPolicy):
            # Trust on first use: record unknown keys; a CHANGED key still raises
            # BadHostKeyException because the stored key is loaded above.
            def missing_host_key(self, cl, hostname, key):
                cl.get_host_keys().add(hostname, key.get_name(), key)
                try:
                    cl.save_host_keys(str(kh))
                except Exception:
                    pass

        client.set_missing_host_key_policy(TOFU())
        try:
            client.connect(self.host, port=port, username=self.username or "crestron",
                           password=self.password, timeout=self.timeout, banner_timeout=self.timeout,
                           auth_timeout=self.timeout, look_for_keys=False, allow_agent=False)
        except paramiko.BadHostKeyException as e:
            raise ConsoleError(
                f"SSH host key for {self.host} CHANGED. If the device was replaced or reset, remove "
                f"its line from {kh} and try again.") from e
        except paramiko.AuthenticationException as first:
            # Password auth was refused. Try what else the device may allow:
            #  - "none": devices with authentication turned off may accept no credentials
            #  - keyboard-interactive: some firmware only offers this
            t = client.get_transport()
            user = self.username or "crestron"
            ok = False
            if t is not None and t.is_active():
                for attempt in ("none", "interactive"):
                    try:
                        if attempt == "none":
                            t.auth_none(user)
                        else:
                            t.auth_interactive(user, lambda title, instr, prompts: [self.password] * len(prompts))
                        ok = t.is_authenticated()
                    except Exception:  # noqa: BLE001
                        ok = False
                    if ok:
                        break
            if not ok:
                client.close()
                hint = "" if self.password else " - no password is set; if authentication is off, CTP is used instead"
                raise ConsoleError(f"SSH login failed (bad username/password){hint}") from first
        except Exception as e:
            client.close()
            raise ConsoleError(f"SSH connect to {self.host}:{port} failed: {e}") from e
        self.client = client
        self.chan = client.invoke_shell(width=200, height=50)
        self.chan.settimeout(0.0)
        self._wait_prompt(self.timeout)
        return self

    def _send(self, data: str) -> None:
        self.chan.send(data.encode("utf-8"))

    def _recv(self, wait: float) -> str:
        end = time.time() + wait
        buf = b""
        while time.time() < end:
            if self.chan.recv_ready():
                buf += self.chan.recv(65536)
                if not self.chan.recv_ready():
                    break
            elif self.chan.closed or self.chan.exit_status_ready():
                if not buf:
                    raise ConsoleError("Connection closed by device")
                break
            else:
                time.sleep(0.02)
        return buf.decode("utf-8", "ignore")

    def close(self):
        try:
            self.client.close()
        except Exception:
            pass

    # --- SFTP helpers ---------------------------------------------------------
    def sftp(self):
        return self.client.open_sftp()


def open_session(dev: Device, creds: CredentialStore, settings: Settings,
                 profile: dict | None = None) -> ConsoleSession:
    """Connect using the device's preferred protocol; 'auto' tries SSH then CTP."""
    user, pw = creds.get(dev)
    proto = dev.protocol if dev.protocol != "auto" else settings.data.get("preferred_protocol", "auto")
    errs = (profile or {}).get("error_patterns", DEFAULT_PROFILE["error_patterns"])
    tmo = float(settings.data.get("command_timeout", 8.0))
    if proto == "ssh":
        order = ["ssh"]          # explicit: error tells the user to install paramiko if missing
    elif proto == "ctp":
        order = ["ctp"]
    else:
        # No password = authentication is probably off. Those processors answer CTP without a
        # login, so try CTP first; with a password, SSH first (required once auth is on).
        order = ["ctp", "ssh"] if not pw else ["ssh", "ctp"]
        if paramiko is None:
            order = ["ctp"]
        if dev.last_protocol in order:                       # what worked last time goes first
            order.remove(dev.last_protocol)
            order.insert(0, dev.last_protocol)
    errors: list[str] = []
    for p in order:
        try:
            if p == "ssh":
                sess: ConsoleSession = SSHSession(dev.ip, user, pw, int(settings.data.get("ssh_port", 22)),
                                                  tmo, errs).connect()
            else:
                sess = CTPSession(dev.ip, user, pw, int(settings.data.get("ctp_port", CRESTRON_CTP_PORT)),
                                  tmo, errs).connect()
            if proto not in ("ssh", "ctp"):
                dev.last_protocol = p
            return sess
        except ConsoleError as e:
            errors.append(f"{p.upper()}: {e}")
            if "changed" in str(e).lower():      # host key changed: stop, don't silently fall back
                break
    if len(errors) == 1:
        raise ConsoleError(errors[0].split(": ", 1)[1])
    raise ConsoleError("Couldn't connect.\n" + "\n".join(errors))


# --------------------------------------------------------------------------
# High level operations
# --------------------------------------------------------------------------


def fill_placeholders(text: str, dev: Device, index: int = 1, extra: dict | None = None) -> str:
    vals = {
        "ip": dev.ip, "hostname": dev.hostname, "model": dev.model, "mac": dev.mac,
        "mac_short": dev.mac.replace(":", "")[-6:].upper(), "serial": dev.serial,
        "last_octet": dev.ip.rsplit(".", 1)[-1], "index": index,
        "now": pc_time(load_profile()),
    }
    vals.update(extra or {})
    used = set(re.findall(r"\{(\w+)", text))
    empty = [u for u in used if u in vals and vals[u] in ("", None)]
    if empty:
        raise ValueError(f"{dev.ip}: placeholder {{{empty[0]}}} is empty for this device "
                         f"(discover it first so model/hostname/MAC are known)")
    try:
        return text.format(**vals)
    except (KeyError, IndexError, ValueError) as e:
        raise ValueError(f"Bad placeholder in '{text}': {e}") from e


def identify(ips: list[str], timeout: float = 1.5) -> dict[str, Device]:
    """Unicast discovery to fill model/hostname/MAC for known IPs (no broadcast)."""
    found = discover_crestron(interfaces=[], timeout=timeout, unicast_targets=ips, broadcast=False)
    return {d.ip: d for d in found}


def collect_info(dev: Device, creds: CredentialStore, settings: Settings, profile: dict,
                 keys: Iterable[str] | None = None) -> dict[str, CommandResult]:
    results: dict[str, CommandResult] = {}
    with open_session(dev, creds, settings, profile) as s:
        for label, cmd in profile.get("info", {}).items():
            if keys and label not in keys:
                continue
            try:
                results[label] = s.run(cmd)
            except ConsoleError as e:
                results[label] = CommandResult(cmd, str(e), False)
                break
    return results


def run_commands(dev: Device, commands: list[str], creds: CredentialStore, settings: Settings,
                 profile: dict, log: ChangeLog | None = None, kind: str = "command",
                 progress: Callable[[str], None] | None = None,
                 stop_on_error: bool = True) -> list[CommandResult]:
    """Run a list of console commands. Lines starting with '!' are 'drop-connection'
    commands (e.g. !REBOOT) that do not wait for a prompt; 'CMD ?> Y' auto-answers a
    confirmation prompt with Y."""
    out: list[CommandResult] = []
    with open_session(dev, creds, settings, profile) as s:
        for raw in commands:
            raw = raw.strip()
            if not raw or raw.startswith("#"):
                continue
            drops = raw.startswith("!")
            cmd = raw.lstrip("!").strip()
            answer = None
            if "?>" in cmd:
                cmd, answer = [x.strip() for x in cmd.split("?>", 1)]
            if progress:
                progress(f"{dev.ip}: {cmd}")
            try:
                r = s.run(cmd, expect_prompt=not drops, answer=answer)
            except ConsoleError as e:
                if drops:  # a dropped connection is the expected outcome of !REBOOT etc.
                    r = CommandResult(cmd, "(connection closed by device - expected)", True)
                else:
                    r = CommandResult(cmd, str(e), False)
            out.append(r)
            if log:
                log.add(dev, cmd, r.ok, r.output, kind)
            if drops:
                break
            if not r.ok and stop_on_error:
                break
    return out


def bulk_run(devices: list[Device], commands: list[str], creds: CredentialStore, settings: Settings,
             profile: dict, log: ChangeLog | None = None,
             on_result: Callable[[Device, list[CommandResult] | None, str], None] | None = None,
             stop_event: threading.Event | None = None, stop_on_error: bool = True) -> None:
    """Run (placeholder-expanded) commands on many devices in parallel."""
    workers = max(1, int(settings.data.get("max_parallel", 8)))

    def job(idx: int, dev: Device):
        if stop_event and stop_event.is_set():
            return dev, None, "cancelled"
        try:
            cmds = [fill_placeholders(c, dev, idx) for c in commands]
            res = run_commands(dev, cmds, creds, settings, profile, log, "bulk", stop_on_error=stop_on_error)
            ok = all(r.ok for r in res)
            return dev, res, "OK" if ok else "FAILED"
        except (ConsoleError, ValueError) as e:
            if log:
                log.add(dev, "; ".join(commands), False, str(e), "bulk")
            return dev, None, f"ERROR: {e}"

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(job, i + 1, d) for i, d in enumerate(devices)]
        for f in as_completed(futs):
            dev, res, status = f.result()
            if on_result:
                on_result(dev, res, status)


# --------------------------------------------------------------------------
# Templates
# --------------------------------------------------------------------------


def list_templates() -> list[dict]:
    out = []
    for p in sorted((config_dir() / "templates").glob("*.json")):
        try:
            t = json.loads(p.read_text())
            t["_path"] = str(p)
            out.append(t)
        except Exception:
            pass
    if not out:
        sample = {
            "name": "Example - standard time & discovery",
            "description": "Sets SNTP + time zone, turns autodiscovery on. Edit to suit.",
            "commands": [
                "TIME {now}",
                "TIMEZONE 010",
                "SNTP SERVER:pool.ntp.org",
                "SNTP SYNC",
                "AUTODISCOVERY ON",
            ],
        }
        sample2 = {
            "name": "Example - rename by room",
            "description": "Hostname from placeholders: {index}, {last_octet}, {mac_short}, {model}. "
                           "Reboot line starts with ! so the drop is expected.",
            "commands": ["HOSTNAME RM{index:02d}-{model}", "!REBOOT"],
        }
        save_template(sample)
        save_template(sample2)
        return list_templates()
    return out


def save_template(t: dict) -> Path:
    safe = re.sub(r"[^A-Za-z0-9_\-]+", "_", t.get("name", "template")).strip("_") or "template"
    p = config_dir() / "templates" / f"{safe}.json"
    data = {k: v for k, v in t.items() if not k.startswith("_")}
    p.write_text(json.dumps(data, indent=2))
    return p


def delete_template(t: dict) -> None:
    if t.get("_path"):
        Path(t["_path"]).unlink(missing_ok=True)


# --------------------------------------------------------------------------
# Import / export
# --------------------------------------------------------------------------

EXPORT_COLS = ["vendor", "category", "found_by", "hostname", "ip", "mac", "model", "firmware", "firmware_flag", "build_date",
               "serial", "online", "first_seen", "last_seen", "notes", "description"]


def export_devices_csv(devices: list[Device], dest: str | Path) -> None:
    with open(dest, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=EXPORT_COLS, extrasaction="ignore")
        w.writeheader()
        for d in devices:
            w.writerow(d.to_row())


def save_project(devices: list[Device], dest: str | Path) -> None:
    Path(dest).write_text(json.dumps({"app": APP_NAME, "version": APP_VERSION, "saved": _now_iso(),
                                      "devices": [d.to_row() for d in devices]}, indent=2))


def load_project(src: str | Path) -> list[Device]:
    data = json.loads(Path(src).read_text())
    fields = set(Device.__dataclass_fields__)
    return [Device(**{k: v for k, v in row.items() if k in fields}) for row in data.get("devices", [])]


def write_info_report(results: dict[Device, dict[str, CommandResult]], dest: str | Path) -> None:
    with open(dest, "w", encoding="utf-8") as f:
        f.write(f"{APP_NAME} device report - {_now_iso()}\n\n")
        for dev, res in results.items():
            f.write("=" * 78 + "\n")
            f.write(f"{dev.hostname}  {dev.ip}  {dev.model}  fw {dev.firmware}  {dev.mac}\n")
            f.write("=" * 78 + "\n")
            for label, r in res.items():
                f.write(f"\n--- {label} ({r.command}) {'' if r.ok else '[!]'}\n{r.output}\n")
            f.write("\n")


# --------------------------------------------------------------------------
# Misc helpers
# --------------------------------------------------------------------------


def ping(host: str, timeout_s: int = 1) -> bool:
    if sys.platform.startswith("win"):
        cmd = ["ping", "-n", "1", "-w", str(timeout_s * 1000), host]
    elif sys.platform == "darwin":
        cmd = ["ping", "-c", "1", "-t", str(timeout_s), host]
    else:
        cmd = ["ping", "-c", "1", "-W", str(timeout_s), host]
    try:
        kw = {"creationflags": 0x08000000} if sys.platform.startswith("win") else {}
        return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=timeout_s + 2, **kw).returncode == 0
    except Exception:
        return False


def tcp_open(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def port_scan(host: str) -> dict[str, bool]:
    ports = {"SSH 22": 22, "HTTP 80": 80, "HTTPS 443": 443, "CIP 41794": 41794,
             "CTP 41795": 41795, "Secure CIP 41796": 41796, "Secure CTP 41797": 41797,
             "Q-SYS QRC 1710": 1710, "RTSP 554": 554, "HTTP-alt 8080": 8080}
    with ThreadPoolExecutor(max_workers=len(ports)) as ex:
        futs = {name: ex.submit(tcp_open, host, p) for name, p in ports.items()}
        return {name: f.result() for name, f in futs.items()}


def environment_summary() -> str:
    return (f"{APP_NAME} {APP_VERSION} | Python {platform.python_version()} | "
            f"SSH: {'yes' if paramiko else 'no (pip install paramiko)'} | "
            f"Keychain: {'yes' if keyring else 'no (pip install keyring)'} | "
            f"NIC detail: {'yes' if psutil else 'basic (pip install psutil)'}")


# --------------------------------------------------------------------------
# SIMPL signal debugging over the console (decoded from a Toolbox session)
# --------------------------------------------------------------------------
#   PROGREG                    -> " Program 1 is registered: AV"
#   SFTP /programNN/<name>.zig -> zip containing <name>.sig (signal names)
#   DBGSIGNAL:<slot> ALL ON    -> start reporting
#   DBGSIGNAL:<slot> ALL SYNC  -> dump every current value
#   reports: \x01\r\n<8 hex sig#>:<slot>=<value>\r\n\x03
#            digital 0/1, analog decimal, serial [53][74][72]... (hex bytes)

_PROGREG_RE = re.compile(r"Program\s+(\d+)\s+is registered:\s*(.*?)\s*$", re.MULTILINE)
DBG_REPORT_RE = re.compile(r"\x01\r?\n([0-9A-Fa-f]{8}):(\d+)=(.*?)\r?\n\x03", re.DOTALL)
_SERIAL_HEX_RE = re.compile(r"\[([0-9A-Fa-f]{2})\]")


def list_programs(sess: ConsoleSession) -> list[tuple[int, str]]:
    r = sess.run("PROGREG")
    return [(int(m.group(1)), m.group(2)) for m in _PROGREG_RE.finditer(r.output)]


def decode_debug_value(raw: str):
    """'1' -> 1, '45' -> 45, '[53][74]' -> 'St' (serial, latin-1)."""
    if raw.startswith("["):
        return bytes(int(h, 16) for h in _SERIAL_HEX_RE.findall(raw)).decode("latin-1")
    try:
        return int(raw)
    except ValueError:
        return raw


def parse_debug_reports(buf: str) -> tuple[list[tuple[int, int, object]], str]:
    """Pull complete reports out of buf. Returns ([(signal#, slot, value)], leftover text)."""
    out, last = [], 0
    for m in DBG_REPORT_RE.finditer(buf):
        out.append((int(m.group(1), 16), int(m.group(2)), decode_debug_value(m.group(3))))
        last = m.end()
    rest = buf[last:]
    k = rest.rfind("\x01")             # keep a partial report for next time
    return out, (rest[k:] if k >= 0 else "")


def fetch_program_sig(sess: ConsoleSession, slot: int) -> tuple[str, bytes] | None:
    """Download the program's signal names the way Toolbox does: /programNN/*.zig (zip) or *.sig."""
    if not isinstance(sess, SSHSession):
        return None
    import io
    import zipfile
    sftp = sess.sftp()
    try:
        for d in (f"/program{slot:02d}", f"/PROGRAM{slot:02d}", f"/simpl/app{slot:02d}"):
            try:
                names = sftp.listdir(d)
            except OSError:
                continue
            for ext in (".zig", ".sig"):
                for n in names:
                    if n.lower().endswith(ext):
                        with sftp.open(f"{d}/{n}", "rb") as fh:
                            data = fh.read()
                        if ext == ".sig":
                            return n, data
                        with zipfile.ZipFile(io.BytesIO(data)) as z:
                            for zn in z.namelist():
                                if zn.lower().endswith(".sig"):
                                    return zn, z.read(zn)
        return None
    finally:
        sftp.close()
