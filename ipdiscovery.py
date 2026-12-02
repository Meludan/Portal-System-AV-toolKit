"""
ipdiscovery.py - find cameras, access-control and other IP devices (Axis, Avigilon, Verkada,
Gallagher, any ONVIF device...) alongside Crestron and Q-SYS.

Methods
  ONVIF    WS-Discovery Probe to 239.255.255.250:3702. Axis, Avigilon and most IP cameras/NVRs.
  UPnP     SSDP M-SEARCH to 239.255.255.250:1900, then the device's description XML.
  Bonjour  mDNS query for _axis-video._tcp.local (Axis) on 224.0.0.251:5353.
  MAC      ARP table + manufacturer MAC prefixes (OUI). For brands with no local discovery
           protocol (Verkada is cloud-managed; Gallagher publishes none). Same subnet only:
           MAC addresses don't cross routers.

All of these are local-network multicast/broadcast methods; they don't cross VLANs unless the
network forwards multicast. Use the unicast sweep range for Crestron across subnets.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Iterable

import crestron_core as core
from crestron_core import Device, Interface

# ---------------------------------------------------------------------------
# Manufacturer MAC prefixes (IEEE OUI). Extend in <config>/oui_vendors.json:
#   {"00:11:22": ["Brand", "Camera"]}
# ---------------------------------------------------------------------------
OUI_VENDORS: dict[str, tuple[str, str]] = {
    # Axis Communications AB - all four registered prefixes
    "00:40:8C": ("Axis", "Camera"), "AC:CC:8E": ("Axis", "Camera"),
    "B8:A4:4F": ("Axis", "Camera"), "E8:27:25": ("Axis", "Camera"),
    # Avigilon (00:1F:92 was Avigilon Corporation, now registered to Motorola Solutions)
    "00:18:85": ("Avigilon", "Camera"), "00:1F:92": ("Avigilon", "Camera"),
    "70:1A:D5": ("Avigilon Alta", "Camera / Access"),
    # Verkada - "All Verkada MAC addresses start with E0:A7:00"
    "E0:A7:00": ("Verkada", "Camera / Security"),
    # Gallagher Group Limited
    "00:90:1D": ("Gallagher", "Access control"), "C0:6B:C7": ("Gallagher", "Access control"),
    # seen on your own gear
    "00:10:7F": ("Crestron", "Control"), "00:60:74": ("Q-SYS", "Audio / DSP"),
}

# Words in ONVIF scopes / UPnP manufacturer fields -> brand + type
BRAND_WORDS = [("axis", "Axis", "Camera"), ("avigilon", "Avigilon", "Camera"), ("verkada", "Verkada", "Camera"),
               ("gallagher", "Gallagher", "Access control"), ("crestron", "Crestron", "Control"),
               ("q-sys", "Q-SYS", "Audio / DSP"), ("qsc", "Q-SYS", "Audio / DSP")]

SOURCES = {
    "onvif": "ONVIF cameras (Axis, Avigilon, most IP cameras)",
    "mdns": "Axis Bonjour",
    "ssdp": "UPnP devices",
    "mac": "Identify by MAC (Verkada, Gallagher, Axis, Avigilon...)",
}


def oui_table() -> dict[str, tuple[str, str]]:
    t = dict(OUI_VENDORS)
    p = core.config_dir() / "oui_vendors.json"
    if p.exists():
        try:
            for k, v in json.loads(p.read_text()).items():
                if not k.startswith("_"):
                    t[norm_mac(k)[:8].upper()] = (v[0], v[1] if len(v) > 1 else "")
        except Exception:  # noqa: BLE001
            pass
    else:
        p.write_text(json.dumps({"_comment": "Add your own MAC prefixes: \"AA:BB:CC\": [\"Brand\", \"Type\"]"},
                                indent=2))
    return t


def norm_mac(mac: str) -> str:
    """'0-10-7f-a0-de-db' / '00107FA0DEDB' / '0:10:7f:...' -> '00:10:7f:a0:de:db'."""
    mac = mac.strip().lower()
    if re.fullmatch(r"[0-9a-f]{12}", mac):
        return ":".join(mac[i:i + 2] for i in range(0, 12, 2))
    parts = re.split(r"[:\-\.]", mac)
    if len(parts) == 3 and all(len(p) == 4 for p in parts):          # cisco 0010.7fa0.dedb
        h = "".join(parts)
        return ":".join(h[i:i + 2] for i in range(0, 12, 2))
    if len(parts) == 6:
        return ":".join(p.zfill(2) for p in parts)
    return mac


def vendor_for_mac(mac: str, table: dict | None = None) -> tuple[str, str] | None:
    if not mac:
        return None
    return (table or oui_table()).get(norm_mac(mac)[:8].upper())


def brand_from_text(*texts: str) -> tuple[str, str] | None:
    blob = " ".join(t for t in texts if t).lower()
    for word, brand, cat in BRAND_WORDS:
        if word in blob:
            return brand, cat
    return None


def _send_multicast(payload: bytes, group: str, port: int, interfaces: list[Interface],
                    bind_port: int = 0) -> list[socket.socket]:
    """One socket per adapter, so the query goes out of every NIC; replies come back to it."""
    socks = []
    for itf in interfaces or [Interface("any", "0.0.0.0")]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((itf.ip if itf.ip != "0.0.0.0" else "", bind_port))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 4)
            if itf.ip != "0.0.0.0":
                s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(itf.ip))
            s.sendto(payload, (group, port))
            s.setblocking(False)
            socks.append(s)
        except OSError:
            continue
    return socks


def _collect(socks: list[socket.socket], timeout: float, handle: Callable[[bytes, str], None],
             stop: threading.Event | None = None, resend: Callable[[], None] | None = None) -> None:
    import select
    end = time.time() + timeout
    resent = False
    while time.time() < end and socks:
        if stop is not None and stop.is_set():
            break
        if resend and not resent and time.time() > end - timeout / 2:   # multicast is lossy: ask twice
            resend()
            resent = True
        r, _, _ = select.select(socks, [], [], 0.1)
        for s in r:
            try:
                while True:
                    data, (ip, _p) = s.recvfrom(65535)
                    try:
                        handle(data, ip)
                    except Exception:  # noqa: BLE001 - one odd device must not stop the search
                        pass
            except (BlockingIOError, OSError):
                pass
    for s in socks:
        s.close()


def _finish(dev: Device, found: dict, on_device, table) -> None:
    """Fill brand/type from MAC prefix if we have one, de-duplicate, report."""
    v = vendor_for_mac(dev.mac, table)
    if v:
        dev.vendor, dev.category = v[0], dev.category or v[1]
    k = dev.key
    if k in found:
        old = found[k]
        for f in ("hostname", "model", "firmware", "serial", "mac", "description", "category"):
            if not getattr(old, f) and getattr(dev, f):
                setattr(old, f, getattr(dev, f))
        return
    found[k] = dev
    if on_device:
        on_device(dev)


# ---------------------------------------------------------------------------
# ONVIF WS-Discovery
# ---------------------------------------------------------------------------
WSD_GROUP, WSD_PORT = "239.255.255.250", 3702


def onvif_probe(types: str | None = "dn:NetworkVideoTransmitter") -> bytes:
    t = f"<d:Types>{types}</d:Types>" if types else ""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
        'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
        'xmlns:dn="http://www.onvif.org/ver10/network/wsdl">'
        f'<e:Header><w:MessageID>uuid:{uuid.uuid4()}</w:MessageID>'
        '<w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>'
        '<w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>'
        f'</e:Header><e:Body><d:Probe>{t}</d:Probe></e:Body></e:Envelope>'
    ).encode()


def _xml_text(xml: str, local: str) -> str:
    m = re.search(rf"<(?:\w+:)?{local}[^>]*>(.*?)</(?:\w+:)?{local}>", xml, re.S)
    return m.group(1).strip() if m else ""


def parse_onvif_match(data: bytes, ip: str) -> Device | None:
    xml = data.decode("utf-8", "replace")
    if "ProbeMatch" not in xml:
        return None
    scopes = _xml_text(xml, "Scopes").split()
    xaddrs = _xml_text(xml, "XAddrs").split()
    info: dict[str, str] = {}
    for sc in scopes:
        m = re.match(r"onvif://www\.onvif\.org/(\w+)/(.*)", sc, re.I)
        if m:
            key, val = m.group(1).lower(), urllib.parse.unquote(m.group(2)).strip("/")
            info.setdefault(key, val)
    name, hw = info.get("name", ""), info.get("hardware", "")
    # prefer the IP in XAddrs that matches the sender (multi-homed devices list several)
    addr_ip = ip
    for xa in xaddrs:
        h = urllib.parse.urlparse(xa).hostname or ""
        if h == ip:
            addr_ip = h
            break
    brand = brand_from_text(name, hw, " ".join(scopes))
    mac = info.get("mac", "")
    host = name.replace("_", " ")
    if brand and host.strip().lower() in (brand[0].lower(), "axis", "avigilon"):
        host = ""                                      # scope 'name' is often just the brand
    dev = Device(ip=addr_ip, hostname=host, model=hw, mac=norm_mac(mac) if mac else "",
                 vendor=brand[0] if brand else (name.split()[0] if name else "ONVIF"),
                 description=" | ".join(x for x in (f"ONVIF {xaddrs[0]}" if xaddrs else "",
                                                    info.get("location", "")) if x))
    dev.category = brand[1] if brand else "Camera / ONVIF"
    dev.found_by = "ONVIF"
    return dev


def discover_onvif(interfaces=None, timeout: float = 3.0, on_device=None, stop=None) -> list[Device]:
    interfaces = list(interfaces) if interfaces is not None else core.list_interfaces()
    table, found = oui_table(), {}
    probes = [onvif_probe("dn:NetworkVideoTransmitter"), onvif_probe("tds:Device"), onvif_probe(None)]
    socks: list[socket.socket] = []
    for p in probes:
        socks += _send_multicast(p, WSD_GROUP, WSD_PORT, interfaces)

    def resend():
        for s in socks:
            try:
                s.sendto(probes[0], (WSD_GROUP, WSD_PORT))
            except OSError:
                pass

    def handle(data, ip):
        d = parse_onvif_match(data, ip)
        if d:
            _finish(d, found, on_device, table)
    _collect(socks, timeout, handle, stop, resend)
    return list(found.values())


# ---------------------------------------------------------------------------
# SSDP / UPnP
# ---------------------------------------------------------------------------
SSDP_GROUP, SSDP_PORT = "239.255.255.250", 1900
SSDP_SEARCH = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
               "MX: 2\r\nST: {st}\r\nUSER-AGENT: PortalSystem/1.0 UPnP/1.1\r\n\r\n")


def parse_ssdp_headers(data: bytes) -> dict[str, str]:
    lines = data.decode("utf-8", "replace").split("\r\n")
    if not lines or not lines[0].upper().startswith(("HTTP/1.1 200", "NOTIFY")):
        return {}
    h = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            h[k.strip().upper()] = v.strip()
    return h


def parse_upnp_description(xml: bytes) -> dict[str, str]:
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return {}
    out = {}
    dev = next((el for el in root.iter() if el.tag.split("}")[-1] == "device"), None)
    if dev is None:
        return out
    for el in dev:
        tag = el.tag.split("}")[-1]
        if tag in ("friendlyName", "manufacturer", "modelName", "modelNumber", "serialNumber",
                   "modelDescription", "presentationURL", "UDN"):
            out[tag] = (el.text or "").strip()
    return out


def _private(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_link_local
    except ValueError:
        return False


def discover_ssdp(interfaces=None, timeout: float = 3.0, on_device=None, stop=None,
                  show_all: bool = False) -> list[Device]:
    """show_all=False keeps only devices whose maker we recognise (by name or MAC prefix):
    every PC, printer and TV also answers UPnP."""
    interfaces = list(interfaces) if interfaces is not None else core.list_interfaces()
    table, found = oui_table(), {}
    seen_loc: dict[str, str] = {}
    socks: list[socket.socket] = []
    for st in ("ssdp:all", "upnp:rootdevice"):
        socks += _send_multicast(SSDP_SEARCH.format(st=st).encode(), SSDP_GROUP, SSDP_PORT, interfaces)

    def handle(data, ip):
        h = parse_ssdp_headers(data)
        loc = h.get("LOCATION", "")
        if loc and ip not in seen_loc and _private(urllib.parse.urlparse(loc).hostname or ""):
            seen_loc[ip] = loc + "\n" + h.get("SERVER", "")
    _collect(socks, timeout, handle, stop)

    def describe(ip):
        loc, server = seen_loc[ip].split("\n", 1)
        info = {}
        try:
            with urllib.request.urlopen(loc, timeout=2) as r:   # noqa: S310 - device on the local network
                info = parse_upnp_description(r.read(200_000))
        except Exception:  # noqa: BLE001
            pass
        return ip, server, info

    with ThreadPoolExecutor(max_workers=16) as ex:
        for ip, server, info in ex.map(describe, list(seen_loc)):
            brand = brand_from_text(info.get("manufacturer", ""), info.get("modelName", ""), server)
            if not brand and not show_all:
                continue
            dev = Device(ip=ip, hostname=info.get("friendlyName", ""),
                         model=info.get("modelName", "") or info.get("modelNumber", ""),
                         serial=info.get("serialNumber", ""),
                         vendor=brand[0] if brand else (info.get("manufacturer", "") or "UPnP"),
                         description=" | ".join(x for x in (info.get("modelDescription", ""), server) if x))
            m = re.search(r"([0-9A-Fa-f]{12})", info.get("serialNumber", ""))
            if m and brand and brand[0] == "Axis":
                dev.mac = norm_mac(m.group(1))        # Axis serial number = MAC address
            dev.category = brand[1] if brand else "UPnP device"
            dev.found_by = "UPnP"
            _finish(dev, found, on_device, table)
    return list(found.values())


# ---------------------------------------------------------------------------
# mDNS / Bonjour (Axis advertises _axis-video._tcp)
# ---------------------------------------------------------------------------
MDNS_GROUP, MDNS_PORT = "224.0.0.251", 5353
MDNS_SERVICES = ("_axis-video._tcp.local",)


def mdns_query(names: Iterable[str]) -> bytes:
    names = list(names)
    q = b""
    for n in names:
        q += b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\x00"
        q += struct.pack("!HH", 12, 0x8001)            # PTR, class IN with "unicast response please"
    return struct.pack("!HHHHHH", 0, 0, len(names), 0, 0, 0) + q


def _dns_name(buf: bytes, off: int, depth: int = 0) -> tuple[str, int]:
    labels, jumped, end = [], False, off
    while depth < 20:
        n = buf[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:                            # compression pointer
            ptr = struct.unpack_from("!H", buf, off)[0] & 0x3FFF
            if not jumped:
                end = off + 2
            jumped, off, depth = True, ptr, depth + 1
            continue
        labels.append(buf[off + 1: off + 1 + n].decode("utf-8", "replace"))
        off += 1 + n
    return ".".join(labels), (end if jumped else off)


def parse_mdns(data: bytes) -> dict:
    """Returns {'ptr': [...], 'srv': {name: (target, port)}, 'txt': {name: {k: v}}, 'a': {host: ip}}."""
    out: dict = {"ptr": [], "srv": {}, "txt": {}, "a": {}}
    if len(data) < 12:
        return out
    _id, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", data, 0)
    if not flags & 0x8000:                              # not a response
        return out
    off = 12
    for _ in range(qd):
        _, off = _dns_name(data, off)
        off += 4
    for _ in range(an + ns + ar):
        name, off = _dns_name(data, off)
        rtype, _cls, _ttl, rdlen = struct.unpack_from("!HHIH", data, off)
        off += 10
        rd = off
        if rtype == 12:
            out["ptr"].append(_dns_name(data, rd)[0])
        elif rtype == 33:
            port = struct.unpack_from("!H", data, rd + 4)[0]
            out["srv"][name] = (_dns_name(data, rd + 6)[0], port)
        elif rtype == 16:
            kv, p = {}, rd
            while p < rd + rdlen:
                ln = data[p]
                s = data[p + 1: p + 1 + ln].decode("utf-8", "replace")
                if "=" in s:
                    k, v = s.split("=", 1)
                    kv[k.lower()] = v
                p += 1 + ln
            out["txt"][name] = kv
        elif rtype == 1 and rdlen == 4:
            out["a"][name] = socket.inet_ntoa(data[rd:rd + 4])
        off = rd + rdlen
    return out


def discover_mdns(interfaces=None, timeout: float = 3.0, on_device=None, stop=None) -> list[Device]:
    interfaces = list(interfaces) if interfaces is not None else core.list_interfaces()
    table, found = oui_table(), {}
    query = mdns_query(MDNS_SERVICES)
    socks = _send_multicast(query, MDNS_GROUP, MDNS_PORT, interfaces)
    try:                                   # some responders ignore "unicast reply" and multicast instead
        lst = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        lst.bind(("", MDNS_PORT))
        for itf in interfaces:
            try:
                lst.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                               socket.inet_aton(MDNS_GROUP) + socket.inet_aton(itf.ip))
            except OSError:
                pass
        lst.setblocking(False)
        socks.append(lst)
    except OSError:
        pass

    def handle(data, ip):
        r = parse_mdns(data)
        for inst in r["ptr"]:
            label = inst.split("._", 1)[0]                     # "AXIS M3106-LVE Mk II - ACCC8E78C5A2"
            txt = r["txt"].get(inst, {})
            mac = txt.get("macaddress", "")
            m = re.search(r"-\s*([0-9A-Fa-f]{12})\s*$", label)
            if not mac and m:
                mac = m.group(1)
            model = re.sub(r"\s*-\s*[0-9A-Fa-f]{12}\s*$", "", label)
            host, _port = r["srv"].get(inst, ("", 0))
            dev_ip = r["a"].get(host, ip)
            brand = brand_from_text(label, inst) or ("Axis", "Camera")
            dev = Device(ip=dev_ip, hostname=host.replace(".local", ""), model=model,
                         mac=norm_mac(mac) if mac else "", vendor=brand[0], description=f"Bonjour {inst}")
            dev.category, dev.found_by = brand[1], "Bonjour"
            _finish(dev, found, on_device, table)
    _collect(socks, timeout, handle, stop, resend=lambda: [s.sendto(query, (MDNS_GROUP, MDNS_PORT))
                                                          for s in socks if s.fileno() != -1])
    return list(found.values())


# ---------------------------------------------------------------------------
# MAC prefix identification (ARP)
# ---------------------------------------------------------------------------
_ARP_PATTERNS = [
    re.compile(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+\w+", re.M),    # Windows
    re.compile(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})", re.M),      # macOS/BSD
    re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s+0x\w+\s+0x[1-9a-f]\w*\s+([0-9a-fA-F:]{17})", re.M),          # /proc/net/arp
    re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s+dev\s+\S+\s+lladdr\s+([0-9a-fA-F:]{17})", re.M),             # ip neigh
]


def parse_arp_table(text: str) -> dict[str, str]:
    out = {}
    for rx in _ARP_PATTERNS:
        for ip, mac in rx.findall(text):
            m = norm_mac(mac)
            if m not in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") and not m.startswith("01:00:5e"):
                out[ip] = m
    return out


def read_arp_table() -> dict[str, str]:
    texts = []
    if os.path.exists("/proc/net/arp"):
        try:
            texts.append(open("/proc/net/arp").read())
        except OSError:
            pass
    for cmd in (["arp", "-a"], ["arp", "-an"], ["ip", "neigh"]):
        try:
            kw = {"creationflags": 0x08000000} if sys.platform.startswith("win") else {}
            texts.append(subprocess.run(cmd, capture_output=True, text=True, timeout=10, **kw).stdout)
        except Exception:  # noqa: BLE001
            continue
    return parse_arp_table("\n".join(texts))


def _local_targets(interfaces: list[Interface], max_hosts: int = 1024) -> list[str]:
    out = []
    for itf in interfaces:
        try:
            net = itf.network
        except ValueError:
            continue
        if net.num_addresses > max_hosts:              # big subnet: just the /22 around us
            net = ipaddress.IPv4Network(f"{itf.ip}/22", strict=False)
        out += [str(h) for h in net.hosts() if str(h) != itf.ip]
    return out


def discover_by_mac(interfaces=None, targets: Iterable[str] = (), timeout: float = 2.0, on_device=None,
                    stop=None, show_all: bool = False) -> list[Device]:
    """Nudge every address on the local subnet(s) so the PC learns their MAC addresses, then read the
    ARP table and keep the ones whose manufacturer prefix we know."""
    interfaces = list(interfaces) if interfaces is not None else core.list_interfaces()
    targets = list(targets) or _local_targets(interfaces)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for i, ip in enumerate(targets):                   # a tiny UDP packet makes the OS ARP for the address
        if stop is not None and stop.is_set():
            break
        try:
            s.sendto(b"\x00", (ip, 9))
        except OSError:
            pass
        if i % 200 == 199:
            time.sleep(0.05)
    s.close()
    end = time.time() + timeout
    while time.time() < end and not (stop is not None and stop.is_set()):
        time.sleep(0.1)
    table, found = oui_table(), {}
    wanted = set(targets)
    for ip, mac in sorted(read_arp_table().items()):
        if ip not in wanted:
            continue
        v = vendor_for_mac(mac, table)
        if not v and not show_all:
            continue
        dev = Device(ip=ip, mac=mac, vendor=v[0] if v else "Unknown",
                     description="identified by MAC prefix" if v else "")
        dev.category, dev.found_by = (v[1] if v else ""), "MAC"
        _finish(dev, found, on_device, table)
    return list(found.values())


def merge_devices(devs: Iterable[Device]) -> list[Device]:
    """One row per device: the same camera found by ONVIF, Bonjour and UPnP becomes one entry."""
    by_ip: dict[str, Device] = {}
    for d in devs:
        old = by_ip.get(d.ip)
        if old is None:
            by_ip[d.ip] = d
            continue
        for f in ("hostname", "model", "firmware", "serial", "mac", "description", "category", "build_date"):
            if not getattr(old, f) and getattr(d, f):
                setattr(old, f, getattr(d, f))
        if old.vendor in ("", "ONVIF", "UPnP", "Unknown") and d.vendor:
            old.vendor = d.vendor
        seen = [x for x in old.found_by.split(", ") if x]
        if d.found_by and d.found_by not in seen:
            old.found_by = ", ".join(seen + [d.found_by])
    return list(by_ip.values())


# ---------------------------------------------------------------------------

def discover(sources: Iterable[str], interfaces=None, timeout: float = 3.0, on_device=None, stop=None,
             targets: Iterable[str] = (), show_all: bool = False) -> list[Device]:
    """Run the chosen methods in parallel. sources: any of onvif, mdns, ssdp, mac."""
    funcs = {
        "onvif": lambda: discover_onvif(interfaces, timeout, on_device, stop),
        "mdns": lambda: discover_mdns(interfaces, timeout, on_device, stop),
        "ssdp": lambda: discover_ssdp(interfaces, timeout, on_device, stop, show_all),
        "mac": lambda: discover_by_mac(interfaces, targets, max(1.5, timeout - 1), on_device, stop, show_all),
    }
    out: list[Device] = []
    with ThreadPoolExecutor(max_workers=4) as ex:
        for res in ex.map(lambda f: f(), [funcs[s] for s in sources if s in funcs]):
            out += res
    return out
