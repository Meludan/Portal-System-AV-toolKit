#!/usr/bin/env python3
"""
fake_cameras.py - simulated IP cameras for testing discovery without hardware (Linux loopback).

  127.0.0.5  "Axis"      answers ONVIF WS-Discovery, UPnP/SSDP (+description XML) and Bonjour
  127.0.0.6  "Avigilon"  answers ONVIF WS-Discovery only

Run:  python fake_cameras.py     then:  python crestron_toolkit.py discover --cameras
The replies follow the public protocol formats; they are not copies of any vendor's firmware output.
"""
import http.server
import socket
import socketserver
import struct
import threading

CAMS = [
    {"ip": "127.0.0.5", "brand": "AXIS", "model": "M3106-LVE Mk II", "mac": "ACCC8E78C5A2",
     "upnp": True, "mdns": True},
    {"ip": "127.0.0.6", "brand": "Avigilon", "model": "5.0C-H5A-BO1-IR", "mac": "001885A1B2C3",
     "upnp": False, "mdns": False},
]


def listener(port, group):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("", port))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + socket.inet_aton("127.0.0.1"))
    return s


def sender(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 0))
    return s


def onvif():
    s = listener(3702, "239.255.255.250")
    senders = {c["ip"]: sender(c["ip"]) for c in CAMS}
    while True:
        data, addr = s.recvfrom(65535)
        if b"Probe" not in data or b"ProbeMatch" in data:
            continue
        for c in CAMS:
            name = f"{c['brand']}%20{c['model']}".replace(" ", "%20")
            body = (
                '<?xml version="1.0" encoding="UTF-8"?><SOAP-ENV:Envelope '
                'xmlns:SOAP-ENV="http://www.w3.org/2003/05/soap-envelope" '
                'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"><SOAP-ENV:Body><d:ProbeMatches>'
                '<d:ProbeMatch><d:Types>dn:NetworkVideoTransmitter tds:Device</d:Types>'
                f'<d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/{c["brand"]} '
                f'onvif://www.onvif.org/hardware/{c["model"].replace(" ", "%20")} '
                'onvif://www.onvif.org/location/Lobby</d:Scopes>'
                f'<d:XAddrs>http://{c["ip"]}/onvif/device_service</d:XAddrs>'
                '</d:ProbeMatch></d:ProbeMatches></SOAP-ENV:Body></SOAP-ENV:Envelope>')
            senders[c["ip"]].sendto(body.encode(), addr)


class Desc(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        c = CAMS[0]
        xml = ('<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>'
               f'<friendlyName>{c["brand"]} {c["model"]} - {c["mac"]}</friendlyName>'
               f'<manufacturer>AXIS</manufacturer><modelName>{c["brand"]} {c["model"]}</modelName>'
               f'<serialNumber>{c["mac"]}</serialNumber></device></root>')
        self.send_response(200)
        self.send_header("Content-Type", "text/xml")
        self.end_headers()
        self.wfile.write(xml.encode())

    def log_message(self, *a):
        pass


def ssdp():
    s = listener(1900, "239.255.255.250")
    c = CAMS[0]
    out = sender(c["ip"])
    pc = sender("127.0.0.7")                   # a non-camera UPnP device (should be filtered out)
    while True:
        data, addr = s.recvfrom(65535)
        if not data.startswith(b"M-SEARCH"):
            continue
        out.sendto((f"HTTP/1.1 200 OK\r\nLOCATION: http://{c['ip']}:8085/desc.xml\r\nSERVER: Linux UPnP/1.0 "
                    "Axis/1.0\r\nST: upnp:rootdevice\r\n\r\n").encode(), addr)
        pc.sendto(b"HTTP/1.1 200 OK\r\nLOCATION: http://127.0.0.7:8086/x.xml\r\nSERVER: Windows UPnP\r\n"
                  b"ST: upnp:rootdevice\r\n\r\n", addr)


def mdns():
    s = listener(5353, "224.0.0.251")
    c = CAMS[0]
    out = sender(c["ip"])

    def name(n):
        return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\x00"

    while True:
        data, addr = s.recvfrom(65535)
        if len(data) < 12 or struct.unpack_from("!H", data, 2)[0] & 0x8000 or b"_axis-video" not in data:
            continue
        svc = "_axis-video._tcp.local"
        inst = f"{c['brand']} {c['model']} - {c['mac']}.{svc}"
        host = f"axis-{c['mac'].lower()}.local"
        rr = b""
        rr += name(svc) + struct.pack("!HHIH", 12, 1, 120, len(name(inst))) + name(inst)
        srv = struct.pack("!HHH", 0, 0, 80) + name(host)
        rr += name(inst) + struct.pack("!HHIH", 33, 1, 120, len(srv)) + srv
        txt = b"".join(bytes([len(x)]) + x for x in (b"macaddress=" + c["mac"].encode(), b"path=/"))
        rr += name(inst) + struct.pack("!HHIH", 16, 1, 120, len(txt)) + txt
        rr += name(host) + struct.pack("!HHIH", 1, 1, 120, 4) + socket.inet_aton(c["ip"])
        out.sendto(struct.pack("!HHHHHH", 0, 0x8400, 0, 4, 0, 0) + rr, addr)


if __name__ == "__main__":
    socketserver.TCPServer.allow_reuse_address = True
    srv = socketserver.TCPServer(("127.0.0.5", 8085), Desc)
    for fn in (onvif, ssdp, mdns, srv.serve_forever):
        threading.Thread(target=fn, daemon=True).start()
    print("fake cameras: Axis 127.0.0.5 (ONVIF, UPnP, Bonjour), Avigilon 127.0.0.6 (ONVIF).  Ctrl+C to stop")
    threading.Event().wait()
