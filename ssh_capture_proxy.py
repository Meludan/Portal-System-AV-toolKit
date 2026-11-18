#!/usr/bin/env python3
"""
ssh_capture_proxy.py - record what Crestron Toolbox (e.g. SIMPL Debugger) says to a
processor over SSH, so the debugger protocol can be decoded on processors that only
allow encrypted connections.

    Toolbox ──SSH──▶ this proxy (on your PC) ──SSH──▶ processor
                     logs the decrypted traffic

Use only with equipment you own or administer.

Usage
    pip install paramiko
    python ssh_capture_proxy.py --target 172.20.255.64

Then in Toolbox, add an address-book entry for this PC instead of the processor:
    address 127.0.0.1, connection type SSH, your normal processor username/password.
Connect SIMPL Debugger through it, pick the program, pulse/set/send a few signals.
Press Ctrl+C when done and send the two files it wrote:
    capture_YYYYMMDD_HHMMSS.log    readable hex + text, both directions
    capture_YYYYMMDD_HHMMSS.jsonl  the same, machine-readable

Your password is used to log in to the processor and is never written to the files.
"""

from __future__ import annotations

import argparse
import json
import select
import socket
import sys
import threading
import time
from pathlib import Path

try:
    import paramiko
    from paramiko.common import (AUTH_FAILED, AUTH_SUCCESSFUL, OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED,
                                 OPEN_SUCCEEDED)
    from paramiko.server import InteractiveQuery
except ImportError:
    sys.exit("This needs paramiko:  pip install paramiko")

HOST_KEY_FILE = Path(__file__).with_name("proxy_host_key")


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

class CaptureLog:
    def __init__(self, stem: str, on_event=print):
        self.stem = stem
        self.on_event = on_event
        self.txt = open(f"{stem}.log", "w", encoding="utf-8")
        self.js = open(f"{stem}.jsonl", "w", encoding="utf-8")
        self.lock = threading.Lock()
        self.t0 = time.time()
        self.counts = {"tx": 0, "rx": 0}
        self.on_event(f"Logging to {stem}.log and {stem}.jsonl")

    def event(self, ch: int, text: str) -> None:
        t = time.time() - self.t0
        with self.lock:
            self.txt.write(f"\n{t:10.3f}  [ch{ch}] *** {text}\n")
            self.js.write(json.dumps({"t": round(t, 6), "ch": ch, "event": text}) + "\n")
            self.txt.flush()
            self.js.flush()
        self.on_event(f"{t:8.2f}s ch{ch}: {text}")

    def data(self, ch: int, kind: str, direction: str, data: bytes) -> None:
        """direction: 'tx' = Toolbox -> processor, 'rx' = processor -> Toolbox."""
        t = time.time() - self.t0
        arrow = "PC -> PRO" if direction == "tx" else "PRO -> PC"
        with self.lock:
            self.counts[direction] += len(data)
            self.txt.write(f"\n{t:10.3f}  [ch{ch} {kind}] {arrow}  {len(data)} bytes\n")
            for i in range(0, len(data), 16):
                chunk = data[i:i + 16]
                hexs = " ".join(f"{b:02x}" for b in chunk)
                txt = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
                self.txt.write(f"    {i:06x}  {hexs:<48}  {txt}\n")
            self.js.write(json.dumps({"t": round(t, 6), "ch": ch, "kind": kind, "dir": direction,
                                      "hex": data.hex()}) + "\n")
            self.txt.flush()
            self.js.flush()

    def close(self) -> None:
        with self.lock:
            self.txt.close()
            self.js.close()


# ---------------------------------------------------------------------------
# SSH server side (what Toolbox talks to)
# ---------------------------------------------------------------------------

class ChannelRequest:
    def __init__(self):
        self.ready = threading.Event()
        self.kind = ""            # shell / exec / subsystem / direct-tcpip
        self.detail = ""
        self.pty: tuple | None = None   # (term, width, height)
        self.dest: tuple | None = None  # direct-tcpip (host, port)
        self.origin: tuple | None = None


class ProxyServer(paramiko.ServerInterface):
    def __init__(self, target: str, target_port: int, log: CaptureLog, conn_no: int):
        self.target, self.target_port, self.log, self.conn_no = target, target_port, log, conn_no
        self.upstream: paramiko.Transport | None = None
        self.requests: dict[int, ChannelRequest] = {}
        self._user = ""

    # --- authentication: log in upstream with the same credentials -----------
    def get_allowed_auths(self, username: str) -> str:
        return "password,keyboard-interactive"

    def _login_upstream(self, username: str, password: str) -> int:
        try:
            sock = socket.create_connection((self.target, self.target_port), timeout=10)
            t = paramiko.Transport(sock)
            t.start_client(timeout=10)
            key = t.get_remote_server_key()
            self.log.event(0, f"processor host key {key.get_name()} {key.get_fingerprint().hex()}")
            try:
                t.auth_password(username, password)
            except paramiko.BadAuthenticationType:
                t.auth_interactive(username, lambda title, instr, prompts: [password for _ in prompts])
            if not t.is_authenticated():
                raise paramiko.AuthenticationException("not authenticated")
            self.upstream = t
            self.log.event(0, f"logged in to {self.target} as '{username}' (password not logged)")
            return AUTH_SUCCESSFUL
        except Exception as e:  # noqa: BLE001
            self.log.event(0, f"upstream login FAILED: {e}")
            return AUTH_FAILED

    def check_auth_password(self, username: str, password: str) -> int:
        return self._login_upstream(username, password)

    def check_auth_interactive(self, username: str, submethods: str):
        self._user = username
        q = InteractiveQuery("", "")
        q.add_prompt("Password: ", False)
        return q

    def check_auth_interactive_response(self, responses):
        pw = responses[0] if responses else ""
        return self._login_upstream(self._user, pw)

    # --- channels -------------------------------------------------------------
    def _req(self, chanid: int) -> ChannelRequest:
        return self.requests.setdefault(chanid, ChannelRequest())

    def check_channel_request(self, kind: str, chanid: int) -> int:
        if kind == "session":
            self._req(chanid)
            return OPEN_SUCCEEDED
        return OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_direct_tcpip_request(self, chanid: int, origin, destination) -> int:
        r = self._req(chanid)
        r.kind, r.dest, r.origin = "direct-tcpip", destination, origin
        r.detail = f"tunnel to {destination[0]}:{destination[1]}"
        r.ready.set()
        return OPEN_SUCCEEDED

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes) -> bool:
        self._req(channel.get_id()).pty = (term.decode() if isinstance(term, bytes) else term, width, height)
        return True

    def check_channel_shell_request(self, channel) -> bool:
        r = self._req(channel.get_id())
        r.kind, r.detail = "shell", "interactive shell"
        r.ready.set()
        return True

    def check_channel_exec_request(self, channel, command) -> bool:
        r = self._req(channel.get_id())
        cmd = command.decode("utf-8", "replace") if isinstance(command, bytes) else str(command)
        r.kind, r.detail = "exec", f"exec: {cmd}"
        r.ready.set()
        return True

    def check_channel_subsystem_request(self, channel, name) -> bool:
        r = self._req(channel.get_id())
        r.kind, r.detail = "subsystem", f"subsystem: {name}"
        r.ready.set()
        return True

    def check_channel_env_request(self, channel, name, value) -> bool:
        self.log.event(channel.get_id(), f"env {name!r}={value!r}")
        return True

    def check_channel_window_change_request(self, channel, width, height, pixelwidth, pixelheight) -> bool:
        return True


# ---------------------------------------------------------------------------
# Plumbing
# ---------------------------------------------------------------------------

def open_upstream(up: paramiko.Transport, r: ChannelRequest) -> paramiko.Channel:
    if r.kind == "direct-tcpip":
        assert r.dest is not None and r.origin is not None
        return up.open_channel("direct-tcpip", r.dest, r.origin)
    ch = up.open_session()
    if r.pty:
        ch.get_pty(term=r.pty[0], width=r.pty[1], height=r.pty[2])
    if r.kind == "shell":
        ch.invoke_shell()
    elif r.kind == "exec":
        ch.exec_command(r.detail[len("exec: "):])
    elif r.kind == "subsystem":
        ch.invoke_subsystem(r.detail[len("subsystem: "):])
    return ch


def pump(client: paramiko.Channel, upstream: paramiko.Channel, log: CaptureLog, n: int, kind: str) -> None:
    try:
        while True:
            r, _, _ = select.select([client, upstream], [], [], 0.5)
            if client in r:
                data = client.recv(65536)
                if not data:
                    break
                log.data(n, kind, "tx", data)
                upstream.sendall(data)
            if upstream in r:
                data = upstream.recv(65536)
                if not data:
                    break
                log.data(n, kind, "rx", data)
                client.sendall(data)
            if client.closed or upstream.closed:
                break
        if upstream.exit_status_ready():
            client.send_exit_status(upstream.recv_exit_status())
    except Exception as e:  # noqa: BLE001
        log.event(n, f"channel error: {e}")
    finally:
        log.event(n, "channel closed")
        for c in (client, upstream):
            try:
                c.close()
            except Exception:  # noqa: BLE001
                pass


def handle_client(sock: socket.socket, addr, args, log: CaptureLog, host_key, conn_no: int) -> None:
    log.event(0, f"Toolbox connected from {addr[0]}:{addr[1]} (connection {conn_no})")
    t = paramiko.Transport(sock)
    t.local_version = "SSH-2.0-CrestronSSH"   # look like the processor
    t.add_server_key(host_key)
    srv = ProxyServer(args.target, args.target_port, log, conn_no)
    try:
        t.start_server(server=srv)
    except Exception as e:  # noqa: BLE001
        log.event(0, f"SSH negotiation failed: {e}")
        return
    ch_no = 0
    while t.is_active():
        chan = t.accept(timeout=1)
        if chan is None:
            continue
        ch_no += 1
        n = conn_no * 100 + ch_no
        r = srv._req(chan.get_id())
        if not r.ready.wait(10):
            log.event(n, "channel opened but no shell/exec/subsystem request arrived")
            chan.close()
            continue
        if srv.upstream is None:
            chan.close()
            continue
        log.event(n, f"open {r.detail}" + (f"  (pty {r.pty})" if r.pty else ""))
        try:
            up = open_upstream(srv.upstream, r)
        except Exception as e:  # noqa: BLE001
            log.event(n, f"processor refused: {e}")
            chan.close()
            continue
        threading.Thread(target=pump, args=(chan, up, log, n, r.kind), daemon=True).start()
    log.event(0, f"connection {conn_no} ended")
    if srv.upstream:
        srv.upstream.close()


def load_host_key(path: Path = HOST_KEY_FILE):
    if path.exists():
        return paramiko.RSAKey(filename=str(path))
    key = paramiko.RSAKey.generate(2048)
    path.parent.mkdir(parents=True, exist_ok=True)
    key.write_private_key_file(str(path))
    return key


class CaptureProxy:
    """Start/stop wrapper so the toolkit's Developer menu can run the proxy in the background."""

    def __init__(self, target: str, target_port: int = 22, listen: str = "127.0.0.1", port: int = 22,
                 out_dir: str | Path = ".", on_event=print, host_key_path: Path = HOST_KEY_FILE):
        self.args = argparse.Namespace(target=target, target_port=target_port, listen=listen, port=port)
        self.out_dir = Path(out_dir)
        self.on_event = on_event
        self.host_key_path = host_key_path
        self.log: CaptureLog | None = None
        self._srv: socket.socket | None = None
        self._stop = threading.Event()

    @property
    def running(self) -> bool:
        return self._srv is not None and not self._stop.is_set()

    def start(self) -> None:
        """Raises OSError if the port can't be opened."""
        host_key = load_host_key(self.host_key_path)
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind((self.args.listen, self.args.port))
        except OSError as e:
            srv.close()
            raise OSError(f"Can't listen on {self.args.listen}:{self.args.port}: {e}. Something else may be "
                          f"using port {self.args.port} (e.g. Windows OpenSSH Server).") from e
        srv.listen(5)
        srv.settimeout(0.5)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.log = CaptureLog(str(self.out_dir / time.strftime("capture_%Y%m%d_%H%M%S")), self.on_event)
        self._srv = srv
        self._stop.clear()
        self.on_event(f"Proxy ready. In Toolbox connect SSH to {self.args.listen}:{self.args.port} "
                      f"-> forwarded to {self.args.target}:{self.args.target_port}.")
        threading.Thread(target=self._accept_loop, args=(host_key,), daemon=True).start()

    def _accept_loop(self, host_key):
        n = 0
        while not self._stop.is_set():
            srv = self._srv
            if srv is None:
                break
            try:
                sock, addr = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            n += 1
            threading.Thread(target=handle_client, args=(sock, addr, self.args, self.log, host_key, n),
                             daemon=True).start()

    def stop(self) -> str:
        self._stop.set()
        if self._srv:
            try:
                self._srv.close()
            except OSError:
                pass
            self._srv = None
        msg = ""
        if self.log:
            msg = (f"Stopped. Captured {self.log.counts['tx']} bytes PC->processor, "
                   f"{self.log.counts['rx']} bytes processor->PC.  Files: {self.log.stem}.log / .jsonl")
            self.log.close()
            self.on_event(msg)
        return msg


def main() -> int:
    ap = argparse.ArgumentParser(description="Log decrypted Toolbox <-> processor SSH traffic.")
    ap.add_argument("--target", required=True, help="processor IP, e.g. 172.20.255.64")
    ap.add_argument("--target-port", type=int, default=22)
    ap.add_argument("--listen", default="127.0.0.1", help="address Toolbox connects to (default 127.0.0.1)")
    ap.add_argument("--port", type=int, default=22, help="port Toolbox connects to (default 22)")
    args = ap.parse_args()
    proxy = CaptureProxy(args.target, args.target_port, args.listen, args.port)
    try:
        proxy.start()
    except OSError as e:
        print(e)
        return 1
    print("Ctrl+C to stop.")
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print()
        proxy.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
