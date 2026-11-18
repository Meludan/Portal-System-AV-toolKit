"""
sigfile.py - read SIMPL Windows .sig files (the signal "dictionary" SIMPL Debugger uses).

Layout worked out from a real 7,345-signal program (every byte accounted for):

    "[LOGOSSIG001.000]"                         17-byte ASCII header
    repeated records:
        u16 LE  record length (includes these 2 bytes)
        UTF-16LE signal name  (record length - 8 bytes)
        u32 LE  signal number
        u8      kind   0 = digital, 1 = analog, 2 = serial, 128 = constant (0 / 1)
        u8      flags  (meaning not known yet; kept as-is)

Name conventions seen:
    Room[01].Display[01].Power.On       ordinary program signal
    //Room[01].VoIP[01].Status.DND.On   "//" commented signal
    ::Reset_Pulse:S-3.5.5.2.00002C7B    signal inside a module (local name : symbol path . hex number)
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from pathlib import Path

HEADER = b"[LOGOSSIG001.000]"
KINDS = {0: "D", 1: "A", 2: "S", 128: "C"}
KIND_NAMES = {"D": "Digital", "A": "Analog", "S": "Serial", "C": "Constant", "?": "Unknown"}
_MODULE_RE = re.compile(r"^(?P<prefix>[^:]*)::(?P<local>.*):(?P<sym>S-[0-9A-Fa-f\.]+)$")
_HEX8_RE = re.compile(r"\.[0-9A-Fa-f]{8}$")


class SigFormatError(Exception):
    pass


@dataclass(eq=False)
class Signal:
    num: int
    name: str
    kind: str          # D / A / S / C / ?
    flags: int
    raw_kind: int
    module: str = ""   # symbol path for module-internal signals, e.g. S-3.5.5.2
    local: str = ""    # name inside the module

    @property
    def display(self) -> str:
        return self.local if self.module else self.name


@dataclass
class SigFile:
    path: str
    signals: list[Signal]
    by_num: dict[int, Signal] = field(default_factory=dict)

    def __post_init__(self):
        self.by_num = {s.num: s for s in self.signals}

    def counts(self) -> dict[str, int]:
        c: dict[str, int] = {}
        for s in self.signals:
            c[s.kind] = c.get(s.kind, 0) + 1
        return c


def parse_sig(data: bytes, path: str = "") -> SigFile:
    if not data.startswith(HEADER):
        raise SigFormatError("Not a SIMPL .sig file (missing [LOGOSSIG001.000] header). "
                             f"Starts with: {data[:20]!r}")
    off = len(HEADER)
    out: list[Signal] = []
    while off + 2 <= len(data):
        (length,) = struct.unpack_from("<H", data, off)
        if length < 8 or off + length > len(data):
            raise SigFormatError(f"Bad record at byte {off} (length {length}); file may be a newer format")
        name = data[off + 2: off + length - 6].decode("utf-16-le", "replace")
        (num,) = struct.unpack_from("<I", data, off + length - 6)
        raw_kind, flags = data[off + length - 2], data[off + length - 1]
        sig = Signal(num, name, KINDS.get(raw_kind, "?"), flags, raw_kind)
        if "::" in name:
            m = _MODULE_RE.match(name)
            if m:
                sig.module = _HEX8_RE.sub("", m.group("sym"))  # drop the trailing .0000xxxx number
                sig.local = (m.group("prefix") + m.group("local")) or name
        out.append(sig)
        off += length
    return SigFile(path, out)


def load_sig(path: str | Path) -> SigFile:
    return parse_sig(Path(path).read_bytes(), str(path))


# ---------------------------------------------------------------------------
# Tree for the debugger view
# ---------------------------------------------------------------------------

@dataclass
class Node:
    label: str
    children: dict[str, "Node"] = field(default_factory=dict)
    signals: list[Signal] = field(default_factory=list)

    def child(self, label: str) -> "Node":
        n = self.children.get(label)
        if n is None:
            n = self.children[label] = Node(label)
        return n

    def all_signals(self) -> list[Signal]:
        out = list(self.signals)
        for c in self.children.values():
            out += c.all_signals()
        return out

    def count(self) -> int:
        return len(self.signals) + sum(c.count() for c in self.children.values())


_SPLIT_RE = re.compile(r"\.(?![^\[]*\])")  # split on dots that are not inside [...]


def build_tree(sig: SigFile, depth: int = 3, include_commented: bool = True,
               include_modules: bool = True, include_constants: bool = False) -> Node:
    """All Program Signals -> first letter -> dotted segments (up to `depth` levels) -> signals.
    Mirrors Toolbox's letter folders, but also groups Room[01].Display[01]... so big programs
    stay browsable."""
    root = Node("All Program Signals")
    for s in sig.signals:
        if s.kind == "C" and not include_constants:
            continue
        if s.module:
            if not include_modules:
                continue
            root.child("⚙ Module signals").child(s.module).signals.append(s)
            continue
        name = s.name
        node = root
        if name.startswith("//"):
            if not include_commented:
                continue
            node = root.child("// Commented")
            name = name[2:]
        letter = (name[:1] or "?").upper()
        node = node.child(letter)
        parts = _SPLIT_RE.split(name)
        for seg in parts[:-1][:depth]:
            node = node.child(seg)
        node.signals.append(s)
    return root


def search(sig: SigFile, text: str, kinds: set[str] | None = None, limit: int = 5000) -> list[Signal]:
    toks = [t for t in text.lower().split() if t]
    out = []
    for s in sig.signals:
        if kinds and s.kind not in kinds:
            continue
        low = s.name.lower()
        if all(t in low for t in toks):
            out.append(s)
            if len(out) >= limit:
                break
    return out


def format_value(kind: str, value) -> str:
    """Display like SIMPL Debugger: analog '45d', serial with \\x0D escapes, digital 1/0."""
    if value is None:
        return ""
    if kind == "A":
        try:
            return f"{int(value)}d"
        except (TypeError, ValueError):
            return str(value)
    if kind == "S":
        s = value if isinstance(value, str) else str(value)
        return "".join(ch if 32 <= ord(ch) < 127 else f"\\x{ord(ch):02X}" for ch in s) or "<empty>"
    return "1" if value in (1, True, "1") else "0"


def parse_serial_input(text: str) -> str:
    """Turn 'POWR1\\x0D' typed by the user into the real characters."""
    return re.sub(r"\\x([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), text) \
        .replace("\\r", "\r").replace("\\n", "\n")


if __name__ == "__main__":
    import sys
    sf = load_sig(sys.argv[1])
    c = sf.counts()
    print(f"{len(sf.signals)} signals: {c.get('D', 0)} digital, {c.get('A', 0)} analog, "
          f"{c.get('S', 0)} serial, {sum(1 for s in sf.signals if s.module)} inside modules")
