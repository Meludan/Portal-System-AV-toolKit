"""
updater.py - keep an installed copy of Portal System - AV Toolkit up to date.

An update package is the normal release zip (it contains version.json). Updates always go
into the folder the running app lives in, so wherever it was installed is where it's updated.
Settings, templates and logs live in the user's config folder and are never touched.

Update source (Settings -> Update source) can be:
  * a folder / network share that holds version.json and the zip it names
  * an http(s) URL of such a folder
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
APP_FILE_TYPES = {".py", ".pyw", ".md", ".txt", ".json", ".ico", ".png", ".bat", ".ps1"}
NEVER_COPY = {"proxy_host_key"}


def _ver(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v or "0"))


def current_version(app_dir: Path = APP_DIR) -> str:
    try:
        return json.loads((app_dir / "version.json").read_text())["version"]
    except Exception:  # noqa: BLE001
        import crestron_core
        return crestron_core.APP_VERSION


def _read(source: str, name: str) -> bytes:
    if re.match(r"^https?://", source, re.I):
        url = source.rstrip("/") + "/" + name
        with urllib.request.urlopen(url, timeout=15) as r:   # noqa: S310 - user-configured source
            return r.read()
    return (Path(source) / name).read_bytes()


def check(source: str) -> dict:
    """Return {"latest", "current", "newer", "package", "notes"} for an update source."""
    info = json.loads(_read(source, "version.json"))
    cur = current_version()
    return {"latest": info.get("version", "0"), "current": cur,
            "newer": _ver(info.get("version", "0")) > _ver(cur),
            "package": info.get("package", ""), "notes": info.get("notes", "")}


def download(source: str, package: str) -> Path:
    data = _read(source, package)
    dest = Path(tempfile.gettempdir()) / f"portal_update_{int(time.time())}.zip"
    dest.write_bytes(data)
    return dest


def _package_root(extracted: Path) -> Path:
    for p in [extracted] + sorted(extracted.rglob("*")):
        if p.is_dir() and (p / "crestron_toolkit.py").exists() and (p / "version.json").exists():
            return p
    raise ValueError("This zip isn't a Portal System - AV Toolkit package (no version.json / crestron_toolkit.py).")


def apply_zip(zip_path: str | Path, app_dir: Path = APP_DIR, progress=print) -> dict:
    """Install the package's files over app_dir. Keeps a backup of the files it replaces."""
    zip_path = Path(zip_path)
    with tempfile.TemporaryDirectory() as tmp:
        with zipfile.ZipFile(zip_path) as z:
            for m in z.namelist():                       # refuse paths that escape the temp folder
                target = (Path(tmp) / m).resolve()
                if not str(target).startswith(str(Path(tmp).resolve())):
                    raise ValueError(f"Unsafe path in zip: {m}")
            z.extractall(tmp)
        root = _package_root(Path(tmp))
        new_ver = json.loads((root / "version.json").read_text())["version"]
        old_ver = current_version(app_dir)
        old_req = (app_dir / "requirements.txt").read_text() if (app_dir / "requirements.txt").exists() else ""
        backup = app_dir / "_backup" / f"{old_ver}_{time.strftime('%Y%m%d_%H%M%S')}"
        copied = []
        for f in sorted(root.iterdir()):
            if not f.is_file() or f.suffix.lower() not in APP_FILE_TYPES or f.name in NEVER_COPY:
                continue
            dest = app_dir / f.name
            if dest.exists():
                backup.mkdir(parents=True, exist_ok=True)
                shutil.copy2(dest, backup / f.name)
            shutil.copy2(f, dest)
            copied.append(f.name)
        progress(f"Updated {len(copied)} files in {app_dir} ({old_ver} -> {new_ver})")
        new_req = (root / "requirements.txt").read_text() if (root / "requirements.txt").exists() else ""
    pip_msg = ""
    if new_req and new_req != old_req:
        pip_msg = install_requirements(app_dir, progress)
    return {"from": old_ver, "to": new_ver, "files": copied, "backup": str(backup), "pip": pip_msg}


def install_requirements(app_dir: Path = APP_DIR, progress=print) -> str:
    py = sys.executable
    if py.lower().endswith("pythonw.exe"):
        py = py[:-len("pythonw.exe")] + "python.exe"
    try:
        r = subprocess.run([py, "-m", "pip", "install", "-q", "-r", str(app_dir / "requirements.txt")],
                           capture_output=True, text=True, timeout=600,
                           creationflags=0x08000000 if os.name == "nt" else 0)
        msg = "Libraries updated." if r.returncode == 0 else f"pip reported a problem: {r.stderr.strip()[-300:]}"
    except Exception as e:  # noqa: BLE001
        msg = f"Couldn't run pip: {e}"
    progress(msg)
    return msg


def restart(app_dir: Path = APP_DIR) -> None:
    launcher = app_dir / "portal_toolkit.pyw"
    target = launcher if launcher.exists() else app_dir / "crestron_toolkit.py"
    kw = {"creationflags": 0x00000008} if os.name == "nt" else {"start_new_session": True}   # DETACHED_PROCESS
    subprocess.Popen([sys.executable, str(target)], cwd=str(app_dir), **kw)


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Apply a Portal System - AV Toolkit update zip to this folder.")
    ap.add_argument("zip")
    a = ap.parse_args()
    print(apply_zip(a.zip))
