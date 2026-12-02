"""
build_release.py - make the release zip + version.json.

    python build_release.py --out ../release --notes "What changed"

Put BOTH output files in your update source (folder, network share or web folder):
    Portal_System_AV_Toolkit_<version>.zip
    version.json
Help -> Check for updates in the app reads version.json there and installs the zip it names.
"""
import argparse
import json
import zipfile
from pathlib import Path

import crestron_core

HERE = Path(__file__).resolve().parent
TYPES = {".py", ".pyw", ".md", ".txt", ".ico", ".png", ".bat", ".ps1", ".iss"}
SKIP = {"proxy_host_key"}


def version_info(notes: str = "", installer: str = "") -> dict:
    ver = crestron_core.APP_VERSION
    info = {"name": crestron_core.APP_NAME, "version": ver, "package": f"Portal_System_AV_Toolkit_{ver}.zip",
            "notes": notes}
    if installer:
        info["installer"] = installer          # the installed .exe version updates with this Setup file
    return info


def build(out_dir: Path, notes: str = "", installer: str = "") -> Path:
    info = version_info(notes, installer)
    pkg = info["package"]
    (HERE / "version.json").write_text(json.dumps(info, indent=2))
    out_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_dir / pkg, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(HERE.iterdir()):
            if f.is_file() and (f.suffix.lower() in TYPES or f.name == "version.json") and f.name not in SKIP \
                    and not f.name.endswith((".sig", ".zig")):
                z.write(f, f"Portal_System_AV_Toolkit/{f.name}")
    (out_dir / "version.json").write_text(json.dumps(info, indent=2))
    return out_dir / pkg


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(HERE.parent / "release"))
    ap.add_argument("--notes", default="")
    ap.add_argument("--installer", default="", help="Setup .exe name to list in version.json")
    ap.add_argument("--version-only", action="store_true", help="just write version.json (used by build_exe.bat)")
    a = ap.parse_args()
    if a.version_only:
        (HERE / "version.json").write_text(json.dumps(version_info(a.notes), indent=2))
        print("version.json written")
    elif a.installer:                        # after building the Setup .exe: version.json for the update source
        out = Path(a.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "version.json").write_text(json.dumps(version_info(a.notes, a.installer), indent=2))
        print(out / "version.json")
    else:
        print(build(Path(a.out), a.notes))
