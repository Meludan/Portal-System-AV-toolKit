"""Portal System - AV Toolkit launcher (no console window). Shortcuts point here."""
import os
import sys
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.chdir(HERE)

try:
    import crestron_core
    log_path = crestron_core.config_dir() / "error.log"
except Exception:  # noqa: BLE001
    log_path = os.path.join(HERE, "error.log")

if sys.stderr is None:                     # pythonw has no console: keep errors in a log file
    sys.stderr = open(log_path, "a", encoding="utf-8")
    sys.stdout = sys.stderr

try:
    import crestron_toolkit
    sys.exit(crestron_toolkit.main(["gui"]))
except SystemExit:
    raise
except Exception:  # noqa: BLE001
    traceback.print_exc()
    try:
        import tkinter.messagebox as mb
        mb.showerror("Portal System - AV Toolkit", f"The app hit an error and has to close.\n\nDetails: {log_path}")
    except Exception:  # noqa: BLE001
        pass
    raise
