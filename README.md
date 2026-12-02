# Portal System - AV Toolkit

A desktop app that finds Crestron devices on your network and lets you configure them, along the lines of Toolbox's Device Discovery and Text Console. Q-SYS Core discovery is included as a beta. It runs on Windows, macOS and Linux.

## Install (Windows)

1. Install **Python 3.10+** from python.org (tick "Add python.exe to PATH").
2. Unzip the package and double-click **`install.bat`**.
   - Installs to `%LOCALAPPDATA%\Programs\Portal System AV Toolkit` (no admin rights needed), with its own Python environment and libraries.
   - Adds Start menu + Desktop shortcuts and an entry in **Settings → Apps** (uninstall from there).

## Build the .exe installer (recommended)

On any Windows PC with Python 3.10+, double-click **`build_exe.bat`**. It:
1. makes a private build environment and installs PyInstaller + the app's libraries,
2. builds `dist\PortalAVToolkit\PortalAVToolkit.exe` (Python is bundled; target PCs don't need Python),
3. builds **`dist\Portal_System_AV_Toolkit_Setup_<version>.exe`** with Inno Setup 6.3+ (installed for you with `winget` if missing),
4. writes `dist\version.json` for in-app updates.

The Setup installs per-user (no admin) to `%LOCALAPPDATA%\Programs\Portal System AV Toolkit`, with Start menu / Desktop shortcuts and an Apps & features entry. Running a newer Setup updates that install in place; it also cleans up the older script-based install. Settings are kept.

The .exe isn't code-signed, so Windows SmartScreen may show "Windows protected your PC" the first time: **More info → Run anyway**.

## Updating

Any of these updates the files **where the app is installed** and keeps your settings, templates and change log:
- **Installed from the Setup .exe:** run the newer Setup, or **Help → Install update from file…** and pick it, or **Help → Check for updates…** with the Setup .exe + `version.json` in your update source. The app closes, updates and starts again.
- **Help → Install update from file…** and pick the new zip (script install).
- **Help → Check for updates…** if Settings → *Update source* points to a folder, network share or web folder holding the release `version.json` + zip (made with `python build_release.py --out <folder>`).
- Unzip the new package and run its `install.bat`. It finds the existing install, wherever it is.

The files that were replaced are kept in `_backup\<old version>` inside the install folder.

To run without installing: `run_toolkit.bat`, or `python crestron_toolkit.py`.

## Features

**Discovery**
- Uses Crestron autodiscovery (UDP 41794), broadcasting on every adapter or just the one you pick.
- **Sweep ranges** reach devices across VLANs/routers, where broadcasts don't go. Examples: `10.0.20.0/24`, `10.0.30.10-80`, comma-separated.
- Shows hostname, IP, MAC, model, firmware, build date and TSID, plus online/offline and last-seen time.
- Auto-refresh every N seconds marks devices that drop offline.
- **Firmware rules** (Settings tab) highlight devices below a minimum version, by model prefix.
- Q-SYS Core discovery (beta): a passive QDP listener.
- Filter box, sortable columns, notes per device, save/open project files, CSV export.

**Cameras, access control and other IP devices** (toolbar → *Search for ▾*)
- **ONVIF** WS-Discovery: Axis, Avigilon and most IP cameras / NVRs.
- **Axis Bonjour** (`_axis-video._tcp`) and **UPnP** (reads model / serial from the device).
- **Identify by MAC**: brands with no local discovery protocol, by their registered MAC prefix: Verkada (E0:A7:00), Gallagher (00:90:1D, C0:6B:C7), Axis, Avigilon, Avigilon Alta, Crestron, Q-SYS. Same subnet only (MAC addresses don't cross routers). Add your own prefixes in *Search for → Edit MAC brand list*.
- New **Type** and **Found by** columns; one row per device even when several methods find it. Double-click a camera / controller to open its web page.
- Command line: `python crestron_toolkit.py discover --cameras` (or `--onvif --bonjour --upnp --mac`).
- Try it without hardware: `python fake_cameras.py`.

**Per-device window** (double-click a Crestron device)
- Asks for the login first (if none is saved), then connects and loads Info and all current settings in one pass, with a progress bar showing each command. Discovery, bulk runs and reports show progress in the status bar.
- **Info:** one-click VER, INFO, IPCONFIG, UPTIME, error log, licenses and more. Save the results as a report.
- **Settings:** hostname, DHCP/static IP, mask, gateway, DNS, time zone, SNTP, time/date, autodiscovery, web server, SSL.
  - **Current values are read from the device** when you connect (or click ⟳). The network wizard is pre-filled too.
  - Time zone is a dropdown filled from `TIMEZONE LIST`, with the device's current zone selected.
  - Input is validated, every change is confirmed, and you're warned if the device already has that value. A banner warns when a reboot is needed.
- **Network wizard:** sends the commands in the right order (DHCP OFF, then IP, mask and gateway, then reboot). It checks that the gateway is inside the subnet.
- **Actions:** reboot, program restart, clear error log, and factory restore. Restore requires typing the device IP to confirm.
- **Console:** a live console with command history (↑/↓), logging and transcript saving.
- **Files (SFTP):** browse, upload and download over SSH.
- **Debug:**
  - **Program:** program info for any slot, plus restart or stop the program.
  - **IP Table:** every IP ID with online/offline status, colour-coded, with an offline count.
  - **Error Log:** colour-coded by severity, filter to errors or warnings, search, and **Follow** mode, which re-reads every 10 s and highlights new entries.
  - **Watch:** polls any commands on a timer over its own connection and highlights what changed. Add your own SIMPL# console commands to watch program state.
- Ping and port scan (SSH, HTTP/S, CIP, CTP, secure CIP/CTP).

**Signal Debugger** (right-click a device → Signal Debugger, Tools → Signal Debugger, or the button on a device's Debug tab)
- Laid out like Toolbox's SIMPL Debugger: signal tree on the left, live trace (signal / value / time) on the right.
- Reads your program's **.sig file** (File → Open, or "Get .sig from processor" over SFTP) and builds the tree: letter folders → Room[01] → Display[01]…, module signals grouped by symbol, `//` signals optional.
- Check boxes with (checked / total) counts on every folder; Find box; digital/analog/serial filters.
- Trace: analog shown as `45d`, serial with `\x0D` escapes, timestamps from connect, Insert Timestamp (Alt-T), Clear (Alt-C), Pause Scroll, change rate, CSV export. Double-click a trace row to find the signal in the tree.
- Stimulus for the selected signal:
  - **Digital:** Press (high while the mouse is held, low on release), Go High, Go Low, High → Low, Low → High, Toggle; pulse length in ms.
  - **Analog:** type a value (`45`, `45d`, `0x2D`, `50%`), −10/−1/+1/+10, 0 / 50% / 100%, or drag the slider (sends on release).
  - **Serial:** type a new string (`\x0D` escapes), optional CR at the end, send empty, dropdown of previous strings.
- **Live from a real processor:** Source = "Crestron processor", enter the IP, Connect. Like Toolbox it lists the loaded programs (`PROGREG`) and asks which one, downloads that program's signal names (`/programNN/*.zig` over SFTP), then runs `DBGSIGNAL:<n> ALL ON` / `ALL SYNC` and streams changes. Works over SSH (authentication on) or CTP. Decoded from a real AV3 session.
- Only the signals you tick are reported: the toolkit sets per-signal debug flags on the processor (`DBGSIGNAL {signum} ON` / `IGNORE ON`), choosing whichever needs fewer commands, and `RESET`s them when you disconnect. Signals `ALL SYNC` doesn't mention are shown as 0 / empty, since it only sends non-zero values.
- **Stimulus on real processors** uses `SETSIGNAL:<program> <signal#> <value>` (serial: `"text"`), captured from Toolbox on an AV3. Editable under Settings → Command profile → `debug` → `stimulus`.
- Simulator: `fake_crestron.py --sig yourfile.sig` speaks the same DBGSIGNAL protocol on its console.

**SSH capture proxy** (hidden developer option: press **Ctrl+Shift+D** to show the Developer menu)
- For processors that only allow encrypted connections. Toolbox connects to the proxy on your PC, the proxy logs in to the processor with the same credentials, and every byte in both directions is logged decrypted. Passwords are never written to the log.
- Developer → SSH Capture Proxy…: enter the processor IP, Start, then in Toolbox connect SSH to `127.0.0.1`. Captures go to the config folder's `captures`. Also runs standalone: `python ssh_capture_proxy.py --target <IP>`.
- Only for equipment you own or administer.

**Bulk configure**
- Saved command templates run on the selected or filtered devices, in parallel.
- Placeholders: `{index}`, `{index:02d}`, `{ip}`, `{last_octet}`, `{hostname}`, `{model}`, `{mac}`, `{mac_short}`, `{serial}`.
  Example: `HOSTNAME RM{index:02d}-{model}`.
- `!REBOOT` marks a command that drops the connection. `RESTORE ?> Y` answers a y/n prompt automatically.
- Preview the expanded commands per device before running. Risky commands trigger an extra warning.
- **Collect info report** writes a text file covering all selected devices, which is useful for commissioning docs.

**Change log**
- Every command sent is recorded with time, PC user, device and result. Export to CSV.

## Command profile (important)

Every console command behind the forms and buttons is in **Settings → Command profile** (JSON). Syntax can vary between 3-Series, 4-Series, touch panels and NVX. If a setting returns "Bad or Incomplete Command", check it on a device with `HELP <command>` and fix it in the profile. No code changes are needed.

## Command line

```
python crestron_toolkit.py discover --sweep 10.0.20.0/24 --csv devices.csv
python crestron_toolkit.py cmd 10.0.20.15 VER IPCONFIG
python crestron_toolkit.py info 10.0.20.10-40 -o report.txt
python crestron_toolkit.py bulk 10.0.20.10-40 --cmd "SNTP SERVER:pool.ntp.org" --cmd "TIMEZONE 010"
```
Passwords are prompted for, or read from the environment variable `AVTK_PASSWORD`. Use `--no-password` for devices with authentication turned off.

## Try it without hardware

`fake_crestron.py` simulates three devices (CP4, TSW-1070, DM-NVX-360) that answer discovery and the CTP console.
```
python fake_crestron.py            # Linux: 127.0.0.2-4. Add --auth to require admin / password
python crestron_toolkit.py discover --sweep 127.0.0.2-4
python fake_crestron.py --sig "My Program.sig"   # adds a live signal feed for the Signal Debugger
```
On Windows or macOS, pass `--ips` with addresses that exist on your PC.

## Notes and limits

- **Firewall:** allow Python through the Windows firewall, or discovery replies will be blocked. If Toolbox is open, the app still works; it just can't also listen on port 41794.
- **Host keys:** SSH keys are trusted on first use and stored in the config folder. If a device is replaced or reset, the app warns that the key changed; remove that device's line from `known_hosts` to accept the new key.
- **Debugging limits:** the Debug tab works through the console. It can't trace live SIMPL signals the way Toolbox's SIMPL Debugger does, because that uses Crestron's undocumented protocol. For SIMPL# Pro, console commands you register in your program (`CrestronConsole.AddNewConsoleCommand`) and their output work well with Watch.
- **Out of scope:** program and firmware loading through Toolbox's proprietary channel. You can still upload files with SFTP and run console commands yourself.
- **Config folder:** settings, templates, the change log and reports are stored in `%APPDATA%\PortalSystemAVToolkit` (Windows), `~/Library/Application Support/PortalSystemAVToolkit` (macOS) or `~/.config/PortalSystemAVToolkit` (Linux).
