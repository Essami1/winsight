# Windows Laptop Audit

A self-contained PowerShell script that runs a comprehensive health, performance, security, and software audit on any Windows 10 or 11 laptop. Generates a single HTML report (plus matching JSON for tooling) on the desktop.

No installation, no external modules, no telemetry — just copy the folder to a machine and double-click.

## Modes

| Mode | Launcher | Time | Sections | When to use |
|---|---|---|---|---|
| Default | `Run-Audit.bat` | ~90 s | 22 collection steps, 52 fields | Everyday health check |
| Default + admin | `Run-Audit-Admin.bat` | ~90 s | Same + BitLocker, TPM, full Defender state, boot timings | Quarterly / before/after a fix |
| Deep | `Run-Audit-Deep.bat` | ~2 min | 61 steps, 93 fields | Investigating a specific issue |
| Deep + admin | `Run-Audit-Deep-Admin.bat` | ~2-3 min | Everything (incl. ChkDsk, DISM CheckHealth, shadow copies, Defender exclusions) | Full diagnostic |

## What it captures

### Default mode

- **System & hardware** — OS, manufacturer/model, BIOS, uptime, CPU, RAM modules, GPU, physical disks (with SMART when admin), volumes, top 10 user-profile folders by size
- **Battery** — design vs. full-charge capacity, **health %**, cycle count, plus a separate `powercfg /batteryreport` HTML
- **Network** — adapters, DNS, public IP, saved Wi-Fi profiles
- **Security** — Microsoft Defender state + signature age, firewall, BitLocker (admin), UAC, Secure Boot, TPM
- **Performance** — CPU/memory/disk pressure, top 10 processes by CPU time and by memory
- **Startup, services, scheduled tasks** — autoruns, automatic services that aren't running, non-Microsoft scheduled tasks
- **Windows Update / hotfixes** — pending count, last update, recent KB list
- **Software inventory** — full list from registry uninstall keys
- **Drivers** — non-Microsoft drivers, top 60 by date (of total)
- **Crash dumps & BSOD history (90 days)** — minidump files, full memory dump, **decoded bug-check codes**, Kernel-Power 41 unexpected shutdowns, WHEA-Logger hardware errors, prior Memory Diagnostic results
- **Recent system & application errors (7 days)** — error/critical events
- **Audio devices, dev tool versions, power plan, reliability index (14-day stability score)**

### Deep mode adds

- **Hardware** — thermal sensors (when exposed), USB / Bluetooth / monitor (EDID) / PCI device inventory
- **Performance** — boot timing, slow shutdown/resume events, page-fault rate, pool memory
- **Network** — active TCP connections, routing table, HOSTS file, proxy settings, current Wi-Fi signal/rate, internet connectivity test (ping + DNS), public-IP geolocation
- **Security** — Defender threat history, ASR rule states, Local Administrators group, recent failed logons, stored Windows credentials (names only), RDP / SMB1 / WinRM / SSH state, browser extensions (Chrome / Brave / Edge), PowerShell execution policy by scope, startup-folder items
- **Software** — WSL distros, Hyper-V VMs, Docker containers, IDE extensions (VS Code / Cursor / Zed), `winget` upgrades available
- **Storage** — volume shadow copies, recycle bin size, Temp / Prefetch / Logs / SoftwareDistribution sizes, ChkDsk results, NTFS errors
- **Power** — lid close & power button actions, hibernation & Fast Startup state
- **System health** — pending reboot indicators, Windows activation status, DISM CheckHealth (admin), recent install/uninstall events
- **Privacy** — telemetry level, location services, activity history

## Usage

### From Explorer

1. Copy the `WindowsAudit` folder to the laptop you want to audit.
2. Double-click one of:
   - `Run-Audit.bat` — fast, no admin needed
   - `Run-Audit-Admin.bat` — UAC prompt, captures BitLocker / TPM / full Defender state
   - `Run-Audit-Deep.bat` — slower, all sections, no admin
   - `Run-Audit-Deep-Admin.bat` — full diagnostic with admin (ChkDsk, DISM, shadow copies, Defender exclusions)

The HTML report opens automatically when the run finishes.

### From PowerShell

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-WindowsAudit.ps1
```

Flags:

- `-Deep` — enable deep checks (slow / specialty sections)
- `-OutputDir <path>` — write report to a different folder (default: `%USERPROFILE%\Desktop`)
- `-NoOpen` — do not auto-open the report

### Output

Two files are written per run, plus a `powercfg` battery report:

- `WindowsAudit-<hostname>-<timestamp>.html` — themed dark-mode report
- `WindowsAudit-<hostname>-<timestamp>.json` — same data as JSON, for piping into other tooling
- `WindowsAudit-battery-report.html` — Microsoft's full battery report

## Requirements

- Windows 10 build 1809+ or Windows 11
- Built-in Windows PowerShell 5.1 (no installation needed)
- No external modules

Optional but recommended: run as Administrator for BitLocker / TPM / boot timings / shadow copies / DISM / SFC / Defender exclusions.

## What the script does NOT do

- It does not modify your system.
- It does not connect to any third-party service except optional public-IP lookup (`api.ipify.org`) and, in deep mode, an IP geolocation lookup (`ipapi.co`). Both are best-effort; failures are silently ignored.
- It does not collect personally identifiable browser history, document contents, file contents, or chat data.

## Privacy & security notes

The generated report contains **machine-identifying information**: hostname, computer S/N, BIOS S/N, MAC addresses, public IP, Wi-Fi profile names, installed software, and (in deep mode) saved credential target names and TCP connection peers.

**Do not share the raw report publicly.** If you need to share it for support, redact the host/serial/MAC/IP/SSID fields first, or share specific snippets only.

## Architecture notes

- Each long-running scan (recursive folder enumeration, DISM, etc.) is sandboxed with a `Start-Job` and a per-call timeout so a hang on one section can't lock the whole run.
- Locale-sensitive sources (`powercfg`, `netsh wlan show interfaces`, Defender exclusions) are read via WMI / CIM where possible to avoid breaking on non-English Windows.
- Bug-check codes are decoded from a built-in lookup table covering the common kernel panics (MEMORY_MANAGEMENT, IRQL_NOT_LESS_OR_EQUAL, DPC_WATCHDOG_VIOLATION, etc.).
- File is UTF-8 with BOM so the regex literals work correctly on French / Spanish / German Windows.

## License

MIT — see `LICENSE`.
