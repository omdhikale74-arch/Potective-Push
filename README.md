# Protective Push — Desktop App v2.0

A real desktop security application. Opens as a native window — no browser needed.

## Install & Run

### Windows
1. Extract this folder
2. Double-click  **setup.bat**
3. Follow the prompts
4. Click the **Desktop shortcut** to open anytime

### Mac / Linux
```bash
bash setup_mac_linux.sh
```

## What it scans

| Tab | Feature |
|---|---|
| 🖥 System Info | CPU, RAM, Disk usage, Network I/O, OS details |
| 🔌 Port Scanner | Open ports, high-risk detection, service names |
| 🌐 Network | Ping 6 major hosts, latency, network interfaces |
| ⚙ Processes | Running processes, suspicious tool detection |
| 🔍 Code Scanner | Secrets, vulnerabilities, malware patterns |
| 📋 Report | Export JSON or TXT security report |

## Requirements
- Python 3.8 or higher
- Windows 10/11, macOS 11+, Ubuntu 20+

## Build standalone .EXE (optional)
```
double-click build.bat
```
Creates `dist/Protective Push.exe` — share with anyone, no Python needed.
