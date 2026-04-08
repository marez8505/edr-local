# EDR Local

**A production-quality local Endpoint Detection & Response (EDR) platform.**  
Runs entirely on `127.0.0.1` — no telemetry, no cloud, no external API calls.

---

## Features

| Category | Details |
|---|---|
| **Process Monitoring** | Real-time detection of new/terminated processes, command-line analysis, suspicious path detection |
| **Network Monitoring** | Live network connections via psutil, suspicious port/IP detection, connection lifecycle tracking |
| **File System Monitoring** | Watchdog-based file event detection with MD5 hashing, targeted directory surveillance |
| **Threat Detection** | Rule-based engine with ~40 hard-coded heuristics + custom IOC database |
| **Security Alerts** | Severity-ranked alerts (Critical/High/Medium/Low/Info), acknowledge workflow |
| **IOC Management** | Add/delete custom indicators: process names, IPs, ports, path keywords, file hashes |
| **Real-time Dashboard** | WebSocket-driven live updates, CPU/memory/disk gauges, event feeds |
| **Auth** | bcrypt local password authentication, session-based, rate-limited login |

---

## Requirements

- **Python 3.8+**
- Linux, macOS, or Windows
- No external internet connectivity required (all data stays local)

---

## Quick Start

### Linux / macOS

```bash
git clone <this-repo>
cd edr-local
chmod +x start.sh
./start.sh
```

### Windows

```cmd
start.bat
```

Open your browser to: **http://127.0.0.1:8743**

On first launch, you'll be prompted to set a password. After that, you're live.

---

## First Run

1. Navigate to `http://127.0.0.1:8743`
2. You'll be redirected to `/setup` to create your local password
3. Password must be at least 8 characters — stored as a bcrypt hash in SQLite
4. After setup, log in and the dashboard is live

---

## Architecture

```
edr-local/
├── backend/
│   ├── app.py              — Flask app, all API routes, WebSocket handlers
│   ├── config.py           — Centralized configuration (host, port, paths, intervals)
│   ├── database/
│   │   └── db_manager.py   — Thread-safe SQLite operations (all 8 tables)
│   ├── auth/
│   │   └── auth_manager.py — bcrypt password management
│   └── monitors/
│       ├── threat_detector.py   — Rule engine: checks processes, connections, files
│       ├── process_monitor.py   — psutil-based process polling + SocketIO emit
│       ├── network_monitor.py   — psutil net_connections polling + SocketIO emit
│       └── file_monitor.py      — watchdog file system observer + batch emit
├── frontend/
│   ├── index.html          — Single-page app shell (nav, views, SocketIO client)
│   ├── login.html          — Password login page
│   ├── setup.html          — First-run password setup page
│   ├── css/style.css       — Dark cybersecurity theme (CSS variables, full design system)
│   └── js/
│       ├── app.js          — App controller: routing, WebSocket, toasts, utilities
│       ├── dashboard.js    — Stat cards, gauges, recent feeds
│       ├── processes.js    — Process table with sorting/filtering
│       ├── network.js      — Connections table with filtering
│       ├── files.js        — File events table
│       ├── alerts.js       — Alerts table with acknowledge workflow
│       └── ioc.js          — IOC management: add/delete custom indicators
├── data/                   — SQLite database (auto-created, gitignored)
└── logs/                   — App logs (auto-created, gitignored)
```

**Backend stack:**
- Flask 3.x + Flask-SocketIO (eventlet async mode)
- SQLite with WAL journal mode, per-thread connections, write lock
- bcrypt password hashing (12 rounds)
- Flask-Limiter (rate limiting on login: 10/minute)

**Frontend:**
- Vanilla JS only — no jQuery, no React, no frameworks
- WebSocket via socket.io-client (loaded from `/socket.io/socket.io.js`)
- Google Fonts: Inter + JetBrains Mono

---

## Security Model

- **Binds ONLY to `127.0.0.1`** — not accessible from network, ever
- **No external API calls** — zero telemetry, all data is local
- **bcrypt authentication** with session cookies (`HttpOnly`, `SameSite=Strict`)
- **Rate-limited login** (10 attempts/minute) to prevent brute force
- **All security data stays in `data/edr.db`** — plain SQLite file you control
- Sessions expire after 8 hours

---

## Monitored Items

### Processes
Monitors every running process every **3 seconds** (configurable via `Config.PROCESS_INTERVAL`).

Detects suspicious indicators:
- Known tool names: mimikatz, meterpreter, cobalt, empire, netcat, psexec, etc.
- Suspicious command-line patterns: base64 decode, PowerShell encodedcommand, IEX, etc.
- Execution from temp/unusual directories
- Processes running as root/SYSTEM with suspicious characteristics

### Network
Monitors all active connections every **5 seconds** via `psutil.net_connections()`.

Flags:
- Connections to known C2/malware ports (4444, 1337, 31337, etc.)
- Connections to custom IOC IP addresses
- Processes on the IOC watchlist making network connections

### Files
Watches configured paths continuously via `watchdog`:

| Platform | Watched Paths |
|---|---|
| Linux/macOS | `/etc`, `/tmp`, `/var/tmp`, `~/.ssh`, `~/.bashrc`, `~/.bash_profile` |
| Windows | `%USERPROFILE%`, `%APPDATA%`, `%TEMP%`, `C:\Windows\System32\drivers\etc` |

Detects:
- Executable files created/modified in temp directories
- SSH key file modifications
- Critical system file changes (`/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, hosts file)
- Files matching IOC path keywords or hash values (MD5, files ≤ 10 MB)

---

## IOC Management

Add custom indicators via the **IOC** tab:

| Type | Example | Description |
|---|---|---|
| `process_name` | `badtool` | Matches process name/exe substring |
| `ip` | `192.168.1.100` | Flags connections to this remote IP |
| `port` | `4444` | Flags connections to this remote port |
| `path_keyword` | `/dev/shm` | Flags files/processes at this path |
| `hash` | `d41d8cd98f00b204...` | MD5 hash of a known-bad file |

Custom IOCs are checked on every monitoring cycle. Adding a new IOC reloads the detector instantly.

**Default IOCs (seeded on first run):**
- Process names: mimikatz, meterpreter, cobalt, empire, nc.exe, ncat.exe, psexec, pwdump
- Ports: 4444, 4445, 1337, 31337, 5555, 6666, 9999, 12345
- Path keywords: /dev/shm, \\Temp\\, \\AppData\\Local\\Temp\\

---

## Threat Detection Rules

The rule engine (`monitors/threat_detector.py`) uses severity levels:

| Severity | Color | Meaning |
|---|---|---|
| **Critical** | Red | IOC match, known-bad tool, critical system file modified |
| **High** | Orange | Suspicious process name, suspicious cmdline, dangerous port |
| **Medium** | Yellow | Execution from temp dir, SSH key modified, unusual path |
| **Low** | Teal | Minor indicators, informational flags |
| **Info** | Blue | General telemetry |

---

## Configuration

Edit `backend/config.py` to adjust:

```python
Config.PORT = 8743               # Server port
Config.PROCESS_INTERVAL = 3      # Process poll interval (seconds)
Config.NETWORK_INTERVAL = 5      # Network poll interval (seconds)
Config.FILE_BATCH_INTERVAL = 2   # File event batch interval (seconds)
Config.MAX_HASH_FILE_SIZE = 10MB # Max file size to hash
Config.WATCHED_PATHS = [...]     # Additional paths to watch
```

Or use environment variables:
```bash
EDR_PORT=9000 ./start.sh
EDR_SECRET_KEY=mysecretkey ./start.sh
EDR_LOG_LEVEL=DEBUG ./start.sh
```

---

## Database

All data is stored in `data/edr.db` (SQLite, WAL mode):

- `alerts` — Security alerts with severity/category/source
- `process_events` — Process new/terminated events
- `network_events` — Connection new/closed events
- `file_events` — File system change events
- `iocs` — Custom indicators of compromise
- `auth` — bcrypt password hash (only 1 row, id=1)
- `settings` — Application settings key/value
- `baseline_processes` — Baseline process whitelist

---

## Logs

Application logs are written to `logs/edr.log` (rotating, max 5MB × 3 backups) and also to stdout.

---

## License

MIT — Use freely for personal or professional endpoint monitoring.

---

*EDR Local is a defensive security tool. It performs no offensive actions, makes no external requests, and stores all data locally under your full control.*
