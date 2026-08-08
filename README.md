# CYBEROPS

**Termux-Native Python Cybersecurity Toolkit**

A complete, real, installable, and reliable terminal-based cybersecurity CLI toolkit designed specifically for **Android + Termux + Python**. It requires **no root**, **no Kali Linux**, **no GUI**, and **no native compilation** for core functionality.

> **Design Philosophy:** Termux compatibility has higher priority than feature count. A smaller toolkit that works reliably on Termux is much better than a larger toolkit that requires packages that fail to install on Android.

---

## Table of Contents

- [Requirements](#requirements)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [CLI Commands](#cli-commands)
  - [doctor](#cyberops-doctor)
  - [scan](#cyberops-scan)
  - [recon](#cyberops-recon)
  - [dns](#cyberops-dns)
  - [network](#cyberops-network)
  - [ports](#cyberops-ports)
  - [web](#cyberops-web)
  - [tls](#cyberops-tls)
  - [headers](#cyberops-headers)
  - [crawl](#cyberops-crawl)
  - [assets](#cyberops-assets)
  - [findings](#cyberops-findings)
  - [history](#cyberops-history)
  - [diff](#cyberops-diff)
  - [report](#cyberops-report)
  - [config](#cyberops-config)
- [JSON Mode](#json-mode)
- [Configuration](#configuration)
- [Database Schema](#database-schema)
- [Architecture](#architecture)
- [Security Scope](#security-scope)
- [Termux Limitations](#termux-limitations)
- [Troubleshooting](#troubleshooting)
- [Uninstall](#uninstall)
- [License](#license)

---

## Requirements

### Mandatory
- Android device with Termux installed
- Python 3.9+ (`pkg install python`)
- pip (`pkg install python-pip`)

### Optional Enhancements
| Package | Install Command | Purpose |
|---------|---------------|---------|
| **rich** | `python -m pip install rich` | Enhanced terminal UI (colors, tables, progress bars) |
| **dnspython** | `python -m pip install dnspython` | Advanced DNS resolution |
| **dnsutils** | `pkg install dnsutils` | `nslookup`, `dig` for DNS fallback |
| **iproute2** | `pkg install iproute2` | `ip` command for network info |

> **Core functionality uses ONLY the Python standard library.** All third-party packages are optional and gracefully degrade to standard-library fallbacks.

---

## Installation

```bash
# 1. Update Termux
pkg update
pkg upgrade

# 2. Install Python
pkg install python python-pip

# 3. Download and extract the project
git clone https://github.com/LIMBO-2018/Cyberops
cd cyberops-project

# 4. Install CyberOps
python -m pip install -e .

# 5. Verify installation
cyberops --version
cyberops doctor
```

### Optional: Install with enhancements
```bash
python -m pip install -e ".[rich,dns]"
```

---

## Quick Start

```bash
# Check your environment
cyberops doctor

# Run a quick scan on a domain
cyberops scan example.com --profile quick

# Analyze a website
cyberops web https://example.com

# Check TLS certificate
cyberops tls example.com

# Scan ports on a local device
cyberops ports 192.168.1.1 --profile common

# Discover hosts on your network
cyberops network discover 192.168.1.0/24
```

---

## CLI Commands

### `cyberops doctor`

Inspects the actual environment and reports platform capabilities.

```bash
cyberops doctor              # Basic environment check
cyberops doctor --full       # Full diagnostic with paths
cyberops doctor --json       # JSON output for scripting
```

**Checks performed:**
- Android / Termux detection
- Architecture (aarch64, arm, etc.)
- Python version and executable path
- SQLite3 availability
- SSL support
- DNS resolver (Python stdlib, dnspython, or Termux utilities)
- Internet connectivity (IPv4/IPv6)
- Optional dependencies (rich, dnspython)
- Optional Termux binaries (ip, nslookup, dig, openssl, curl)
- Filesystem write permissions
- Database operational status

---

### `cyberops scan`

Runs a comprehensive security scan with selectable profiles.

```bash
# Standard scan (default)
cyberops scan example.com

# Quick scan â€” DNS + HTTP only
cyberops scan example.com --profile quick

# Web-focused scan
cyberops scan example.com --profile web

# Network-focused scan
cyberops scan example.com --profile network

# Full scan â€” everything
cyberops scan example.com --profile full

# With custom timeout
cyberops scan example.com --timeout 15.0

# With custom concurrency
cyberops scan example.com --concurrency 100

# JSON output
cyberops scan example.com --json

# Quiet mode (errors and results only)
cyberops scan example.com --quiet
```

**Scan Profiles:**

| Profile | Modules Executed |
|---------|------------------|
| `quick` | DNS, HTTP |
| `standard` | DNS, HTTP, TLS, Headers, Technology Detection |
| `web` | Standard + Web Crawler |
| `network` | DNS, Port Scan |
| `full` | All modules |

**Scan Output:**
- Scan ID (for history and reporting)
- Status (completed, cancelled, failed)
- Duration in milliseconds
- Finding count
- CYBEROPS Risk Score (0â€“100)
- Severity breakdown

---

### `cyberops recon`

Alias for `cyberops scan` with reconnaissance focus.

```bash
cyberops recon example.com
cyberops recon example.com --profile full --json
```

---

### `cyberops dns`

DNS lookup and security analysis with dual backend support.

```bash
# Default record types (A, AAAA, MX, NS, TXT)
cyberops dns example.com

# Specific record types
cyberops dns example.com --type A,AAAA,MX,NS,TXT,SOA

# JSON output
cyberops dns example.com --json
```

**DNS Backends (auto-detected):**
1. **dnspython** â€” If installed, provides full record type support
2. **Termux utilities** â€” `nslookup` or `dig` if available
3. **Python standard library** â€” `socket.getaddrinfo()` for A/AAAA only

**Security Analysis:**
- SPF record detection and policy parsing
- DMARC record detection (`none` / `quarantine` / `reject`)
- Missing SPF/DMARC warnings
- IPv4/IPv6 presence check

---

### `cyberops network`

Local network information and TCP-based host discovery.

```bash
# Show local network info (IPs, gateway, hostname)
cyberops network

# Discover hosts in a CIDR range
cyberops network discover 192.168.1.0/24

# Custom ports for discovery
cyberops network discover 192.168.1.0/24 --ports 80,443,22,8080

# Adjust timeout and concurrency
cyberops network discover 192.168.1.0/24 --timeout 3.0 --concurrency 100

# JSON output
cyberops network --json
cyberops network discover 192.168.1.0/24 --json
```

**Discovery Method:** TCP-based connectivity checks (unprivileged). No ICMP ping, no raw sockets, no root required.

**Default Discovery Ports:** 80, 443, 22, 53, 445, 139, 8080, 8443

**Local Info Output:**
- Hostname
- Local IPv4/IPv6 addresses (via `socket.getaddrinfo()`)
- Default gateway (via `/proc/net/route` or `ip route`)
- Platform details

---

### `cyberops ports`

TCP port scanner using standard library sockets.

```bash
# Common ports (22, 80, 443, 3306, 5432, 8080, etc.)
cyberops ports 192.168.1.1
cyberops ports 192.168.1.1 --profile common

# Quick ports (80, 443, 22, 8080)
cyberops ports 192.168.1.1 --profile quick

# Web ports only
cyberops ports 192.168.1.1 --profile web

# Custom port list
cyberops ports 192.168.1.1 --ports 22,80,443,8080,9000,3306

# Adjust timeout and concurrency
cyberops ports 192.168.1.1 --timeout 5.0 --concurrency 200

# JSON output
cyberops ports 192.168.1.1 --profile common --json
```

**Scan Method:** TCP connect scan (`socket.create_connection()`). Unprivileged, no root, no Scapy, no raw sockets.

**Output:**
- Port number
- State (`open` / `closed`)
- Common service name (port-based with confidence level)
- Response time in milliseconds
- Safe banner grab for HTTP/HTTPS

---

### `cyberops web`

Web analyzer using the standard-library HTTP engine.

```bash
# Analyze a URL
cyberops web https://example.com

# Check HTTP-to-HTTPS upgrade availability
cyberops web http://example.com

# JSON output
cyberops web https://example.com --json
```

**Analysis Output:**
- HTTP status code
- Response time
- Content-Type and Content-Length
- Redirect chain
- DNS resolution (IPv4/IPv6)
- TLS certificate info (if HTTPS)
- Cookie attributes (Secure, HttpOnly, SameSite)
- HTTPS availability detection for HTTP URLs

---

### `cyberops tls`

TLS/SSL certificate and configuration analyzer.

```bash
# Analyze TLS on port 443
cyberops tls example.com

# Custom port
cyberops tls example.com --port 8443

# JSON output
cyberops tls example.com --json
```

**Output:**
- TLS version (TLSv1.2, TLSv1.3, etc.)
- Cipher suite
- Certificate subject and issuer
- Validity period (notBefore, notAfter)
- Days remaining until expiry
- Expired certificate detection
- Self-signed certificate detection
- Serial number (if exposed by platform)
- Subject Alternative Names (SAN)

> **Note:** If a specific certificate field is not exposed by Python/Android, the tool reports `NOT AVAILABLE ON THIS PLATFORM` rather than fabricating data.

---

### `cyberops headers`

Security headers analyzer.

```bash
# Analyze security headers
cyberops headers https://example.com

# JSON output
cyberops headers https://example.com --json
```

**Headers Checked:**
- `Strict-Transport-Security`
- `Content-Security-Policy`
- `X-Content-Type-Options`
- `X-Frame-Options`
- `Referrer-Policy`
- `Permissions-Policy`
- Cookie attributes (`Secure`, `HttpOnly`, `SameSite`)

**Information Disclosure Detection:**
- `Server`
- `X-Powered-By`
- `X-AspNet-Version`
- `X-Generator`

**Severity Classification:**
- `INFO` â€” Informational observation
- `LOW` â€” Minor security improvement possible
- `MEDIUM` â€” Moderate security concern
- `HIGH` â€” Significant security concern

**Every finding includes:** title, severity, confidence, evidence, recommendation, category, target.

---

### `cyberops crawl`

Safe, same-domain web crawler.

```bash
# Crawl with defaults (depth=2, max-pages=100)
cyberops crawl https://example.com

# Custom depth and page limit
cyberops crawl https://example.com --depth 3 --max-pages 50

# JSON output
cyberops crawl https://example.com --json
```

**Safety Features:**
- Same-domain only by default
- Depth limit (configurable)
- Page limit (configurable)
- Duplicate URL detection
- URL normalization
- robots.txt awareness
- Response size limits
- No form submission
- No brute force
- No parameter fuzzing

**Extracted Data:**
- `href` links
- `src` scripts
- stylesheets
- forms (action, method)

---

### `cyberops assets`

Asset inventory management.

```bash
# List all assets
cyberops assets list
cyberops assets list --json

# Show specific asset
cyberops assets show 1

# Add an asset
cyberops assets add example.com --type domain --tags "client,production"
cyberops assets add 192.168.1.1 --type ip --notes "Router"

# Search assets
cyberops assets search "example"

# Remove an asset
cyberops assets remove 1
```

**Asset Types:** `domain`, `hostname`, `ip`, `url`, `network`, `service`

**Stored Fields:** value, type, first_seen, last_seen, tags, notes

---

### `cyberops findings`

Security findings management.

```bash
# List all findings
cyberops findings list
cyberops findings list --json

# Show specific finding
cyberops findings show 1

# Update finding status
cyberops findings update 1 --status RESOLVED
cyberops findings update 1 --status FALSE_POSITIVE
cyberops findings update 1 --status ACCEPTED_RISK
cyberops findings update 1 --status CONFIRMED
```

**Finding Statuses:**
- `OPEN` â€” New, unreviewed
- `CONFIRMED` â€” Verified as legitimate
- `ACCEPTED_RISK` â€” Known and accepted
- `RESOLVED` â€” Remediated
- `FALSE_POSITIVE` â€” Incorrectly flagged

---

### `cyberops history`

Scan history and management.

```bash
# List all scans
cyberops history
cyberops history list --json

# Show scan details
cyberops history show 1

# Delete a scan and all associated data
cyberops history delete 1
```

**Stored Data:**
- Scan ID, target, profile
- Start/end timestamps
- Duration
- Status (pending, running, completed, cancelled, failed)
- Finding count
- Risk score

---

### `cyberops diff`

Compare two scans and report differences.

```bash
# Compare scan #1 and scan #2
cyberops diff 1 2
cyberops diff 1 2 --json
```

**Compared Elements:**
- **Ports:** NEW, REMOVED, CHANGED (state transition), UNCHANGED
- **DNS Records:** NEW, REMOVED, UNCHANGED
- **TLS Certificates:** Changes in version, cipher, expiry
- **HTTP Headers:** Added/removed headers
- **Findings:** New and resolved findings
- **Assets:** Added/removed assets

---

### `cyberops report`

Generate reports from scan data.

```bash
# HTML report
cyberops report 1 --format html --output report.html

# JSON report (machine-readable)
cyberops report 1 --format json --output report.json

# Markdown report
cyberops report 1 --format markdown --output report.md

# Print to terminal
cyberops report 1 --format json
```

**Report Contents:**
- Scan metadata (target, profile, status, duration, risk score)
- All findings with severity, confidence, evidence, recommendations
- DNS records
- Port scan results
- HTTP results
- TLS results
- Severity breakdown

> **Note:** Reports use actual database information. No fake data, no placeholders.

---

### `cyberops config`

Configuration management.

```bash
# Show all configuration
cyberops config show
cyberops config show --json

# Get a specific value
cyberops config get timeout
cyberops config get user_agent

# Set a value
cyberops config set timeout 15.0
cyberops config set user_agent "CustomAgent/1.0"
cyberops config set default_concurrency 100
```

**Default Configuration:**

| Key | Default | Description |
|-----|---------|-------------|
| `user_agent` | `CyberOps/1.0` | Default HTTP User-Agent |
| `timeout` | `10.0` | HTTP request timeout (seconds) |
| `max_response_size` | `5242880` | Max response body (5 MB) |
| `default_concurrency` | `50` | Default thread pool size |
| `default_port_timeout` | `2.0` | Port scan timeout (seconds) |
| `max_redirects` | `10` | Maximum redirects to follow |
| `default_depth` | `2` | Web crawler max depth |
| `default_max_pages` | `100` | Web crawler max pages |
| `database_path` | `~/.config/cyberops/cyberops.db` | SQLite database location |
| `log_dir` | `~/.config/cyberops/logs` | Log file directory |

---

## JSON Mode

Every major command supports `--json` for scripting and automation.

```bash
# DNS JSON output
cyberops dns example.com --json

# Port scan JSON
cyberops ports 192.168.1.1 --common --json

# Full scan JSON
cyberops scan example.com --profile full --json

# History JSON
cyberops history --json

# Assets JSON
cyberops assets list --json

# Findings JSON
cyberops findings list --json

# Diff JSON
cyberops diff 1 2 --json
```

**JSON Mode Rules:**
- No ANSI colors
- No ASCII boxes
- No decorative text
- **Only valid JSON output**

**Bash Scripting Example:**

```bash
#!/bin/bash
TARGET="example.com"

# Run scan and capture JSON
RESULT=$(cyberops scan "$TARGET" --profile standard --json)

# Extract scan ID
SCAN_ID=$(echo "$RESULT" | python -c "import sys, json; print(json.load(sys.stdin)['scan_id'])")

# Generate HTML report
cyberops report "$SCAN_ID" --format html --output "report_${TARGET}.html"

# Extract risk score
RISK=$(echo "$RESULT" | python -c "import sys, json; d=json.load(sys.stdin); print(d['risk_score']['score'], d['risk_score']['rating'])")
echo "Scan complete. Risk: $RISK"
```

---

## Configuration

Configuration is stored in `~/.config/cyberops/config.json`.

```json
{
  "user_agent": "CyberOps/1.0",
  "timeout": 10.0,
  "max_response_size": 5242880,
  "default_concurrency": 50,
  "default_port_timeout": 2.0,
  "max_redirects": 10,
  "database_path": "/data/data/com.termux/files/home/.config/cyberops/cyberops.db",
  "log_dir": "/data/data/com.termux/files/home/.config/cyberops/logs",
  "default_depth": 2,
  "default_max_pages": 100
}
```

**Modify via CLI:**
```bash
cyberops config set timeout 20.0
cyberops config set default_concurrency 100
cyberops config set user_agent "SecurityAudit/1.0"
```

**Modify via file:**
```bash
nano ~/.config/cyberops/config.json
```

---

## Database Schema

CyberOps uses **SQLite3** (standard library only) with the following schema:

| Table | Purpose |
|-------|---------|
| `assets` | Asset inventory (domains, IPs, URLs, networks, services) |
| `scans` | Scan history and metadata |
| `findings` | Security findings with severity and status |
| `dns_records` | DNS query results |
| `ports` | Port scan results |
| `http_results` | HTTP request results |
| `tls_results` | TLS handshake and certificate data |
| `web_pages` | Crawled web pages |
| `reports` | Generated reports |
| `settings` | Application settings |
| `schema_version` | Database migration tracking |

**Database Location:** `~/.config/cyberops/cyberops.db`

**Features:**
- Foreign keys enforced (`PRAGMA foreign_keys = ON`)
- Indexed columns for performance
- Parameterized queries (SQL injection safe)
- Simple migration system (no Alembic, no SQLAlchemy)

---

## Architecture

```
cyberops/
â”œâ”€â”€ cli/           # Command-line interface (argparse, no Typer/Click)
â”œâ”€â”€ core/          # Configuration, database, models, logging, engine
â”œâ”€â”€ scanners/      # DNS, network, ports, web, TLS, crawler
â”œâ”€â”€ analyzers/     # Headers, TLS, services, technologies, risk scoring
â”œâ”€â”€ storage/       # SQLite repositories and migrations
â”œâ”€â”€ reports/       # HTML, JSON, Markdown generators (stdlib only)
â””â”€â”€ utils/         # Platform detection, validators, networking, formatting
```

**Dependency Policy:**
- **Core:** Python standard library ONLY
- **Optional:** `rich` (UI), `dnspython` (DNS)
- **No:** Scapy, cryptography, SQLAlchemy, pydantic, aiohttp, uvloop, numpy, pandas, paramiko, or any C/C++/Rust extensions

---

## Security Scope

CyberOps is designed for:
- **Authorized systems** you own or have permission to test
- **Personal networks** and home labs
- **CTF (Capture The Flag)** competitions
- **Defensive security assessment**
- **Security awareness and education**

**CyberOps does NOT implement:**
- Credential brute forcing
- Password cracking
- Wi-Fi deauthentication
- Credential harvesting
- Malware or ransomware
- Botnets or persistence mechanisms
- Destructive exploitation
- Account takeover
- Stealth malware

---

## Termux Limitations

Android/Termux imposes restrictions that CyberOps handles gracefully:

| Feature | Status | Alternative |
|---------|--------|-------------|
| ICMP ping | âŒ Not available without root | TCP-based discovery used |
| SYN scanning | âŒ Raw sockets not allowed | TCP connect scan used |
| Packet sniffing | âŒ Not available | Not implemented |
| Monitor mode | âŒ Not available | Not implemented |
| Promiscuous mode | âŒ Not available | Not implemented |
| Raw socket access | âŒ Requires `CAP_NET_RAW` | Standard library sockets used |

**When a feature is unavailable, CyberOps reports:**
```
NOT AVAILABLE WITHOUT PRIVILEGED ACCESS
```

Then provides the safe unprivileged alternative where possible.

---

## Troubleshooting

### `ImportError` or `ModuleNotFoundError`
```bash
# Reinstall in editable mode
python -m pip install -e . --force-reinstall --no-deps
```

### `Permission denied` on database
```bash
# Ensure config directory exists and is writable
mkdir -p ~/.config/cyberops
chmod 755 ~/.config/cyberops
```

### `Database is locked`
```bash
# Another CyberOps process is running. Wait or kill it.
ps aux | grep cyberops
```

### DNS queries fail
```bash
# Install optional DNS utilities
pkg install dnsutils
# Or install dnspython
python -m pip install dnspython
```

### Scan seems slow
```bash
# Reduce concurrency or increase timeout
cyberops scan example.com --timeout 5.0 --concurrency 25
```

### Rich colors not showing
```bash
# Install rich
python -m pip install rich
# Falls back to plain text automatically if unavailable
```

### `cyberops` command not found after install
```bash
# Ensure pip scripts directory is in PATH
export PATH="$PATH:$PREFIX/bin"
# Or run via Python module
python -m cyberops.cli.main --help
```

---

## Uninstall

```bash
# Remove the package
python -m pip uninstall cyberops

# Remove user data (manual)
rm -rf ~/.config/cyberops
rm -rf ~/.local/share/cyberops

# Remove project directory
rm -rf ~/cyberops-project
```

> **CyberOps never deletes user data automatically.** Use the commands above to clean up manually.

---

## Project Structure

```
cyberops-project/
â”œâ”€â”€ pyproject.toml              # Build configuration
â”œâ”€â”€ requirements.txt            # Optional Python dependencies
â”œâ”€â”€ README.md                   # This file
â”œâ”€â”€ USAGE.md                    # Command reference
â”œâ”€â”€ ARCHITECTURE.md             # Technical architecture
â”œâ”€â”€ SECURITY.md                 # Security policy
â”œâ”€â”€ TERMUX_PACKAGES.md          # Termux package guide
â”œâ”€â”€ DEPENDENCY_AUDIT.md         # Dependency verification
â”œâ”€â”€ CHANGELOG.md                # Version history
â”œâ”€â”€ install.sh                  # Optional install script
â”œâ”€â”€ cyberops/
â”‚   â”œâ”€â”€ __init__.py
â”‚   â”œâ”€â”€ cli/                    # 17 command modules
â”‚   â”œâ”€â”€ core/                   # Config, DB, models, engine
â”‚   â”œâ”€â”€ scanners/               # 6 scanner modules
â”‚   â”œâ”€â”€ analyzers/              # 5 analyzer modules
â”‚   â”œâ”€â”€ storage/                # Repositories, migrations
â”‚   â”œâ”€â”€ reports/                # HTML, JSON, Markdown
â”‚   â””â”€â”€ utils/                  # Platform, networking, formatting
â””â”€â”€ tests/                      # Unit tests
```

---

## License

MIT License â€” See project files for details.

---

**Built for Termux. Built for Android. Built to work.**
