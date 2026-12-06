# Mini Vulnerability Assessment Tool

A beginner-friendly, defensive desktop security assessment application built with **Python 3**, **Nmap**, and **Tkinter**.

---

## 1. Project Introduction

The **Mini Vulnerability Assessment Tool** is an academic cybersecurity project designed to help students understand how network services are discovered, evaluated for common security risks, and documented in clear reports.

Instead of relying on complex command-line syntax, the application provides a simple desktop Graphical User Interface (GUI) that accepts a target IP address, runs a safe Nmap service scan in the background, classifies open ports using transparent security rules, and exports professional HTML and JSON reports.

> **Important Scope Note:** This project performs **basic rule-based security assessment**, **not** comprehensive vulnerability detection or exploitation. It flags potentially risky or unencrypted exposed services and explains why they deserve review.

### Port Scanning vs. Service Detection vs. Vulnerability Assessment

Understanding the difference between these three concepts is essential in cybersecurity:

- **Port Scanning** checks which TCP/UDP ports on a host are open, closed, or filtered (for example, discovering that port `22` or port `80` is listening).
- **Service Detection** probes open ports to identify *what* application and version are running behind them (for example, `OpenSSH 9.6p1` on port `22` or `Apache httpd 2.4.58` on port `80`).
- **Vulnerability Assessment** evaluates discovered services, versions, and configurations to identify potential security weaknesses, assign risk levels, and recommend mitigations. Full enterprise scanners cross-reference large CVE databases and configuration checks; this educational tool uses a clear, readable rule-based engine.

---

## 2. Project Objectives

1. Accept and validate a single target IPv4 or IPv6 address.
2. Execute a defensive Nmap scan (`-sV -T3 -oX -`) safely without shell interpolation.
3. Identify open ports and detect running services and versions.
4. Analyze exposed services using a transparent rule-based risk engine.
5. Assign color-coded risk levels (`Critical`, `High`, `Medium`, `Low`, `Informational`) with clear explanations.
6. Provide actionable security recommendations for each finding.
7. Display results in an intuitive, non-freezing Tkinter desktop GUI.
8. Export structured **JSON** and presentation-ready **HTML** reports.

---

## 3. Features

- **IP Address Validation:** Prevents malformed inputs, CIDR ranges, or command injection attempts.
- **Responsive GUI with Live Discovery & Stop Control:** Runs Nmap in a background thread, updates the interface safely via Tkinter's `after()` method, displays open ports one by one as they are found, and provides a **Stop Scan** button to cancel active scans.
- **Summary Dashboard:** Displays color-coded counts for Total Open Ports, Critical, High, Medium, Low, and Informational findings.
- **Interactive Results Table:** Color-coded `Treeview` showing Port, Protocol, Service, Version, and Risk Level.
- **Finding Details Panel:** Selecting any row reveals the full risk reason and remediation advice.
- **Report Export:** Save clean HTML and reusable JSON reports using a standard file dialog.
- **Graceful Error Handling:** Friendly dialogs for invalid IPs, missing Nmap, timeouts, unreachable targets, permission errors, and export issues.

---

## 4. Technologies Used

- **Python 3** (standard library: `tkinter`, `subprocess`, `threading`, `xml.etree.ElementTree`, `ipaddress`, `json`, `html`)
- **Nmap** (defensive port and service/version detection engine)
- **HTML & CSS** (self-contained, color-coded visual reports)
- **JSON** (structured, machine-readable reports)
- **Pytest** (unit testing with mocked Nmap output)

---

## 5. Prerequisites

- Linux (Ubuntu/Debian recommended), macOS, or Windows
- Python 3.9 or higher
- Tkinter (`python3-tk` on Ubuntu/Debian)
- Nmap installed and available in your system `PATH`

---

## 6. Nmap Installation Instructions

### Ubuntu / Linux

Install Nmap from the official Ubuntu/Debian repositories:

```bash
sudo apt update
sudo apt install nmap
```

Verify the installation:

```bash
nmap --version
```

### Windows (10 / 11)

1. Download the **Latest Stable Release Windows self-installer** from [https://nmap.org/download.html](https://nmap.org/download.html).
2. Run the `.exe` installer and keep the default components checked — especially **Npcap** (with *"Support loopback traffic"* enabled so `127.0.0.1` scans work) and **Add Nmap to PATH**.
3. Open a new **Command Prompt** or **PowerShell** window and verify:

```powershell
nmap --version
```

*(If `nmap` is not recognized, restart your terminal or add `C:\Program Files (x86)\Nmap` to your System `PATH` environment variable.)*

---

## 7. Python Installation Instructions

### Ubuntu / Linux

Ubuntu/Debian usually includes Python 3 by default. To install Python 3, `pip`, and **Tkinter** (required for the desktop GUI):

```bash
sudo apt update
sudo apt install python3 python3-pip python3-tk
```

Verify Python and Tkinter:

```bash
python3 --version
python3 -c "import tkinter; print('Tkinter is ready')"
```

### Windows (10 / 11)

1. Download Python 3.9+ from [https://www.python.org/downloads/windows/](https://www.python.org/downloads/windows/).
2. Run the installer and check **Add python.exe to PATH** at the bottom of the first screen.
3. Keep **tcl/tk and IDLE** enabled (checked by default) — this installs **Tkinter** automatically on Windows.
4. Open **Command Prompt** or **PowerShell** and verify:

```powershell
python --version
python -c "import tkinter; print('Tkinter is ready')"
```

---

## 8. Dependency Installation

The application itself uses only Python's standard library and Nmap. To install `pytest` for running the unit tests:

### Ubuntu / Linux

```bash
cd mini-vulnerability-assessment
pip install -r requirements.txt
```

*(Optional)* Using a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Windows (PowerShell / Command Prompt)

```powershell
cd mini-vulnerability-assessment
python -m pip install -r requirements.txt
```

*(Optional)* Using a virtual environment on Windows:

```powershell
python -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
```

---

## 9. How to Run the Application

From inside the `mini-vulnerability-assessment/` directory:

- **Ubuntu / Linux:**
  ```bash
  python3 main.py
  ```
- **Windows (PowerShell / Command Prompt):**
  ```powershell
  python main.py
  ```

For a safe demonstration, leave the default target set to `127.0.0.1` (localhost) and click **Start Scan**. Open ports appear live as they are discovered, and you can click **Stop Scan** at any time to cancel an active scan.

---

## 10. GUI Overview

The desktop window is organized into seven clear sections from top to bottom:

1. **Header:** Displays the security shield icon, title (*Mini Vulnerability Assessment Tool*), and subtitle (*Network Security Assessment*).
2. **Target Configuration:** Contains the **Target IP Address** field (defaulting to `127.0.0.1`), **Start Scan** button, **Stop Scan** button (enabled while scanning), and **Clear** button.
3. **Scan Status:** Shows the live status (`Ready.`, `Validating target.`, `Scanning...`, `Analyzing results...`, `Generating report...`, `Completed.`, or `Failed.`), an animated progress bar, the target IP, and a helpful status message.
4. **Scan Summary Dashboard:** Six color-coded summary cards showing counts for **Total Open Ports**, **Critical**, **High Risk**, **Medium Risk**, **Low Risk**, and **Informational**.
5. **Results Table:** A scrollable table (`Port | Protocol | Service | Version | Risk Level`) with color-coded rows:
   - **Critical:** Dark red
   - **High:** Red
   - **Medium:** Orange
   - **Low:** Green
   - **Informational:** Gray
6. **Finding Details:** Clicking any row in the table populates this panel with the port, service, version, risk level, explanation of why the risk was assigned, and a concrete security recommendation.
7. **Report Export:** Two buttons (**Export HTML Report** and **Export JSON Report**) that open a file save dialog defaulting to the `reports/` directory.

---

## 11. How the Scanning Process Works

1. The user enters an IP address and clicks **Start Scan**.
2. `validator.validate_ip_address()` confirms the input is a single valid IPv4 or IPv6 address.
3. `gui.py` disables the input controls, starts the progress bar, and spawns a background `threading.Thread`.
4. `scanner.run_nmap_scan()` executes:
   ```text
   nmap -sV -T3 -oX - <target_ip>
   ```
   using `subprocess.run(..., shell=False)` so no shell command injection is possible. No exploit or aggressive NSE scripts are used.
5. `scanner.parse_nmap_xml()` parses Nmap's XML output and extracts **only ports whose state is `open`**, along with protocol, service name, product, and version information.
6. `analyzer.analyze_scan_results()` evaluates each open port against the security rules.
7. `gui.py` schedules UI updates back on the main thread with `root.after(0, ...)` so the interface stays responsive throughout the scan.

---

## 12. How the Risk Assessment Engine Works

`analyzer.py` applies a transparent, easy-to-modify rule set:

| Port | Service | Baseline Risk | Reason |
|---|---|---|---|
| 21 | FTP | **High** | Traditional FTP may transmit credentials without encryption. |
| 23 | Telnet | **High** | Telnet transmits information without encryption. |
| 445 | SMB | **High** | Exposed SMB increases the network attack surface. |
| 3389 | RDP | **Medium** | Exposed remote desktop services may increase unauthorized access risk. |
| 3306 | MySQL | **Medium** | Database services should not normally be publicly accessible. |
| 5432 | PostgreSQL | **Medium** | Exposed database services require restricted network access. |
| 80 | HTTP | **Medium** | HTTP does not encrypt transmitted information. |
| 22 | SSH | **Low** | Encrypted remote access, but configuration still requires review. |
| 443 | HTTPS | **Low** | Encryption is provided, but TLS configuration requires review. |
| Other | Unknown / Other | **Informational** | An open port alone is not proof of a vulnerability, but unnecessary services should be reviewed. |

Additional engine principles:
- **Service-name fallback:** If a known service (e.g., SSH or HTTP) runs on a non-standard port, the engine still applies its service rule.
- **Version evidence:** **Critical** is *only* assigned when reliable version evidence confirms a serious known issue (for example, `vsftpd 2.3.4` backdoor CVE-2011-2523). Legacy versions (such as OpenSSH < 7.0 or EOL Apache 2.2) are also highlighted.
- **Clear explanations:** Every single finding includes both a human-readable **Reason** and an actionable **Recommendation**.

---

## 13. Explanation of Source Files

```text
mini-vulnerability-assessment/
├── main.py          # Entry point; checks Tkinter availability and launches the GUI
├── gui.py           # Tkinter desktop window, background scan thread, and user actions
├── scanner.py       # Safe Nmap subprocess wrapper and XML output parser
├── analyzer.py      # Rule-based risk classification engine and summary calculator
├── reporter.py      # HTML and JSON report generators
├── validator.py     # IPv4/IPv6 input validation
├── assets/
│   └── app_icon.png # Security shield icon displayed in the window header
├── reports/
│   ├── example_scan_report.html # Sample generated HTML report
│   └── example_scan_report.json # Sample generated JSON report
├── tests/
│   ├── test_validator.py # IP validation unit tests
│   ├── test_scanner.py   # XML parsing and mocked Nmap execution tests
│   ├── test_analyzer.py  # Risk rules, version checks, and summary tests
│   └── test_reporter.py  # HTML and JSON report generation tests
├── requirements.txt # Minimal test dependency (pytest)
├── README.md        # Project documentation
└── .gitignore       # Ignores Python caches and user-generated reports
```

---

## 14. Example Assessment Results

Sample generated reports are included in the repository:
- `reports/example_scan_report.html`
- `reports/example_scan_report.json`

Example finding detail shown in the GUI:

```text
Port: 21/tcp
Service: FTP
Version: vsftpd 3.0.5
Risk Level: HIGH

Reason:
Traditional FTP may transmit credentials without encryption.

Recommendation:
Replace FTP with SFTP or FTPS and restrict unnecessary network access.
```

---

## 15. Testing Instructions

Run the complete unit test suite with `pytest` from the project root:

- **Ubuntu / Linux:**
  ```bash
  cd mini-vulnerability-assessment
  PYTHONPATH=. pytest -v
  ```
- **Windows (PowerShell / Command Prompt):**
  ```powershell
  cd mini-vulnerability-assessment
  python -m pytest -v
  ```

All Nmap executions in unit tests are mocked so tests run quickly, deterministically, and without touching the network.

To test live scanning safely, scan your own machine using `127.0.0.1` (localhost).

---

## 16. Troubleshooting

- **`ModuleNotFoundError: No module named 'tkinter'`**
  Install the system Tkinter package:
  ```bash
  sudo apt update && sudo apt install python3-tk
  ```
- **`Nmap is not installed or not found in PATH`**
  - **Linux:** Install Nmap (`sudo apt install nmap`) and verify with `which nmap`.
  - **Windows:** Install Nmap from [nmap.org/download.html](https://nmap.org/download.html), restart your terminal, or add `C:\Program Files (x86)\Nmap` to your System `PATH`.
- **Windows: Scanning `127.0.0.1` fails or finds no ports**
  Make sure **Npcap** was installed with the Nmap setup and that *"Support loopback traffic"* is enabled. You can also test against your machine's local LAN IP (find it with `ipconfig`).
- **Scan times out or reports target unreachable**
  Check that the target IP is online, reachable on your network, and not dropping probes via a firewall. Try `127.0.0.1` first to confirm the tool works locally.
- **No open ports found on `127.0.0.1`**
  This is normal on a hardened workstation with no listening TCP services. The tool will still mark the scan as **Completed.** and allow exporting a report.

---

## 17. Security Disclaimer

This software is developed strictly for **educational and defensive security assessment purposes**.

- **Only scan systems you own or have explicit written authorization to assess.**
- Unauthorized port scanning or network probing may violate institutional policies or local laws.
- This tool does not perform exploitation, brute-force attacks, or password cracking.
- Because it relies on basic port and service-banner rules, a clean result does **not** guarantee a host is free of vulnerabilities.

## 18. Demo

### Desktop Application

![Desktop scan results showing Telnet and HTTP findings](assets/d64e9900-f376-49a5-bdc8-a7e98d94b53d.jpeg)

![Desktop scan results showing SSH and mail services](assets/df7edda2-5290-4ec6-991c-c532cd7d4934.jpeg)

### HTML Report

![HTML report with risk summary and detailed findings](assets/fadd2443-8b2d-4c34-bc14-ae94e97dfb49.jpeg)

### JSON Report

![Example JSON assessment report](assets/11dd5433-2b49-4037-b77a-8c26515274c3.jpeg)

### Demo Video

https://github.com/user-attachments/assets/70c7fc20-589b-46bb-9cb6-63f56ecc542e
