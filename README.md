# URLC

URLC (URL Checker) is a command-line tool that performs basic URL reputation checks and can optionally open URLs inside a disposable Ubuntu VirtualBox sandbox for safe inspection.

## Features

### URL Analysis

- HTTPS detection
- WHOIS registration lookup
- IP address resolution
- Hosting provider lookup
- Country lookup
- Redirect chain analysis
- Suspicious keyword detection
- URL shortener detection
- Punycode detection
- IP-based URL detection
- JavaScript redirect detection
- Meta refresh detection

### Sandbox Mode

URLs can be opened inside an isolated Ubuntu VM.

Workflow:

1. Restore clean VM snapshot
2. Boot VM
3. Wait for SSH availability
4. Open URL in Firefox inside VM
5. Inspect filesystem/network changes

The host system never directly opens the target URL.

---

# Requirements

## Host

- macOS
- Python 3.10+
- VirtualBox
- SSH

## Python Packages

Install:

```bash
pip install -r requirements.txt
```

Dependencies:

```text
requests
python-whois
tldextract
beautifulsoup4
```

---

# Usage

## Analyze URL

```bash
./urlc.py google.com
```

Example output:

```text
=== Safe URL Report ===

Original URL: https://google.com
Domain: google.com

Registered: 1997-09-15
IP Address: xxx.xxx.xxx.xxx
Hosting Provider: Google
Country: United States

Risk score: 0/10

Verdict: Probably okay, but still use judgment.
```

---

## Open URL in Sandbox VM

```bash
./urlc.py -v google.com
```

Workflow:

```text
Restore snapshot
↓
Start VM
↓
Wait for SSH
↓
Open URL in Firefox
```

---

# VM Setup

Ubuntu VM requirements:

```bash
sudo apt update
sudo apt install openssh-server firefox
```

Enable SSH:

```bash
sudo systemctl enable --now ssh
```

---

# Repository Structure

```text
LinkCheck/
│
├── main/
│   └── urlc.py
│
├── vm/
│   ├── open-url.sh
│   ├── baseline.sh
│   ├── inspect.sh
│   └── install-vm.sh
│
├── requirements.txt
├── README.md
├── LICENSE
└── .gitignore
```

---

# VM Scripts

## open-url.sh

Launches Firefox inside the VM and opens a URL.

## baseline.sh

Creates a baseline snapshot of:

- Files
- Downloads
- Running processes
- Network connections
- Firefox profile files

Stored under:

```text
~/urlc/baseline/
```

## inspect.sh

Compares current state against the baseline and reports:

- New files
- Suspicious downloaded files
- New Firefox artifacts
- New network connections

---

# VirtualBox Configuration

Current development environment:

- Ubuntu 26.04 ARM64
- VirtualBox 7
- NAT networking
- Port Forwarding:

```text
Host: 127.0.0.1:2222
Guest: 22
```

Example:

```bash
ssh -i ~/.ssh/urlc_vm_key -p 2222 vmuser@127.0.0.1
```

---

# Security Notes

URLC provides basic heuristics and sandbox isolation.

It does NOT:

- Guarantee a website is safe
- Detect all phishing attempts
- Prevent browser zero-day exploits
- Replace professional malware analysis tools

Always use additional judgment when opening unknown URLs.

---

# Future Improvements

- Automatic screenshot capture
- VirusTotal integration
- HTML report generation
- Multiple browser support
- Disposable VM cloning
- Network traffic logging
- Browser extension monitoring
- PDF export

---
#Screenshots
<img width="339" height="223" alt="Screenshot 2026-08-06 at 11 56 34" src="https://github.com/user-attachments/assets/6457fbd4-16cf-41d0-9dc9-fd50ac85af09" />
<img width="359" height="253" alt="Screenshot 2026-08-06 at 11 57 41" src="https://github.com/user-attachments/assets/5f5a25eb-db79-40c2-bc4e-9c729c074a13" />

<img width="635" height="449" alt="Screenshot 2026-08-06 at 11 59 43" src="https://github.com/user-attachments/assets/e37f4754-50e8-43f5-a539-9ec8c87f760e" />
<img width="884" height="519" alt="Screenshot 2026-08-06 at 12 00 49" src="https://github.com/user-attachments/assets/cbce5326-2194-4299-b34c-df4c2d18c02f" />


# License

GNU GENERAL PUBLIC LICENSE
