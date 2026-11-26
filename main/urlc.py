#!/usr/bin/env python3

import sys
import re
import time
import json
import requests
import socket
import whois
import tldextract
import subprocess
from pathlib import Path
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin

SUSPICIOUS_WORDS = [
    "login", "verify", "password", "reset", "bank",
    "wallet", "crypto", "update", "secure", "account"
]

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl",
    "ow.ly", "is.gd", "buff.ly", "cutt.ly"
}

CONFIG_FILE = Path(__file__).parent / "config.json"

def load_config():
    with open(CONFIG_FILE, "r") as f:
        return json.load(f)

config = load_config()

VM_NAME = config["vm_name"]
SNAPSHOT_NAME = config["snapshot_name"]

SSH_USER = config["ssh_user"]
SSH_HOST = config["ssh_host"]
SSH_PORT = str(config["ssh_port"])

SSH_KEY = str(
    Path(config["ssh_key"]).expanduser()
)

VM_URLC_DIR = config["vm_urlc_dir"]

registered = "Unknown"
ip = "Unknown"
provider = "Unknown"
country = "Unknown"


def ssh_command(command):
    return [
        "ssh",
        "-i", SSH_KEY,
        "-p", SSH_PORT,
        "-o", "BatchMode=yes",
        f"{SSH_USER}@{SSH_HOST}",
        command
    ]

def wait_for_ssh(timeout=60):
    start = time.time()

    while time.time() - start < timeout:
        result = subprocess.run(
        ssh_command("echo ready"),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL)

        if result.returncode == 0:
            return

        time.sleep(1)

    raise RuntimeError("SSH did not become ready in time")

def close_vm():
    vm_name = "vmUrlc-0"

    print("[+] Running VM inspection...")

    result = subprocess.run(
    ssh_command(f"{VM_URLC_DIR}/inspect.sh"),
    capture_output=True,
    text=True)

    print(result.stdout)

    if result.stderr:
        print(result.stderr)

    with open("last_inspection.txt", "w") as f:
        f.write(result.stdout)
        if result.stderr:
            f.write("\n--- STDERR ---\n")
            f.write(result.stderr)

    print("[+] Inspection saved to last_inspection.txt")

    subprocess.run(["VBoxManage", "controlvm", VM_NAME, "savestate"], check=True)
    print("[+] VM saved and closed.")

def open_url_in_vm(url):
    subprocess.run(["VBoxManage", "startvm", VM_NAME, "--type", "gui"], check=True)
    print("[+] Waiting for SSH...")
    wait_for_ssh() 

    subprocess.run(
    ssh_command(
        f'{VM_URLC_DIR}/open-url.sh "{url}"'
    ),
    check=True)

    print("[+] URL opened inside sandbox VM.")

def open_vm(url):
    subprocess.run(["VBoxManage", "snapshot", VM_NAME, "restore", SNAPSHOT_NAME], check=True)
    subprocess.run(["VBoxManage", "startvm", VM_NAME, "--type", "gui"], check=True)
    print(f"VM opened. Manually open this URL inside the VM:")
    print(url)


def analyze_url(url):
    if not url.startswith(("www.", "http://", "https://")):
        url = "www." + url

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    domain = parsed.hostname.lower() if parsed.hostname else ""

    score = 0
    warnings = []

    try:
        ip = socket.gethostbyname(domain)
    except Exception:
        ip = "Unknown"

    if parsed.scheme != "https":
        score += 2
        warnings.append("URL does not use HTTPS")

    ext = tldextract.extract(domain)
    root_domain = f"{ext.domain}.{ext.suffix}"

    registered = "Unknown"

    try:
        w = whois.whois(root_domain)

        if w.creation_date:
            if isinstance(w.creation_date, list):
                registered = str(w.creation_date[0])
            else:
                registered = str(w.creation_date)

    except Exception:
        pass

    if "@" in url:
        score += 3
        warnings.append("URL contains '@', which can hide the real destination")

    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
        score += 3
        warnings.append("URL uses an IP address instead of a domain")

    if "xn--" in domain:        
        score += 3
        warnings.append("Domain uses punycode (possible lookalike characters)")

    if domain in SHORTENERS:
        score += 2
        warnings.append("URL uses a known link shortener")

    lower_url = url.lower()
    for word in SUSPICIOUS_WORDS:
        if word in lower_url:
            score += 1
            warnings.append(f"Contains suspicious word: {word}")

    provider = "Unknown"
    country = "Unknown"

    try:
        geo = requests.get(
            f"http://ip-api.com/json/{ip}",
            timeout=3
        ).json()

        provider = geo.get("isp", "Unknown")
        country = geo.get("country", "Unknown")
    except Exception:
        pass
    
    final_url = None
    redirects = []

    try:
        response = requests.get(
            url,
            allow_redirects=True,
            timeout=5,
            headers={"User-Agent": "SafeURLChecker/1.0"}
        )

        final_url = response.url
        redirects = [r.url for r in response.history]

        if len(redirects) >= 3:
            score += 2
            warnings.append("URL has many redirects")

        final_domain = urlparse(final_url).hostname
        if final_domain and final_domain.lower() != domain:
            score += 2
            warnings.append(f"Redirects to a different domain: {final_domain.lower()}")

        soup = BeautifulSoup(response.text, "html.parser")

        meta_refresh = soup.find("meta", attrs={"http-equiv": re.compile("refresh", re.I)})
        if meta_refresh:
            score += 3
            warnings.append("Page contains HTML meta refresh redirect")

        html = response.text.lower()
        if "window.location" in html or "location.href" in html or "location.replace" in html:
            score += 3
            warnings.append("Page contains JavaScript-based redirect")

    except requests.RequestException:
        score += 2
        warnings.append("Could not safely fetch URL metadata")
    score = min(score, 10)

    print("\n=== Safe URL Report ===")
    print(f"Original URL: {url}")
    print(f"Domain: {domain}")

    if final_url:
        print(f"Final URL: {final_url}")

    print("\n=== Domain Information ===")
    print(f"Registered: {registered}")
    print(f"IP Address: {ip}")
    print(f"Hosting Provider: {provider}")
    print(f"Country: {country}")

    print(f"Redirects: {len(redirects)}")
    print(f"Risk score: {score}/10")

    if warnings:
        print("\nWarnings:")
        for warning in warnings:
            print(f"- {warning}")
    else:
        print("\nNo obvious red flags found.")

    if score <= 2:
        verdict = "Probably okay, but still use judgment."
    elif score <= 5:
        verdict = "Suspicious. Be careful!"
    else:
        verdict = "High risk. Do not open unless you fully trust the sender."

    print(f"\nVerdict: {verdict}")


if __name__ == "__main__":

    if len(sys.argv) == 2 and sys.argv[1] == "--close":
        close_vm()
    
    elif len(sys.argv) == 2:
        analyze_url(sys.argv[1])

    elif len(sys.argv) == 3 and sys.argv[1] == "-v":
        if not sys.argv[2].startswith(("http://", "https://")):
            target_url = "https://" + sys.argv[2]
        else:
            target_url = sys.argv[2]

        open_url_in_vm(target_url)
    
    else:
        print("Usage:")
        print("  urlc <url>")
        print("  urlc -v <url>")
        print("  urlc --close")
        sys.exit(1)