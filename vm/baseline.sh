#!/bin/bash

mkdir -p ~/urlc/baseline

echo "[+] Saving file list..."
find /home/$USER -type f 2>/dev/null | sort \
    > ~/urlc/baseline/files.txt

echo "[+] Saving downloads..."
find ~/Downloads -type f 2>/dev/null | sort \
    > ~/urlc/baseline/downloads.txt

echo "[+] Saving running processes..."
ps aux | sort \
    > ~/urlc/baseline/processes.txt

echo "[+] Saving network connections..."
ss -tunap | sort \
    > ~/urlc/baseline/network.txt

echo "[+] Saving Firefox profile files..."
find ~/.mozilla/firefox -type f 2>/dev/null | sort \
    > ~/urlc/baseline/firefox_files.txt

echo "[+] Baseline complete."