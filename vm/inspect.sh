#!/bin/bash

echo
echo "================================"
echo "===== URLC INSPECTION REPORT ==="
echo "================================"

echo
echo "================ New Files ================"

find /home/$USER -type f 2>/dev/null | sort > /tmp/urlc_files_after.txt

comm -13 \
    ~/urlc/baseline/files.txt \
    /tmp/urlc_files_after.txt \
| grep -vE '/\.cache/mozilla/firefox/[^/]+/cache2/' \
| grep -vE '/\.mozilla/firefox/[^/]+/cache2/' \
| grep -vE '/\.mozilla/firefox/[^/]+/shader-cache/'

echo
echo "================ Suspicious cache files ================"

comm -13 \
    ~/urlc/baseline/files.txt \
    /tmp/urlc_files_after.txt \
| grep -E '/(\.cache|\.mozilla)/' \
| grep -Ei '\.(exe|dll|sh|py|js|jar|zip|rar|7z|dmg|pkg|deb|AppImage|desktop)$'

echo
echo "================ Downloads ================"

find ~/Downloads -type f 2>/dev/null | sort > /tmp/urlc_downloads_after.txt

comm -13 \
    ~/urlc/baseline/downloads.txt \
    /tmp/urlc_downloads_after.txt

echo
echo "================ New Network Connections ================"

ss -tunap | sort > /tmp/urlc_network_after.txt

comm -13 \
    ~/urlc/baseline/network.txt \
    /tmp/urlc_network_after.txt

echo
echo "================ New Firefox Files ================"

find ~/.mozilla/firefox -type f 2>/dev/null | sort > /tmp/urlc_firefox_after.txt

comm -13 \
    ~/urlc/baseline/firefox_files.txt \
    /tmp/urlc_firefox_after.txt \
| grep -vE '/cache2/' \
| grep -vE '/shader-cache/'

echo
echo "Inspection complete."