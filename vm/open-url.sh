#!/bin/bash

URL="$1"

if [ -z "$URL" ]; then
    echo "Usage: open-url.sh <url>"
    exit 1
fi

XDG_RUNTIME_DIR=/run/user/1000 \
WAYLAND_DISPLAY=wayland-0 \
firefox --new-tab "$URL" >/tmp/urlc-open.log 2>&1 &