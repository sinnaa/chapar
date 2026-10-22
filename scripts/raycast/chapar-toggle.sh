#!/bin/bash

# Required parameters:
# @raycast.schemaVersion 1
# @raycast.title Toggle Chapar
# @raycast.mode silent
# @raycast.packageName Network

# Documentation:
# @raycast.description Toggle domestic split tunneling outside VPN

BIN="$(command -v chapar 2>/dev/null || echo "$HOME/.local/bin/chapar")"

if [ ! -f "$BIN" ] && ! command -v "$BIN" >/dev/null 2>&1; then
    echo "Error: chapar not found in PATH or ~/.local/bin."
    exit 1
fi

if sudo -n true 2>/dev/null; then
    OUTPUT=$(sudo "$BIN" toggle 2>&1)
    EXIT_CODE=$?
else
    OUTPUT=$(osascript -e "do shell script \"$BIN toggle\" with administrator privileges" 2>&1)
    EXIT_CODE=$?
fi

if [ $EXIT_CODE -ne 0 ]; then
    echo "Failed: $OUTPUT"
    exit 1
fi

STATUS_JSON=$("$BIN" status --json 2>/dev/null)
IS_ACTIVE=$(echo "$STATUS_JSON" | grep '"active":' | awk '{print $2}' | tr -d ',')

if [ "$IS_ACTIVE" = "true" ]; then
    ROUTES=$(echo "$STATUS_JSON" | grep '"route_count":' | awk '{print $2}' | tr -d ',')
    echo "Chapar Active: $ROUTES routes via direct gateway"
else
    echo "Chapar Inactive: All traffic routed through VPN"
fi
