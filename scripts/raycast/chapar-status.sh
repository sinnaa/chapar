#!/bin/bash

# Required parameters:
# @raycast.schemaVersion 1
# @raycast.title Chapar Status
# @raycast.mode inline
# @raycast.refreshTime 10s
# @raycast.packageName Network

# Documentation:
# @raycast.description View domestic split tunneling status

BIN="$(command -v chapar 2>/dev/null || echo "$HOME/.local/bin/chapar")"

if [ ! -f "$BIN" ] && ! command -v "$BIN" >/dev/null 2>&1; then
    echo "Not Installed"
    exit 0
fi

STATUS_JSON=$("$BIN" status --json 2>/dev/null)
if [ $? -ne 0 ] || [ -z "$STATUS_JSON" ]; then
    echo "Status Error"
    exit 0
fi

IS_ACTIVE=$(echo "$STATUS_JSON" | grep '"active":' | awk '{print $2}' | tr -d ',')
ROUTES=$(echo "$STATUS_JSON" | grep '"route_count":' | awk '{print $2}' | tr -d ',')
INTERFACE=$(echo "$STATUS_JSON" | grep '"interface":' | awk '{print $2}' | tr -d '",')
VPN_RUNNING=$(echo "$STATUS_JSON" | grep '"vpn_running":' | awk '{print $2}' | tr -d ',')

if [ "$IS_ACTIVE" = "true" ]; then
    echo "Active: $ROUTES routes via $INTERFACE"
else
    if [ "$VPN_RUNNING" = "true" ]; then
        echo "Inactive: VPN only"
    else
        echo "Inactive: VPN disconnected"
    fi
fi
