#!/bin/bash

# Required parameters:
# @raycast.schemaVersion 1
# @raycast.title Chapar Control
# @raycast.mode compact
# @raycast.packageName Network

# Optional parameters:
# @raycast.argument1 { "type": "dropdown", "placeholder": "Action", "data": [{"title": "Toggle", "value": "toggle"}, {"title": "Status", "value": "status"}, {"title": "Start", "value": "start"}, {"title": "Stop", "value": "stop"}, {"title": "Update Rules", "value": "update"}] }

# Documentation:
# @raycast.description Manage domestic split tunneling outside VPN

BIN="$(command -v chapar 2>/dev/null || echo "$HOME/.local/bin/chapar")"
ACTION="${1:-status}"

if [ ! -f "$BIN" ] && ! command -v "$BIN" >/dev/null 2>&1; then
    echo "Error: chapar not found in PATH or ~/.local/bin."
    exit 1
fi

case "$ACTION" in
    status)
        "$BIN" status
        ;;
    start|stop|toggle|update)
        if sudo -n true 2>/dev/null; then
            sudo "$BIN" "$ACTION"
        else
            osascript -e "do shell script \"$BIN $ACTION\" with administrator privileges"
        fi
        ;;
    *)
        echo "Unknown action: $ACTION"
        exit 1
        ;;
esac
