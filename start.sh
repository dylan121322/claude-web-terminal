#!/bin/bash
# Start Claude Web Terminal on Mac
export CLAUDE_WEB_EMERGENCY="${CLAUDE_WEB_EMERGENCY:-CHANGE_ME_EMERGENCY}"
cd "$(dirname "$0")"
node server.js > server.log 2>&1 &
echo "Server PID: $!"
