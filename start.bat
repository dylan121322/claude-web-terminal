@echo off
cd /d "%~dp0"
set CLAUDE_WEB_EMERGENCY=CHANGE_ME_EMERGENCY
node server.js > server.log 2>&1
