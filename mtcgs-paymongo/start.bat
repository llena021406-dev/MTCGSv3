@echo off
rem Starts the MTCGS portal server and opens the portal. Close this window to stop the server.
cd /d "%~dp0"
start "" http://localhost:8787
node server\server.js
pause
