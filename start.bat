@echo off
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 (
  echo Node.js lama helin. Marka hore ka soo deji: https://nodejs.org  ^(version LTS^)
  pause
  exit /b
)
if not exist node_modules (
  echo Installing... fadlan sug
  call npm install
)
start "" http://localhost:3000
echo Server wuu shaqaynayaa. Ha xirin daaqaddan inta aad isticmaalayso nidaamka.
node server.js
pause
