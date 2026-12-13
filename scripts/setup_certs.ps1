# Create the local HTTPS certificate with mkcert (Windows PowerShell).
# Owner: Nada (HTTPS setup).
#
#   powershell -ExecutionPolicy Bypass -File scripts\setup_certs.ps1
#
# 1. `mkcert -install` creates a local certificate authority (CA) and adds it to this
#    machine's trust store, so browsers accept the certificate without warnings.
#    Windows asks once for confirmation. The CA's private key never leaves this machine.
# 2. Issues certs/cert.pem + certs/key.pem for localhost, 127.0.0.1 and ::1.
#    Both the FastAPI backend (app/config.py) and the Vite dev server (vite.config.js)
#    pick them up automatically and switch to HTTPS / WSS.
#
# The files are gitignored: every machine creates its own. Never commit or share key.pem.

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$certs = Join-Path $repo 'certs'

if (-not (Get-Command mkcert -ErrorAction SilentlyContinue)) {
    Write-Host 'mkcert is not installed. Install it, open a NEW terminal, then run this script again:' -ForegroundColor Yellow
    Write-Host '    winget install FiloSottile.mkcert      (or: choco install mkcert / scoop install mkcert)'
    exit 1
}

New-Item -ItemType Directory -Force $certs | Out-Null

mkcert -install
mkcert -cert-file (Join-Path $certs 'cert.pem') -key-file (Join-Path $certs 'key.pem') localhost 127.0.0.1 ::1
if ($LASTEXITCODE -ne 0) { throw 'mkcert failed.' }

Write-Host ''
Write-Host 'Done. certs/cert.pem and certs/key.pem are ready.' -ForegroundColor Green
Write-Host 'Start the backend (cd backend; python -m app.main): it now serves https://localhost:8000'
Write-Host 'Start the frontend (cd frontend; npm run dev): it now serves https://localhost:5173'
