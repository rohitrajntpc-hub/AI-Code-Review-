#Requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath (Join-Path $root 'backend')
try {
    $python = '.\.venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $python)) { throw 'Create backend/.venv and install requirements-dev.txt first.' }
    & $python -m ruff check .
    if ($LASTEXITCODE) { throw 'Backend lint failed.' }
    & $python -m pytest --cov=app --cov-report=term-missing
    if ($LASTEXITCODE) { throw 'Backend tests failed.' }
} finally { Pop-Location }

Push-Location -LiteralPath (Join-Path $root 'frontend')
try {
    npm.cmd run test -- --coverage
    if ($LASTEXITCODE) { throw 'Frontend tests failed.' }
    npm.cmd run build
    if ($LASTEXITCODE) { throw 'Frontend build failed.' }
} finally { Pop-Location }
