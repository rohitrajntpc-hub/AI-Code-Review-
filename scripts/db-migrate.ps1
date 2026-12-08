#Requires -Version 5.1
[CmdletBinding()]
param([switch]$Local)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if ($Local) {
    Push-Location -LiteralPath (Join-Path $root 'backend')
    try {
        & '.\.venv\Scripts\python.exe' -m alembic upgrade head
        if ($LASTEXITCODE) { throw 'Local migration failed.' }
    } finally { Pop-Location }
} else {
    Push-Location -LiteralPath $root
    try {
        docker compose exec -T backend alembic upgrade head
        if ($LASTEXITCODE) { throw 'Container migration failed.' }
    } finally { Pop-Location }
}
