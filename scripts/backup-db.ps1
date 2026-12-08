#Requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$backupDir = Join-Path $root 'backups'
$null = New-Item -ItemType Directory -Path $backupDir -Force
$id = [guid]::NewGuid().ToString('N')
$remote = "/tmp/reviewer-$id.dump"
$destination = Join-Path $backupDir ("reviewer-{0:yyyyMMdd-HHmmss}-$id.dump" -f [datetime]::UtcNow)
$partial = "$destination.partial"

Push-Location -LiteralPath $root
try {
    docker compose exec -T db sh -c 'umask 077; pg_dump -Fc -U "$POSTGRES_USER" -d "$POSTGRES_DB" -f "$1" && pg_restore -l "$1" > /dev/null' sh $remote
    if ($LASTEXITCODE) { throw 'PostgreSQL could not create or validate the backup.' }
    docker compose cp "db:$remote" $partial
    if ($LASTEXITCODE) { throw 'Docker could not copy the backup.' }
    Move-Item -LiteralPath $partial -Destination $destination
    Write-Host "Saved backup $destination"
} finally {
    docker compose exec -T db rm -f -- $remote
    if (Test-Path -LiteralPath $partial) { Remove-Item -LiteralPath $partial }
    Pop-Location
}
