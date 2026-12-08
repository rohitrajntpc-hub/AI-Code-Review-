#Requires -Version 5.1
[CmdletBinding()]
param([switch]$PrepareOnly, [switch]$NoBrowser)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$envPath = Join-Path $root '.env'

function New-Secret {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) }
    finally { $rng.Dispose() }
    return [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
}

if (-not (Test-Path -LiteralPath $envPath)) {
    $template = [IO.File]::ReadAllText((Join-Path $root '.env.example'))
    $template = $template -replace '(?m)^POSTGRES_PASSWORD=$', ('POSTGRES_PASSWORD=' + (New-Secret))
    $template = $template -replace '(?m)^JWT_SECRET_KEY=$', ('JWT_SECRET_KEY=' + (New-Secret))
    $stream = [IO.File]::Open($envPath, [IO.FileMode]::CreateNew)
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($template)
        $stream.Write($bytes, 0, $bytes.Length)
    } finally { $stream.Dispose() }
    Write-Host 'Created ignored .env with random local secrets.'
}

if ($PrepareOnly) { return }
if (-not (Get-Command docker -CommandType Application -ErrorAction SilentlyContinue)) {
    throw 'Install and start Docker Desktop with the WSL 2 backend, then rerun this script.'
}

Push-Location -LiteralPath $root
try {
    docker compose up --build --detach --wait --wait-timeout 180
    if ($LASTEXITCODE) { throw 'Compose startup failed. Run docker compose ps and docker compose logs.' }
    $mapping = docker compose port frontend 8080
    if ($LASTEXITCODE -or $mapping -notmatch ':(\d+)$') { throw 'Could not resolve the frontend port.' }
    $url = 'http://localhost:' + $Matches[1]
    Write-Host "AI Code Reviewer is ready at $url"
    if (-not $NoBrowser) { Start-Process $url }
} finally { Pop-Location }
