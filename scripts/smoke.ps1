#Requires -Version 5.1
[CmdletBinding()]
param([string]$BaseUrl = 'http://localhost:8080', [switch]$ExpectAnalyzers)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$api = $BaseUrl.TrimEnd('/') + '/api'
$headers = @{ 'X-Review-Client' = '1' }
$readiness = Invoke-RestMethod -Uri "$BaseUrl/ready" -TimeoutSec 10
if ($readiness.status -ne 'ready') { throw 'Readiness response was unexpected.' }
$credentials = @{
    email = ('smoke-' + [guid]::NewGuid().ToString('N') + '@example.com')
    password = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
} | ConvertTo-Json
$session = Invoke-RestMethod -Uri "$api/auth/register" -Method Post -Headers $headers -Body $credentials -ContentType 'application/json'
$headers.Authorization = 'Bearer ' + $session.access_token
$samples = @{
    c = 'c/review.c'
    python = 'python/review.py'
    javascript = 'javascript/review.js'
    cpp = 'cpp/review.cpp'
    java = 'java/Review.java'
}

foreach ($language in ($samples.Keys | Sort-Object)) {
    $source = [IO.File]::ReadAllText((Join-Path $root ('samples/' + $samples[$language])))
    $body = @{ language = $language; title = "Smoke $language"; code = $source } | ConvertTo-Json
    $review = Invoke-RestMethod -Uri "$api/reviews" -Method Post -Headers $headers -Body $body -ContentType 'application/json'
    $url = "$api/reviews/$($review.id)"
    try {
        $deadline = [datetime]::UtcNow.AddMinutes(3)
        do {
            Start-Sleep -Milliseconds 350
            $status = Invoke-RestMethod -Uri "$url/status" -Headers $headers -TimeoutSec 10
        } while ($status.status -in 'queued', 'running' -and [datetime]::UtcNow -lt $deadline)
        if ($status.status -ne 'completed') { throw "$language review did not complete." }
        if ($status.PSObject.Properties['code']) { throw 'The status endpoint returned source code.' }
        $detail = Invoke-RestMethod -Uri $url -Headers $headers -TimeoutSec 10
        if ($ExpectAnalyzers -and ($detail.result.analyzers.status -ne 'completed' -or -not $detail.result.findings -or
            $detail.result.analysis_language -ne $language)) {
            throw "$language expected completed analyzers and a finding: $($detail.result.analyzers | ConvertTo-Json -Compress)"
        }
        $report = Invoke-RestMethod -Uri "$url/reports/json" -Headers $headers -TimeoutSec 10
        if ($report.id -ne $review.id) { throw "$language report did not match the review." }
        Write-Host "Verified $language review and JSON report."
    } finally {
        $null = Invoke-RestMethod -Uri $url -Method Delete -Headers $headers -TimeoutSec 10
    }
}
