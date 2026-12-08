#Requires -Version 5.1

[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string]$ProjectRoot = 'D:\ai-code-reviewer'
)

$ErrorActionPreference = 'Stop'

function New-ScaffoldFile {
    param(
        [Parameter(Mandatory)]
        [string]$Path,

        [AllowEmptyString()]
        [string]$Content = ''
    )

    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        return
    }

    $encoding = [System.Text.UTF8Encoding]::new($false)
    $normalized = $Content.Replace("`r`n", "`n").Replace("`r", "`n")
    if ($normalized.Length -gt 0 -and -not $normalized.EndsWith("`n")) {
        $normalized += "`n"
    }

    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::CreateNew)
    try {
        $bytes = $encoding.GetBytes($normalized)
        $stream.Write($bytes, 0, $bytes.Length)
    }
    finally {
        $stream.Dispose()
    }
    Write-Host "NEW $Path"
}

$git = Get-Command -Name git -CommandType Application -ErrorAction SilentlyContinue |
    Select-Object -First 1
if (-not $git) {
    throw 'Git is required. Install Git for Windows and reopen PowerShell.'
}

$root = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ProjectRoot)
$null = New-Item -ItemType Directory -Path $root -Force

# Create the bootstrap itself before scaffolding any other project files.
$scriptDirectory = Join-Path $root 'scripts'
$null = New-Item -ItemType Directory -Path $scriptDirectory -Force
New-ScaffoldFile -Path (Join-Path $scriptDirectory 'setup-structure.ps1') `
    -Content ([System.IO.File]::ReadAllText($PSCommandPath))

$folders = @(
    '.github/workflows'
    'backend/alembic/versions'
    'backend/analyzer-config'
    'backend/app/analyzers'
    'backend/app/api'
    'backend/app/core'
    'backend/app/llm'
    'backend/app/models'
    'backend/app/reports'
    'backend/app/schemas'
    'backend/app/services'
    'backend/app/tests'
    'docker/db/init'
    'docker/nginx'
    'docs'
    'frontend/src/api'
    'frontend/src/components'
    'frontend/src/hooks'
    'frontend/src/lib'
    'frontend/src/pages'
    'frontend/src/tests'
    'frontend/src/types'
    'samples/cpp'
    'samples/fixtures'
    'samples/java'
    'samples/javascript'
    'samples/python'
)

foreach ($folder in $folders) {
    $path = Join-Path $root $folder
    $null = New-Item -ItemType Directory -Path $path -Force
    if (-not (Get-ChildItem -LiteralPath $path -Force | Select-Object -First 1)) {
        New-ScaffoldFile -Path (Join-Path $path '.gitkeep')
    }
}

$rootFiles = [ordered]@{
    '.gitignore' = @'
# Local settings and secrets
.env
.env.*
!.env.example

# Python
__pycache__/
*.py[cod]
.venv/
.pytest_cache/
.ruff_cache/
.mypy_cache/
.coverage
.coverage.*
htmlcov/
/backend/reviewer-local.db*

# Node and generated frontend output
node_modules/
dist/
coverage/
*.tsbuildinfo

# Local outputs and editor settings
backups/
*.log
.vscode/
.idea/
Thumbs.db
.DS_Store
'@
    '.gitattributes' = @'
* text=auto eol=lf
*.sh text eol=lf
*.ps1 text eol=lf
Dockerfile text eol=lf
*.yml text eol=lf
*.yaml text eol=lf
'@
    '.editorconfig' = @'
root = true

[*]
charset = utf-8
end_of_line = lf
insert_final_newline = true
trim_trailing_whitespace = true
indent_style = space
indent_size = 4

[*.{js,jsx,ts,tsx,json,yml,yaml,css,html}]
indent_size = 2

[*.md]
trim_trailing_whitespace = false
'@
    '.env.example' = @'
# Starter environment template. Supply secrets in an ignored local .env
# when the database, authentication, and AI phases are available.
POSTGRES_DB=code_reviewer
POSTGRES_USER=code_reviewer
POSTGRES_PASSWORD=
JWT_SECRET_KEY=
LLM_PROVIDER=
OPENAI_API_KEY=
GEMINI_API_KEY=
'@
    'README.md' = @'
# AI Code Reviewer & Bug-Fixing Assistant

## Phase 0

This Git workspace is prepared for a FastAPI backend, React frontend, PostgreSQL,
and Docker Compose. This phase provides the scaffold only. The subsequent phases
deliver the architecture, application, tests, deployment, and final documentation.

## Windows prerequisites

| Prerequisite | PowerShell check | Needed for |
| --- | --- | --- |
| Git for Windows | `git --version` | Phase 0 and version control |
| Python 3.11 or later | `python --version` or `py -3.11 --version` | Local backend development |
| Node.js 20 or later and npm | `node --version` and `npm.cmd --version` | Local frontend development |
| Docker Desktop with WSL 2 | `wsl --status`, `wsl --list --verbose`, `docker version`, and `docker compose version` | Primary run method once Docker Compose is implemented |
| Visual Studio Code (optional) | `code --version` | Editing |

## Bootstrap from any folder

```powershell
& 'D:\ai-code-reviewer\scripts\setup-structure.ps1'
```

If local script execution is blocked, use
`Set-ExecutionPolicy -Scope Process Bypass` in the current PowerShell session.
For later local backend phases, activate a created virtual environment with
`.\.venv\Scripts\Activate.ps1`.

## Verify the scaffold

```powershell
Set-Location -LiteralPath 'D:\ai-code-reviewer'
.\scripts\setup-structure.ps1
git rev-parse --show-toplevel
git check-attr text eol -- backend/Dockerfile docker/entrypoint.sh
git check-ignore .env
git status --short --untracked-files=all
tree /F /A
```

The second bootstrap should report no new files. Git should report
`D:/ai-code-reviewer` as the root, set `eol` to `lf` for both probes,
and report `.env` as ignored. Untracked scaffold files are expected before
the first commit.

## Known gaps

- The application, database schema, analyzers, AI providers, frontend, tests,
  Compose stack, and CI are scheduled for later phases.
- The project license is pending selection.
'@
    'LICENSE' = @'
License pending selection. No license is granted by this file.
'@
}

foreach ($file in $rootFiles.GetEnumerator()) {
    New-ScaffoldFile -Path (Join-Path $root $file.Key) -Content $file.Value
}

if (-not (Test-Path -LiteralPath (Join-Path $root '.git'))) {
    & $git.Source -C $root init
    if ($LASTEXITCODE -ne 0) {
        throw "Git initialization failed with exit code $LASTEXITCODE."
    }
}

$repositoryRoot = & $git.Source -C $root rev-parse --show-toplevel
if ($LASTEXITCODE -ne 0) {
    throw 'Git could not verify the project repository.'
}
if ([System.IO.Path]::GetFullPath($repositoryRoot).TrimEnd('\', '/') -ne $root.TrimEnd('\', '/')) {
    throw "Expected a Git repository at $root, but Git reported $repositoryRoot."
}

Write-Host "Phase 0 workspace ready at $root"
