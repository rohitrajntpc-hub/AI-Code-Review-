# Contributing

Follow the setup in [README.md](README.md). Run `.\scripts\run-tests.ps1` before
submitting changes. Use the repository EditorConfig settings and keep LF
line endings. Add regression tests for changes to uploads, authorization,
state transitions, provider validation, and reports. Put small, artificial
source fixtures in `samples` and keep them free of real secrets and client code.

## Create and push a private GitHub repository

Install GitHub CLI if necessary, then sign in and review the files before
publishing. The bootstrap already initializes the repository.

```powershell
Set-Location -LiteralPath 'D:\ai-code-reviewer'
winget install --id GitHub.cli --exact
gh auth login
git status --short
git check-ignore .env
git add --all
git diff --cached --stat
git commit -m 'Build AI Code Reviewer v1'
git branch -M main
gh repo create ai-code-reviewer --private --source=. --remote=origin --push
gh run watch --exit-status
```

Open a new PowerShell session after installing `gh` if the command is not yet
on PATH. If a repository named `ai-code-reviewer` already exists, choose a
different name or use the existing authorized remote.
