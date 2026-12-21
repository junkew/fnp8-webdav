---
name: safe-git-push
description: >-
  Pre-commit and pre-push verification checklist for the public fnp8-webdav
  GitHub repository. Activate before committing or pushing changes to git.
---

# Safe Git Commit & Push Checklist

This repository is public on GitHub. Always run all checks below before `git commit` / `git push`.

## 1. Full Build, Checkstyle & Tests
```powershell
.\mvnw.cmd install
```
- Confirm `BUILD SUCCESS` across all modules, `0 Checkstyle violations`, and `0` test failures.

## 2. Public-Repo Secret & Privacy Scan
- Check `git status --short` and `git diff --cached --name-only`:
  - Ensure NONE of these are staged: `.env`, `.env.*`, `filenet.properties`, `local-repo/`, `sandbox-data/`, `sandbox-state/`, `*.p12`, `*.pem`, `*.key`, `*.jks`.
- Scan tracked/staged changes for accidental leaks:
  - Personal Windows home paths (`C:\Users\...`)
  - Private lab domains/IPs (`.local` lab hostnames, `192.168.` private IPs)
  - Hardcoded passwords, Bearer tokens, or client secrets

## 3. Eclipse Mylyn Markdown Safety Check
- Verify no staged or modified `.md` file contains Markdown pipe tables (`| --- |`), as Eclipse Mylyn WikiText `TableBlock` crashes on them. Replace any tables with bullet lists.

## 4. Commit & Push
- Use a clear, concise commit message summarizing the verified changes and push to `origin main`.
