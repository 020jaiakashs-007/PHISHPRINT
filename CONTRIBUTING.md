# Contributing

Thank you for helping improve PHISHPRINT. Changes should preserve the existing
frontend/backend API contracts and clearly distinguish observed evidence from
heuristic conclusions.

## Before opening a pull request

1. Keep changes focused and explain the user-visible or technical reason.
2. Do not include `.env` files, secrets, databases, backups, user records, or
   generated build artifacts.
3. Do not change authentication, CSRF, analysis, or scoring behavior without
   tests that cover the intended behavior.
4. Update directly related documentation when behavior or setup changes.
5. Run the relevant checks:

   ```powershell
   python -m compileall -q backend
   python -m pytest
   Set-Location frontend
   npm run test
   npm run build
   ```

6. Describe the checks you ran and any failures in the pull request.

## Pull requests

Use a descriptive title and summarize the change, its impact, and any
limitations. Include screenshots for visual changes where useful. Do not claim
tests, integrations, or security properties that were not verified.

## Security issues

Do not disclose exploitable vulnerabilities in a public issue. Follow the
private reporting guidance in [SECURITY.md](SECURITY.md).
