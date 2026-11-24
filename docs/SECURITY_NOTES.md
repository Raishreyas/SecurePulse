# Security Notes

- Browser, repository URL, repository archive, files, and scanner output are untrusted.
- Allow only HTTPS GitHub URLs on approved GitHub hosts.
- Validate redirects and archive contents; prevent zip-slip/path traversal.
- Limit archive bytes, extracted bytes, file count, path depth, scanner runtime, and output size.
- Never execute repository code, build scripts, package hooks, Makefiles, Dockerfiles, or install dependencies from the scanned repo.
- Use temporary generated workspaces and clean them in `finally`.
- Use subprocess argument arrays with `shell=False`, timeout, bounded output, and controlled cwd.
- Redact secret values from logs, API responses, and reports.
- Do not commit `.env`, credentials, databases, snapshots, or scanner outputs.
- Public repo support first. Private access requires a designed secure authorization flow.
- Scanners can have false positives/negatives; SecurePulse is an aid, not a security guarantee.
