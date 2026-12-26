# Security Policy

Report vulnerabilities privately through GitHub Security Advisories for this repository.

## Boundaries

- `unphone ui` binds to `127.0.0.1:7777` by default and serves zero external assets.
- `unphone shield` binds to `127.0.0.1:5353` by default and keeps query logs strictly in memory.
- On macOS, `unphone` reads only socket metadata (`lsof`/`ps`) and `~/Library/LaunchAgents` + `/Library/LaunchAgents`. It does not read user document directories.
- `unphone rules --apply-hosts` creates a `.unphone.bak` backup and wraps changes in `# BEGIN UNPHONE` / `# END UNPHONE` markers so edits are cleanly reversible.
