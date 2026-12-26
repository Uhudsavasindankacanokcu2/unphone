# Security Policy

## Reporting a vulnerability

Report DNS parser panics, SSRF/allowlist bypasses, hosts/rules injection bugs, or local UI issues privately through GitHub Security Advisories:

<https://github.com/Uhudsavasindankacanokcu2/unphone/security/advisories/new>

## Response & boundaries

I aim to acknowledge private reports within 72 hours. `unphone` runs locally with zero external Go dependencies, serves its dashboard on loopback (`127.0.0.1`) by default, and saves `.unphone.bak` backups before modifying a hosts file.
