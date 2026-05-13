# Dependency Verification

Verified on 2026-05-13 against PyPI project pages. No packages were installed during this session.

| Package | Version | Purpose | PyPI status |
|---|---:|---|---|
| click | 8.3.3 | CLI framework | PyPI verified owner Pallets Projects; BSD-3-Clause; production/stable |
| PyYAML | 6.0.3 | YAML inventory parsing | PyPI verified maintainers; MIT; production/stable |
| httpx | 0.28.1 | Live HTTP API calls | PyPI verified maintainers; BSD-3-Clause |
| python-dotenv | 1.2.2 | `.env` loading | PyPI verified maintainers; BSD-3-Clause; production/stable |
| feedparser | 6.0.12 | Optional CISA RSS parsing | PyPI verified maintainer; BSD-2-Clause; production/stable |
| semver | 3.0.4 | Future semantic version comparison | PyPI verified maintainers; BSD; production/stable |

The MVP code currently imports `click` and `PyYAML` at runtime. `httpx` and `feedparser` are imported lazily only when live parsing or CISA fetching is used.
