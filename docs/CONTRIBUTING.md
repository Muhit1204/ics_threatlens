# Contributing

Follow `ICS-ThreatLens-GUARDRAILS.md` before making changes.

- Do not commit secrets or runtime outputs.
- Keep tests offline and runnable with `python -m unittest discover tests/`.
- Use `yaml.safe_load()` for YAML.
- Do not add dependencies without the dependency verification pass.
