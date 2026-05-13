# Architecture

The MVP is a pure-Python CLI package under `ics_threatlens/`.

- `parser/`: model-agnostic parser interfaces, sanitizer, and provider implementations.
- `matching/`: local inventory loading, deterministic matching, and scoring.
- `reporting/`: local Markdown rendering.
- `utils/`: audit logging and generic error handling.

Public advisory text can be parsed by an approved AI provider. Asset inventory and reports remain local.
