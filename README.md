# ICS-ThreatLens

ICS-ThreatLens is a local-first Python CLI for comparing public ICS advisory data against a private local asset inventory.

The MVP keeps the trust boundary simple:

- Public advisory text may be sent to an approved AI parser.
- Asset inventory, matching results, locations, network zones, and reports stay local.
- Offline mode uses bundled fixtures and performs no network calls.

## Quick Start

```powershell
python -m ics_threatlens analyze --inventory config/sample_inventory.yaml --offline --output output/report.md
```

Validate the sample inventory:

```powershell
python -m ics_threatlens validate-inventory --inventory config/sample_inventory.yaml
```

Run tests:

```powershell
python -m unittest discover tests/
```

## Live Parsing

Live parsing is provider-configured in `config/settings.yaml`. During MVP development, Gemini is approved for public advisory parsing only. Put keys in `.env`; use `.env.example` as the template.

Never send asset inventory, topology, network zones, matched results, or generated reports to an AI API.
