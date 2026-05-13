# Trust Model

ICS-ThreatLens separates public advisory parsing from private asset analysis.

## May Leave The Machine

- Public CISA ICS advisory text.
- Public threat intelligence text.
- Parser prompts that contain no asset inventory data.

## Must Stay Local

- Asset inventory, including locations, firmware, network zones, and criticality.
- Advisory-to-asset matching results.
- Generated reports.
- API keys and environment values.

## Audit Logging

Live AI API calls are recorded in `cache/api_audit.log` with metadata only: timestamp, advisory ID, request payload SHA-256 hash, HTTP status, and token count when available. Raw request payloads and response bodies are not stored.

## Offline Mode

Offline mode uses bundled structured fixtures and performs no network calls. The first milestone command is:

```powershell
python -m ics_threatlens analyze --inventory config/sample_inventory.yaml --offline --output output/report.md
```
