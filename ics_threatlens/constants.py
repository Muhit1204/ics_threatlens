"""Central constants for ICS-ThreatLens."""

MAX_API_CALLS_PER_SESSION = 50
API_CALL_DELAY_SECONDS = 2
RATE_LIMIT_BACKOFF_SECONDS = 30
MAX_RETRIES_ON_RATE_LIMIT = 1

CRITICALITY_WEIGHTS = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
