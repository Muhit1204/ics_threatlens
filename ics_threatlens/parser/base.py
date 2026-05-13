"""Parser base interface with shared rate limiting."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod

from ics_threatlens.constants import API_CALL_DELAY_SECONDS, MAX_API_CALLS_PER_SESSION
from ics_threatlens.models import ParsedAdvisory
from ics_threatlens.session import AnalysisSession
from ics_threatlens.utils.error_handler import UserSafeError


class AIParser(ABC):
    """Base class for all live and offline advisory parsers."""

    def __init__(
        self,
        session: AnalysisSession,
        max_calls: int = MAX_API_CALLS_PER_SESSION,
        delay_seconds: float = API_CALL_DELAY_SECONDS,
    ) -> None:
        self.session = session
        self.max_calls = max_calls
        self.delay_seconds = delay_seconds
        self._last_call_at: float | None = None

    def before_live_api_call(self) -> None:
        """Enforce the shared per-session API call cap and delay."""
        if self.session.api_call_count >= self.max_calls:
            raise UserSafeError("API call limit reached. Processing stopped safely.")
        if self._last_call_at is not None:
            elapsed = time.monotonic() - self._last_call_at
            remaining = self.delay_seconds - elapsed
            if remaining > 0:
                time.sleep(remaining)
        self.session.register_api_call()
        self._last_call_at = time.monotonic()

    @abstractmethod
    def parse(self, advisory_text: str, advisory_id: str = "unknown") -> ParsedAdvisory:
        """Parse public advisory text into a shared advisory schema."""
