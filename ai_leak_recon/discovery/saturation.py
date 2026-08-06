from __future__ import annotations
from ..core.models import Seed

class SaturationController:
    """
    Tracks per-generation hit counts. Stops when new_unique / total < threshold
    for 2 consecutive generations.
    """
    def __init__(self, threshold: float = 0.02, patience: int = 2):
        self.threshold = threshold
        self.patience = patience
        self._total_seen: set[str] = set()
        self._gen_new: list[int] = []
        self._consecutive_dry: int = 0

    def record_generation(self, new_url_norms: list[str]) -> None:
        before = len(self._total_seen)
        self._total_seen.update(new_url_norms)
        after = len(self._total_seen)
        new_count = after - before
        self._gen_new.append(new_count)

        if before == 0:
            self._consecutive_dry = 0
            return

        ratio = new_count / max(before, 1)
        if ratio < self.threshold:
            self._consecutive_dry += 1
        else:
            self._consecutive_dry = 0

    def is_saturated(self) -> bool:
        return self._consecutive_dry >= self.patience

    @property
    def total_seen(self) -> int:
        return len(self._total_seen)

    @property
    def generations_run(self) -> int:
        return len(self._gen_new)
