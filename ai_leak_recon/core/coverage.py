from __future__ import annotations
import json
from pathlib import Path
from datetime import datetime
from .models import Coverage, ChannelCoverage, ChannelStatus


class CoverageTracker:
    def __init__(self, run_id: str):
        self.run_id = run_id
        self.channels: dict[str, ChannelCoverage] = {}
        self.generations = 0
        self.saturated = False

    def register_channel(self, channel_id: str) -> None:
        if channel_id not in self.channels:
            self.channels[channel_id] = ChannelCoverage(id=channel_id)

    def add_hits(self, channel_id: str, count: int) -> None:
        self.register_channel(channel_id)
        self.channels[channel_id].unique_hits += count
        self.channels[channel_id].queries += 1

    def mark_truncated(self, channel_id: str, reason: str) -> None:
        self.register_channel(channel_id)
        self.channels[channel_id].truncated = True
        self.channels[channel_id].status = ChannelStatus.TRUNCATED
        self.channels[channel_id].reason = reason

    def mark_quota_exhausted(self, channel_id: str, reason: str = "") -> None:
        self.register_channel(channel_id)
        self.channels[channel_id].status = ChannelStatus.QUOTA_EXHAUSTED
        self.channels[channel_id].truncated = True
        self.channels[channel_id].reason = reason or "quota exhausted"

    def mark_skipped(self, channel_id: str, reason: str) -> None:
        self.register_channel(channel_id)
        self.channels[channel_id].status = ChannelStatus.SKIPPED
        self.channels[channel_id].reason = reason

    def mark_error(self, channel_id: str, reason: str) -> None:
        self.register_channel(channel_id)
        self.channels[channel_id].status = ChannelStatus.ERROR
        self.channels[channel_id].truncated = True
        self.channels[channel_id].reason = reason

    def to_model(self) -> Coverage:
        channels = list(self.channels.values())
        truncated = [c for c in channels if c.truncated]
        coverage = Coverage(
            run_id=self.run_id,
            generations=self.generations,
            saturated=self.saturated,
            channels=channels,
            truncated_channels=len(truncated),
            estimated_coverage="complete" if not truncated else "partial",
        )
        return coverage

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        model = self.to_model()
        path.write_text(
            json.dumps(model.model_dump(mode="json"), indent=2, default=str),
            encoding="utf-8",
        )

    def banner(self) -> str:
        model = self.to_model()
        if not model.has_truncation():
            return ""
        truncated = [c for c in model.channels if c.truncated]
        lines = [
            f"WARNING: COVERAGE INCOMPLETE: {len(truncated)}/{len(model.channels)} channels truncated/limited.",
        ]
        for c in truncated:
            lines.append(f"   - {c.id}: {c.status.value} -- {c.reason or ''}")
        return "\n".join(lines)
