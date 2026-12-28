"""Passive telemetry service (F6 / TRD §4).

Records only non-sensitive timing/size metrics (`source`, `op`, `alg`, `suite`,
`duration_ns`, `bytes_in`, `bytes_out`, `env_id`). Never records plaintext, keys,
tokens, emails, or passwords.
"""

from __future__ import annotations

import asyncio
import math
import platform
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.models import TelemetryRecord


@dataclass(frozen=True, slots=True)
class TelemetryEvent:
    source: str  # server | client | bench
    op: str
    alg: str
    suite: str | None
    duration_ns: int
    bytes_in: int = 0
    bytes_out: int = 0


def _pct(sorted_vals: list[int], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil((p / 100.0) * len(sorted_vals)) - 1))
    return round(sorted_vals[idx] / 1_000_000.0, 4)


class TelemetryService:
    """Buffers passive telemetry events and flushes them in batches."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        env_id: str | None = None,
        max_buffer: int = 64,
    ) -> None:
        self._session_factory = session_factory
        self._env_id = (env_id or f"{platform.system()}-{platform.machine()}").strip()[:64]
        self._max_buffer = max_buffer
        self._buffer: list[TelemetryEvent] = []
        self._lock = asyncio.Lock()

    async def record(self, event: TelemetryEvent) -> None:
        should_flush = False
        async with self._lock:
            self._buffer.append(event)
            should_flush = len(self._buffer) >= self._max_buffer
        if should_flush:
            await self.flush()

    async def flush(self) -> int:
        async with self._lock:
            if not self._buffer:
                return 0
            batch = self._buffer
            self._buffer = []

        rows = [
            TelemetryRecord(
                source=e.source,
                op=e.op,
                alg=e.alg,
                suite=e.suite,
                duration_ns=max(0, int(e.duration_ns)),
                bytes_in=max(0, int(e.bytes_in)),
                bytes_out=max(0, int(e.bytes_out)),
                env_id=self._env_id,
            )
            for e in batch
        ]
        async with self._session_factory() as session:
            try:
                session.add_all(rows)
                await session.commit()
            except Exception:
                await session.rollback()
                raise
        return len(rows)

    async def aggregates(
        self,
        session: AsyncSession,
        *,
        since_hours: int = 24,
        max_rows: int = 5000,
    ) -> list[dict[str, Any]]:
        await self.flush()
        cutoff = datetime.now(timezone.utc) - timedelta(hours=max(1, min(720, since_hours)))
        bounded_limit = max(1, min(20000, max_rows))
        result = await session.execute(
            select(TelemetryRecord)
            .where(TelemetryRecord.ts >= cutoff)
            .order_by(TelemetryRecord.ts.desc())
            .limit(bounded_limit)
        )
        records = result.scalars().all()

        grouped: dict[tuple[str, str, str, str | None], list[TelemetryRecord]] = defaultdict(list)
        for r in records:
            grouped[(r.source, r.op, r.alg, r.suite)].append(r)

        out: list[dict[str, Any]] = []
        for (source, op, alg, suite), items in sorted(grouped.items()):
            durs = sorted(i.duration_ns for i in items)
            avg_in = sum(i.bytes_in for i in items) / len(items)
            avg_out = sum(i.bytes_out for i in items) / len(items)
            out.append(
                {
                    "source": source,
                    "op": op,
                    "alg": alg,
                    "suite": suite,
                    "count": len(items),
                    "p50_ms": _pct(durs, 50),
                    "p95_ms": _pct(durs, 95),
                    "p99_ms": _pct(durs, 99),
                    "avg_bytes_in": round(avg_in, 1),
                    "avg_bytes_out": round(avg_out, 1),
                    "env_id": items[-1].env_id,
                }
            )
        return out
