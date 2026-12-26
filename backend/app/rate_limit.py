"""Sliding-window rate limiting middleware for sensitive endpoints (Gate 1 #6)."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import Any

from fastapi import Request, Response

from app.errors import problem_response


class SlidingWindowRateLimiter:
    """In-memory per-IP + route-group sliding-window rate limiter."""

    def __init__(self, *, limits: dict[str, tuple[int, int]] | None = None) -> None:
        # group -> (max_requests, window_seconds)
        self._limits = limits or {
            "auth": (30, 60),
            "scans": (20, 60),
            "benchmarks": (10, 60),
        }
        self._hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def _classify(self, path: str, method: str) -> str | None:
        if method == "POST" and path.startswith("/api/v1/auth/"):
            return "auth"
        if method == "POST" and path.startswith("/api/v1/scans"):
            return "scans"
        if method == "POST" and path == "/api/v1/benchmarks":
            return "benchmarks"
        return None

    def check(self, *, client_ip: str, path: str, method: str) -> tuple[bool, int]:
        group = self._classify(path, method)
        if group is None:
            return True, 0
        max_reqs, window_s = self._limits[group]
        now = time.monotonic()
        bucket = self._hits[(client_ip, group)]
        while bucket and (now - bucket[0]) >= window_s:
            bucket.popleft()
        if len(bucket) >= max_reqs:
            retry_after = max(1, int(window_s - (now - bucket[0])))
            return False, retry_after
        bucket.append(now)
        return True, 0


def install_rate_limiter(app: Any, limiter: SlidingWindowRateLimiter) -> None:
    @app.middleware("http")
    async def rate_limit_middleware(request: Request, call_next: Any) -> Response:
        client_ip = request.client.host if request.client else "unknown"
        allowed, retry_after = limiter.check(
            client_ip=client_ip,
            path=request.url.path,
            method=request.method,
        )
        if not allowed:
            resp = problem_response(
                status=429,
                title="Too many requests",
                detail=f"Rate limit exceeded. Retry after {retry_after}s.",
                instance=str(request.url.path),
            )
            resp.headers["Retry-After"] = str(retry_after)
            return resp
        return await call_next(request)
