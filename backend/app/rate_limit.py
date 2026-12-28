"""Redis-backed sliding-window rate limiting & login backoff (Gate 1 #6, INFRA-02)."""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import time
from collections import defaultdict, deque
from typing import Any

from fastapi import Request, Response

from app.errors import problem_response

logger = logging.getLogger("pqc.rate_limit")

DEFAULT_LIMITS: dict[str, tuple[int, int]] = {
    "auth": (30, 60),
    "scans": (20, 60),
    "benchmarks": (10, 60),
    "telemetry": (60, 60),
    "vault_upload": (120, 60),
}

# Per-account login failure backoff: free attempts before exponential delay kicks in.
LOGIN_FREE_ATTEMPTS = 5
LOGIN_BACKOFF_BASE_SECONDS = 2
LOGIN_BACKOFF_MAX_SECONDS = 300
LOGIN_FAILURE_TTL_SECONDS = 900


def _hash_account(email: str) -> str:
    return hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()[:32]


_PRIVATE_PROXY_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
)


def _is_trusted_proxy(host: str, trusted_proxies: set[str]) -> bool:
    if host in trusted_proxies:
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(ip in net for net in _PRIVATE_PROXY_NETS if ip.version == net.version)


def resolve_client_ip(request: Request, trusted_proxies: set[str] | None = None) -> str:
    """Resolve client IP safely, honoring forwarded headers only from trusted proxies."""
    peer = request.client.host if request.client else "unknown"
    proxies = trusted_proxies or set()
    if peer != "unknown" and _is_trusted_proxy(peer, proxies):
        xff = request.headers.get("x-forwarded-for")
        if xff:
            # First untrusted hop is the leftmost entry provided by Caddy.
            candidate = xff.split(",")[0].strip()
            try:
                ipaddress.ip_address(candidate)
                return candidate
            except ValueError:
                pass
        real_ip = request.headers.get("x-real-ip")
        if real_ip:
            candidate = real_ip.strip()
            try:
                ipaddress.ip_address(candidate)
                return candidate
            except ValueError:
                pass
    return peer


class SlidingWindowRateLimiter:
    """Per-IP + route-group limiter backed by Redis with TTL and in-memory fallback."""

    def __init__(
        self,
        *,
        limits: dict[str, tuple[int, int]] | None = None,
        redis_client: Any | None = None,
        trusted_proxies: set[str] | None = None,
    ) -> None:
        self._limits = limits or dict(DEFAULT_LIMITS)
        self._redis = redis_client
        self._trusted_proxies = trusted_proxies or set()
        self._hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._login_failures: dict[str, tuple[int, float]] = {}

    def _classify(self, path: str, method: str) -> str | None:
        if method == "POST" and path.startswith("/api/v1/auth/"):
            return "auth"
        if method == "POST" and path.startswith("/api/v1/scans"):
            return "scans"
        if method == "POST" and path == "/api/v1/benchmarks":
            return "benchmarks"
        if method == "POST" and path == "/api/v1/telemetry/client":
            return "telemetry"
        if method == "PUT" and path.startswith("/api/v1/files/") and "/chunks/" in path:
            return "vault_upload"
        return None

    def check(self, *, client_ip: str, path: str, method: str) -> tuple[bool, int]:
        group = self._classify(path, method)
        if group is None:
            return True, 0
        max_reqs, window_s = self._limits[group]
        if self._redis is not None:
            try:
                return self._check_redis(client_ip=client_ip, group=group, max_reqs=max_reqs, window_s=window_s)
            except Exception as exc:
                logger.warning("Redis rate limiter unavailable, falling back to memory: %s", exc)
        return self._check_memory(client_ip=client_ip, group=group, max_reqs=max_reqs, window_s=window_s)

    def _check_redis(
        self, *, client_ip: str, group: str, max_reqs: int, window_s: int
    ) -> tuple[bool, int]:
        now_s = int(time.time())
        window_bucket = now_s // window_s
        key = f"pqc:rl:{group}:{client_ip}:{window_bucket}"
        count = int(self._redis.incr(key))
        if count == 1:
            self._redis.expire(key, window_s + 1)
        if count > max_reqs:
            ttl = self._redis.ttl(key)
            retry_after = max(1, int(ttl) if isinstance(ttl, int) and ttl > 0 else window_s)
            return False, retry_after
        return True, 0

    def _check_memory(
        self, *, client_ip: str, group: str, max_reqs: int, window_s: int
    ) -> tuple[bool, int]:
        now = time.monotonic()
        bucket = self._hits[(client_ip, group)]
        while bucket and (now - bucket[0]) >= window_s:
            bucket.popleft()
        if len(bucket) >= max_reqs:
            retry_after = max(1, int(window_s - (now - bucket[0])))
            return False, retry_after
        bucket.append(now)
        return True, 0

    def check_login_account(self, email: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_s) for per-account login failure backoff."""
        acct_key = _hash_account(email)
        now = time.time()
        if self._redis is not None:
            try:
                lock_key = f"pqc:login_lock:{acct_key}"
                ttl = self._redis.ttl(lock_key)
                if isinstance(ttl, int) and ttl > 0:
                    return False, ttl
                return True, 0
            except Exception as exc:
                logger.warning("Redis login backoff check failed, using memory: %s", exc)
        state = self._login_failures.get(acct_key)
        if state is None:
            return True, 0
        _fails, unlock_at = state
        if now < unlock_at:
            return False, max(1, int(unlock_at - now))
        return True, 0

    def record_login_failure(self, email: str) -> None:
        acct_key = _hash_account(email)
        if self._redis is not None:
            try:
                fail_key = f"pqc:login_fail:{acct_key}"
                fails = int(self._redis.incr(fail_key))
                self._redis.expire(fail_key, LOGIN_FAILURE_TTL_SECONDS)
                if fails >= LOGIN_FREE_ATTEMPTS:
                    delay = min(
                        LOGIN_BACKOFF_MAX_SECONDS,
                        LOGIN_BACKOFF_BASE_SECONDS * (2 ** (fails - LOGIN_FREE_ATTEMPTS)),
                    )
                    self._redis.setex(f"pqc:login_lock:{acct_key}", delay, "1")
                return
            except Exception as exc:
                logger.warning("Redis login failure record failed, using memory: %s", exc)
        prev_fails, _ = self._login_failures.get(acct_key, (0, 0.0))
        fails = prev_fails + 1
        unlock_at = 0.0
        if fails >= LOGIN_FREE_ATTEMPTS:
            delay = min(
                LOGIN_BACKOFF_MAX_SECONDS,
                LOGIN_BACKOFF_BASE_SECONDS * (2 ** (fails - LOGIN_FREE_ATTEMPTS)),
            )
            unlock_at = time.time() + delay
        self._login_failures[acct_key] = (fails, unlock_at)

    def clear_login_failures(self, email: str) -> None:
        acct_key = _hash_account(email)
        if self._redis is not None:
            try:
                self._redis.delete(f"pqc:login_fail:{acct_key}", f"pqc:login_lock:{acct_key}")
            except Exception as exc:
                logger.warning("Redis login failure clear failed: %s", exc)
        self._login_failures.pop(acct_key, None)


def install_rate_limiter(app: Any, limiter: SlidingWindowRateLimiter) -> None:
    app.state.rate_limiter = limiter

    @app.middleware("http")
    async def rate_limit_middleware(request: Request, call_next: Any) -> Response:
        client_ip = resolve_client_ip(request, limiter._trusted_proxies)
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
