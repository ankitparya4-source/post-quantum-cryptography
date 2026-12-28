"""Redis connection, RQ enqueueing, and pub/sub helpers (INFRA-01, INFRA-02)."""

from __future__ import annotations

import json
import logging
from typing import Any

logger = logging.getLogger("pqc.redis")

EVENTS_CHANNEL_PREFIX = "pqc:events:"
AUTH_INVALIDATE_CHANNEL = "pqc:cache:auth_invalidate"
DEFAULT_QUEUE_NAME = "pqc"


def make_sync_redis(redis_url: str | None) -> Any | None:
    """Return a sync redis.Redis client if redis_url is configured, else None."""
    if not redis_url:
        return None
    try:
        import redis  # type: ignore[import-untyped]

        return redis.Redis.from_url(
            redis_url,
            decode_responses=True,
            socket_connect_timeout=2.0,
            socket_timeout=2.0,
        )
    except Exception as exc:
        logger.warning("Failed to initialize sync Redis client: %s", exc)
        return None


def publish_json(redis_client: Any | None, channel: str, payload: dict[str, Any]) -> bool:
    """Publish a JSON message to a Redis pub/sub channel without crashing on outage."""
    if redis_client is None:
        return False
    try:
        redis_client.publish(channel, json.dumps(payload, separators=(",", ":")))
        return True
    except Exception as exc:
        logger.warning("Redis publish failed on channel %s: %s", channel, exc)
        return False


def publish_user_event(redis_client: Any | None, user_id: str, event: dict[str, Any]) -> bool:
    return publish_json(redis_client, f"{EVENTS_CHANNEL_PREFIX}{user_id}", event)


def publish_auth_invalidate(redis_client: Any | None, *, revision: int) -> bool:
    return publish_json(redis_client, AUTH_INVALIDATE_CHANNEL, {"type": "invalidate", "revision": revision})


def enqueue_rq_job(
    redis_client: Any | None,
    func_path: str,
    *,
    queue_name: str = DEFAULT_QUEUE_NAME,
    kwargs: dict[str, Any],
    job_id: str | None = None,
    job_timeout: int = 300,
) -> str | None:
    """Enqueue an RQ job when Redis is available; returns job ID or None."""
    if redis_client is None:
        return None
    try:
        from rq import Queue  # type: ignore[import-untyped]

        # RQ expects raw bytes Redis connection (decode_responses=False).
        # Derive a binary client from connection_pool kwargs if needed.
        if getattr(redis_client, "connection_pool", None) is not None:
            import redis  # type: ignore[import-untyped]

            conn_kwargs = dict(redis_client.connection_pool.connection_kwargs)
            conn_kwargs["decode_responses"] = False
            raw_conn = redis.Redis(**conn_kwargs)
        else:
            raw_conn = redis_client
        queue = Queue(queue_name, connection=raw_conn)
        job = queue.enqueue(
            func_path,
            kwargs=kwargs,
            job_id=job_id,
            job_timeout=job_timeout,
        )
        return str(job.id)
    except Exception as exc:
        logger.warning("Failed to enqueue RQ job %s: %s", func_path, exc)
        return None
