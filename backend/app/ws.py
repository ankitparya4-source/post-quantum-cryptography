"""WebSocket live job-progress stream (TRD §3: first message authenticates)."""

from __future__ import annotations

import asyncio
import json
import logging
from collections import defaultdict
from typing import Any

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.auth.domain import AuthenticationError
from app.crypto.interfaces import VerificationError
from app.db.session import session_scope
from app.redis_client import AUTH_INVALIDATE_CHANNEL, EVENTS_CHANNEL_PREFIX

logger = logging.getLogger("pqc.ws")
router = APIRouter()


class EventHub:
    """Pub/sub hub forwarding local and Redis job-progress events to user sockets."""

    def __init__(self) -> None:
        self._subscribers: dict[str, set[WebSocket]] = defaultdict(set)
        self._lock = asyncio.Lock()

    async def subscribe(self, user_id: str, ws: WebSocket) -> None:
        async with self._lock:
            self._subscribers[user_id].add(ws)

    async def unsubscribe(self, user_id: str, ws: WebSocket) -> None:
        async with self._lock:
            self._subscribers[user_id].discard(ws)
            if not self._subscribers[user_id]:
                self._subscribers.pop(user_id, None)

    async def publish(self, user_id: str, event: dict[str, Any]) -> None:
        async with self._lock:
            targets = list(self._subscribers.get(user_id, ()))
        dead: list[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_json(event)
            except Exception:
                dead.append(ws)
        for ws in dead:
            await self.unsubscribe(user_id, ws)

    async def run_redis_bridge(self, redis_url: str, *, auth_service: Any | None = None) -> None:
        """Subscribe to Redis events & auth cache invalidation channels until cancelled."""
        try:
            import redis.asyncio as aioredis  # type: ignore[import-untyped]
        except Exception as exc:
            logger.warning("redis.asyncio unavailable; pub/sub bridge disabled: %s", exc)
            return

        client = aioredis.from_url(redis_url, decode_responses=True)
        pubsub = client.pubsub()
        try:
            await pubsub.psubscribe(f"{EVENTS_CHANNEL_PREFIX}*")
            await pubsub.subscribe(AUTH_INVALIDATE_CHANNEL)
            async for message in pubsub.listen():
                mtype = message.get("type")
                if mtype not in ("message", "pmessage"):
                    continue
                channel = str(message.get("channel", ""))
                raw_data = message.get("data")
                if not isinstance(raw_data, str):
                    continue
                try:
                    payload = json.loads(raw_data)
                except ValueError:
                    logger.warning("Ignoring malformed JSON on Redis channel %s", channel)
                    continue
                if channel == AUTH_INVALIDATE_CHANNEL:
                    if auth_service is not None:
                        auth_service.invalidate_caches()
                        logger.info("Invalidated auth caches via Redis broadcast")
                    continue
                if channel.startswith(EVENTS_CHANNEL_PREFIX):
                    user_id = channel[len(EVENTS_CHANNEL_PREFIX):]
                    if user_id and isinstance(payload, dict):
                        await self.publish(user_id, payload)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Redis pub/sub bridge stopped: %s", exc)
        finally:
            try:
                await pubsub.close()
                await client.aclose()
            except Exception:
                logger.debug("Ignoring Redis pub/sub close error during shutdown", exc_info=True)


@router.websocket("/ws/events")
async def ws_events(websocket: WebSocket) -> None:
    """Authenticate strictly via first JSON message: `{"type":"auth","token":"..."}`."""
    allowed_origins: set[str] = websocket.app.state.allowed_origins
    origin = websocket.headers.get("origin")
    if not origin or origin not in allowed_origins:
        await websocket.close(code=1008, reason="Origin not allowed")
        return

    await websocket.accept()
    user_id: str | None = None
    hub: EventHub = websocket.app.state.event_hub
    auth_service = websocket.app.state.auth_service
    session_factory = websocket.app.state.session_factory

    try:
        raw = await asyncio.wait_for(websocket.receive_text(), timeout=5.0)
        msg = json.loads(raw)
        if not isinstance(msg, dict) or msg.get("type") != "auth" or not isinstance(msg.get("token"), str):
            await websocket.close(code=4401, reason="First message must authenticate")
            return
        async for session in session_scope(session_factory):
            user, alg, _kid = await auth_service.authenticate_access_token(
                session, token=msg["token"]
            )
            user_id = user.id
        await hub.subscribe(user_id, websocket)
        await websocket.send_json({"type": "ready", "alg": alg})

        while True:
            # Keep connection alive; ignore non-control pings safely
            client_msg = await websocket.receive_text()
            if client_msg.strip() == "ping":
                await websocket.send_json({"type": "pong"})
    except (TimeoutError, asyncio.TimeoutError):
        await websocket.close(code=4401, reason="Auth timeout")
    except (AuthenticationError, VerificationError, ValueError):
        await websocket.close(code=4401, reason="Invalid token")
    except WebSocketDisconnect:
        pass
    finally:
        if user_id is not None:
            await hub.unsubscribe(user_id, websocket)
