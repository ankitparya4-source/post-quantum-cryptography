"""WebSocket live job-progress stream (TRD §3: first message authenticates)."""

from __future__ import annotations

import asyncio
import json
from collections import defaultdict
from typing import Any

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.auth.domain import AuthenticationError
from app.crypto.interfaces import VerificationError
from app.db.session import session_scope

router = APIRouter()


class EventHub:
    """In-process pub/sub hub forwarding scan/benchmark job progress to user sockets."""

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


@router.websocket("/ws/events")
async def ws_events(websocket: WebSocket) -> None:
    """Authenticate strictly via first JSON message: `{"type":"auth","token":"..."}`."""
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
