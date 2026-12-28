"""Async SQLAlchemy engine & session lifecycle management."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Callable
from typing import Any

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.db.models import Base

logger = logging.getLogger("pqc.db")
POST_COMMIT_KEY = "post_commit_callbacks"


def schedule_post_commit(session: AsyncSession, callback: Callable[[], Any]) -> None:
    """Register a side-effect callback (e.g., blob deletion) to run ONLY after commit."""
    callbacks: list[Callable[[], Any]] = session.info.setdefault(POST_COMMIT_KEY, [])
    callbacks.append(callback)


def create_engine_and_sessionmaker(
    database_url: str,
) -> tuple[AsyncEngine, async_sessionmaker[AsyncSession]]:
    engine = create_async_engine(database_url, future=True, pool_pre_ping=True)
    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )
    return engine, session_factory


async def init_schema(engine: AsyncEngine) -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def session_scope(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    async with session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            session.info.pop(POST_COMMIT_KEY, None)
            await session.rollback()
            raise
        else:
            callbacks: list[Callable[[], Any]] = session.info.pop(POST_COMMIT_KEY, [])
            for cb in callbacks:
                try:
                    cb()
                except Exception:
                    logger.exception("Post-commit callback failed")
