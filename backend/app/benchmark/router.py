"""FastAPI router for Server Benchmarks & Client Telemetry (F3, F18, TRD §3, INFRA-01/02)."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Header, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.domain import AuthUser, AuthorizationError
from app.auth.router import get_auth_service, get_current_user, get_db
from app.auth.service import AuthService
from app.benchmark.runner import run_benchmarks
from app.db.models import BenchmarkReport
from app.errors import problem_response
from app.redis_client import enqueue_rq_job
from app.telemetry.service import TelemetryEvent

router = APIRouter(prefix="/api/v1", tags=["lab"])


class RunBenchmarkRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    algorithms: list[str] | None = None
    operations: list[str] | None = None
    iterations: int = Field(default=25, ge=1, le=1000)
    warmup: int = Field(default=5, ge=0, le=50)
    seed: int = Field(default=2026)


class ClientTelemetrySample(BaseModel):
    model_config = ConfigDict(extra="forbid")
    op: str = Field(min_length=1, max_length=32)
    alg: str = Field(min_length=1, max_length=32)
    suite: Literal["V1", "C1"] | None = None
    duration_ns: int = Field(ge=0, le=600_000_000_000)
    bytes_in: int = Field(default=0, ge=0, le=1_000_000_000)
    bytes_out: int = Field(default=0, ge=0, le=1_000_000_000)


class ClientTelemetryBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    samples: list[ClientTelemetrySample] = Field(min_length=1, max_length=100)


@router.post("/benchmarks", status_code=202)
async def trigger_benchmark(
    body: RunBenchmarkRequest,
    request: Request,
    x_totp_code: str | None = Header(default=None, alias="X-TOTP-Code"),
    actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
    auth_service: AuthService = Depends(get_auth_service),
) -> dict[str, Any]:
    if actor.role != "admin":
        raise AuthorizationError("Admin role required to trigger server benchmarks")
    await auth_service.require_mfa_step_up(session, actor=actor, totp_code=x_totp_code)

    bench_id = str(uuid.uuid4())
    row = BenchmarkReport(
        id=bench_id,
        user_id=actor.id,
        status="queued",
        payload=None,
        error=None,
    )
    session.add(row)
    await session.flush()

    redis_client = getattr(request.app.state, "redis_client", None)
    enqueued_id = enqueue_rq_job(
        redis_client,
        "worker.tasks.run_benchmark_job",
        kwargs={
            "job_id": bench_id,
            "user_id": actor.id,
            "algorithms": body.algorithms,
            "operations": body.operations,
            "iterations": body.iterations,
            "warmup": body.warmup,
            "seed": body.seed,
        },
        job_id=bench_id,
    )
    if enqueued_id is not None:
        return {"id": bench_id, "job_id": enqueued_id, "status": "queued", "source": "server"}

    # Dual-mode inline fallback when REDIS_URL is unset or unreachable.
    report = await asyncio.to_thread(
        run_benchmarks,
        algorithms=body.algorithms,
        iterations=body.iterations,
        warmup=body.warmup,
        seed=body.seed,
    )
    payload = report.to_dict()
    if body.operations:
        allowed_ops = set(body.operations)
        payload["results"] = [r for r in payload["results"] if r["operation"] in allowed_ops]
    payload["id"] = bench_id
    payload["status"] = "completed"
    payload["source"] = "server"
    row.status = "completed"
    row.payload = payload
    await session.flush()

    telemetry = request.app.state.telemetry
    for r in payload["results"]:
        await telemetry.record(
            TelemetryEvent(
                source="bench",
                op=r["operation"],
                alg=r["algorithm"],
                suite=None,
                duration_ns=int(round(r["p50_ms"] * 1_000_000)),
                bytes_in=r["raw_public_key_bytes"] or 0,
                bytes_out=r["raw_output_bytes"] or 0,
            )
        )
    return payload


@router.get("/benchmarks/{bench_id}", response_model=None)
async def get_benchmark(
    bench_id: str,
    request: Request,
    _actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
) -> Response | dict[str, Any]:
    res = await session.execute(select(BenchmarkReport).where(BenchmarkReport.id == bench_id))
    row = res.scalar_one_or_none()
    if row is None:
        return problem_response(
            status=404,
            title="Benchmark not found",
            detail=f"Benchmark {bench_id} not found",
            instance=str(request.url.path),
        )
    if row.status == "completed" and row.payload is not None:
        return row.payload
    return {
        "id": row.id,
        "status": row.status,
        "error": row.error,
        "source": "server",
    }


@router.post("/telemetry/client", status_code=202)
async def ingest_client_telemetry(
    body: ClientTelemetryBatch,
    request: Request,
    _actor: AuthUser = Depends(get_current_user),
) -> dict[str, Any]:
    telemetry = request.app.state.telemetry
    for s in body.samples:
        await telemetry.record(
            TelemetryEvent(
                source="client",
                op=s.op,
                alg=s.alg,
                suite=s.suite,
                duration_ns=s.duration_ns,
                bytes_in=s.bytes_in,
                bytes_out=s.bytes_out,
            )
        )
    return {"accepted": len(body.samples), "source": "client"}
