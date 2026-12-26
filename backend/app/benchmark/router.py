"""FastAPI router for Server Benchmarks & Client Telemetry (F3, F18, TRD §3)."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from app.auth.domain import AuthUser, AuthorizationError
from app.auth.router import get_current_user
from app.benchmark.runner import run_benchmarks
from app.errors import problem_response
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
    actor: AuthUser = Depends(get_current_user),
) -> dict[str, Any]:
    if actor.role != "admin":
        raise AuthorizationError("Admin role required to trigger server benchmarks")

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

    bench_id = str(uuid.uuid4())
    payload["id"] = bench_id
    payload["source"] = "server"
    request.app.state.benchmark_results[bench_id] = payload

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
) -> Response | dict[str, Any]:
    data = request.app.state.benchmark_results.get(bench_id)
    if data is None:
        return problem_response(
            status=404,
            title="Benchmark not found",
            detail=f"Benchmark {bench_id} not found",
            instance=str(request.url.path),
        )
    return data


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
