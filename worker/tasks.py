"""Redis + RQ background worker tasks for scans & benchmarks (TRD §1, INFRA-01).

Idempotent task functions with explicit retry metadata, DB persistence,
Redis pub/sub event emission, and zero secret logging.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
import uuid
from typing import Any

from sqlalchemy import select

from app.benchmark.runner import run_benchmarks
from app.db.models import BenchmarkReport, CBOM, Finding, Scan
from app.db.session import create_engine_and_sessionmaker, session_scope
from app.redis_client import make_sync_redis, publish_user_event
from app.scanner.cbom import build_cbom_1_7, validate_cbom_1_7
from app.scanner.domain import HNDLAssumptions, ScanFinding, summarize_findings
from app.scanner.jwks_scanner import analyze_jwks_document
from app.scanner.ssrf import validate_scan_target
from app.scanner.tls_scanner import scan_tls_target

logger = logging.getLogger("pqc.worker")

MAX_RETRIES = 3


def _notify(user_id: str | None, event: dict[str, Any]) -> None:
    if not user_id:
        return
    redis_client = make_sync_redis(os.environ.get("REDIS_URL"))
    if redis_client is None:
        return
    try:
        publish_user_event(redis_client, user_id, event)
    finally:
        try:
            redis_client.close()
        except Exception:
            logger.debug("Ignoring Redis close error in worker", exc_info=True)


async def _persist_benchmark_result(
    *,
    job_id: str,
    status: str,
    payload: dict[str, Any] | None = None,
    error: str | None = None,
) -> None:
    db_url = os.environ.get("DATABASE_URL")
    if not db_url:
        return
    engine, session_factory = create_engine_and_sessionmaker(db_url)
    try:
        async for session in session_scope(session_factory):
            res = await session.execute(select(BenchmarkReport).where(BenchmarkReport.id == job_id))
            row = res.scalar_one_or_none()
            if row is not None:
                row.status = status
                row.payload = payload
                row.error = error
    finally:
        await engine.dispose()


async def _persist_scan_result(
    *,
    job_id: str,
    scan_type: str,
    target: str,
    policy_version: str,
    status: str,
    findings: list[ScanFinding] | None = None,
) -> None:
    db_url = os.environ.get("DATABASE_URL")
    if not db_url:
        return
    engine, session_factory = create_engine_and_sessionmaker(db_url)
    try:
        async for session in session_scope(session_factory):
            res = await session.execute(select(Scan).where(Scan.id == job_id))
            row = res.scalar_one_or_none()
            if row is None:
                return
            row.status = status
            if findings is not None and status == "completed":
                for f in findings:
                    session.add(
                        Finding(
                            id=str(uuid.uuid4()),
                            scan_id=job_id,
                            cls=f.cls,
                            algorithm=f.algorithm,
                            location=f.location,
                            severity=f.severity,
                            confidence=f.confidence,
                            hndl=f.hndl,
                        )
                    )
                cbom_doc = build_cbom_1_7(
                    target=target,
                    scan_type=scan_type,
                    policy_version=policy_version,
                    findings=findings,
                )
                if not validate_cbom_1_7(cbom_doc):
                    session.add(CBOM(scan_id=job_id, spec_version="1.7", document=cbom_doc))
    finally:
        await engine.dispose()


def run_benchmark_job(
    *,
    job_id: str,
    user_id: str | None = None,
    algorithms: list[str] | None = None,
    operations: list[str] | None = None,
    iterations: int = 25,
    warmup: int = 5,
    seed: int = 2026,
) -> dict[str, Any]:
    """Idempotent benchmark execution job suitable for RQ queue workers."""
    logger.info("Starting benchmark job id=%s iterations=%d", job_id, iterations)
    _notify(user_id, {"type": "benchmark.started", "job_id": job_id, "status": "running"})
    try:
        report = run_benchmarks(algorithms=algorithms, iterations=iterations, warmup=warmup, seed=seed)
        payload = report.to_dict()
        if operations:
            allowed_ops = set(operations)
            payload["results"] = [r for r in payload["results"] if r["operation"] in allowed_ops]
        payload["id"] = job_id
        payload["status"] = "completed"
        payload["source"] = "server"
        asyncio.run(_persist_benchmark_result(job_id=job_id, status="completed", payload=payload))
        _notify(user_id, {"type": "benchmark.completed", "job_id": job_id, "status": "completed"})
        return {"job_id": job_id, "status": "completed", "report": payload}
    except Exception as exc:
        logger.exception("Benchmark job id=%s failed", job_id)
        asyncio.run(_persist_benchmark_result(job_id=job_id, status="failed", error=str(exc)))
        _notify(user_id, {"type": "benchmark.failed", "job_id": job_id, "status": "failed"})
        raise


def run_scan_job(
    *,
    job_id: str,
    user_id: str | None = None,
    scan_type: str = "tls",
    target: str = "",
    data_lifetime_y: float = 7.0,
    migration_y: float = 2.0,
    crqc_horizon_y: float = 10.0,
    policy_version: str = "2026.10-nist-ir-8547",
    attempt: int = 1,
) -> dict[str, Any]:
    """Idempotent SSRF-validated TLS/JWKS scan job with bounded exponential backoff."""
    validated = validate_scan_target(target)
    assumptions = HNDLAssumptions(
        data_lifetime_years=data_lifetime_y,
        migration_years=migration_y,
        crqc_horizon_years=crqc_horizon_y,
    )
    _notify(user_id, {"type": "scan.started", "job_id": job_id, "status": "running"})
    try:
        if scan_type == "tls":
            res = scan_tls_target(validated, assumptions=assumptions)
            findings = res.pop("findings")
            extra: dict[str, Any] = {"tls": res}
        elif scan_type == "jwks":
            import httpx
            import json

            url = f"https://{validated.pinned_ip}:{validated.port}{validated.path}"
            headers = {"Host": validated.hostname, "Accept": "application/json"}
            with httpx.Client(verify=not validated.is_self_scan, follow_redirects=False, timeout=5.0) as client:
                resp = client.get(url, headers=headers, extensions={"sni_hostname": validated.hostname})
                resp.raise_for_status()
                doc = json.loads(resp.content.decode("utf-8"))
            findings = analyze_jwks_document(doc, location=target)
            extra = {}
        else:
            raise ValueError(f"Unsupported async scan type: {scan_type!r}")

        asyncio.run(
            _persist_scan_result(
                job_id=job_id,
                scan_type=scan_type,
                target=target,
                policy_version=policy_version,
                status="completed",
                findings=findings,
            )
        )
        _notify(user_id, {"type": "scan.completed", "job_id": job_id, "status": "completed"})
        return {
            "job_id": job_id,
            "status": "completed",
            "summary": summarize_findings(findings, {"high": 5, "medium": 3, "low": 1}),
            "findings": [f.to_dict() for f in findings],
            **extra,
        }
    except Exception as exc:
        logger.warning("Scan job id=%s attempt=%d failed: %s", job_id, attempt, exc)
        if attempt < MAX_RETRIES:
            backoff = min(8.0, 0.5 * (2 ** (attempt - 1)))
            time.sleep(backoff)
            return run_scan_job(
                job_id=job_id,
                user_id=user_id,
                scan_type=scan_type,
                target=target,
                data_lifetime_y=data_lifetime_y,
                migration_y=migration_y,
                crqc_horizon_y=crqc_horizon_y,
                policy_version=policy_version,
                attempt=attempt + 1,
            )
        asyncio.run(
            _persist_scan_result(
                job_id=job_id,
                scan_type=scan_type,
                target=target,
                policy_version=policy_version,
                status="failed",
            )
        )
        _notify(user_id, {"type": "scan.failed", "job_id": job_id, "status": "failed"})
        raise


def run_tls_scan_job(
    *,
    job_id: str,
    target: str,
    data_lifetime_y: float = 7.0,
    migration_y: float = 2.0,
    crqc_horizon_y: float = 10.0,
    attempt: int = 1,
) -> dict[str, Any]:
    """Backwards-compatible alias for TLS scan job."""
    return run_scan_job(
        job_id=job_id,
        scan_type="tls",
        target=target,
        data_lifetime_y=data_lifetime_y,
        migration_y=migration_y,
        crqc_horizon_y=crqc_horizon_y,
        attempt=attempt,
    )
