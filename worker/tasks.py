"""Redis + RQ background worker tasks for scans & benchmarks (TRD §1).

Idempotent task functions with explicit retry metadata and zero secret logging.
"""

from __future__ import annotations

import logging
import time
from typing import Any

from app.benchmark.runner import run_benchmarks
from app.scanner.domain import HNDLAssumptions
from app.scanner.ssrf import validate_scan_target
from app.scanner.tls_scanner import scan_tls_target

logger = logging.getLogger("pqc.worker")

MAX_RETRIES = 3


def run_benchmark_job(
    *,
    job_id: str,
    algorithms: list[str] | None = None,
    iterations: int = 25,
    warmup: int = 5,
    seed: int = 2026,
) -> dict[str, Any]:
    """Idempotent benchmark execution job suitable for RQ queue workers."""
    logger.info("Starting benchmark job id=%s iterations=%d", job_id, iterations)
    report = run_benchmarks(algorithms=algorithms, iterations=iterations, warmup=warmup, seed=seed)
    return {"job_id": job_id, "status": "completed", "report": report.to_dict()}


def run_tls_scan_job(
    *,
    job_id: str,
    target: str,
    data_lifetime_y: float = 7.0,
    migration_y: float = 2.0,
    crqc_horizon_y: float = 10.0,
    attempt: int = 1,
) -> dict[str, Any]:
    """Idempotent SSRF-validated TLS scan job with bounded exponential backoff."""
    validated = validate_scan_target(target)
    assumptions = HNDLAssumptions(
        data_lifetime_years=data_lifetime_y,
        migration_years=migration_y,
        crqc_horizon_years=crqc_horizon_y,
    )
    try:
        res = scan_tls_target(validated, assumptions=assumptions)
        findings = [f.to_dict() for f in res.pop("findings")]
        return {"job_id": job_id, "status": "completed", "tls": res, "findings": findings}
    except Exception as exc:
        logger.warning("TLS scan job id=%s attempt=%d failed: %s", job_id, attempt, exc)
        if attempt < MAX_RETRIES:
            backoff = min(8.0, 0.5 * (2 ** (attempt - 1)))
            time.sleep(backoff)
            return run_tls_scan_job(
                job_id=job_id,
                target=target,
                data_lifetime_y=data_lifetime_y,
                migration_y=migration_y,
                crqc_horizon_y=crqc_horizon_y,
                attempt=attempt + 1,
            )
        raise
