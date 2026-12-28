"""Scanner application service (F13–F15, F17).

Pure orchestration layer: offloads blocking socket/TLS/AST work via
`asyncio.to_thread`, stores scans/findings/CBOMs in DB, and enforces ownership (BOLA).
"""

from __future__ import annotations

import asyncio
import json
import uuid
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.domain import AuthUser
from app.db.models import AuditLog, CBOM, Finding, Scan
from app.redis_client import enqueue_rq_job
from app.scanner.cbom import build_cbom_1_7, validate_cbom_1_7
from app.scanner.domain import (
    HNDLAssumptions,
    ScanFinding,
    ScanForbiddenError,
    ScanNotFoundError,
    ScannerError,
    SSRFBlockedError,
    summarize_findings,
)
from app.scanner.jwks_scanner import analyze_jwks_document
from app.scanner.repo_scanner import scan_python_zip_archive
from app.scanner.ssrf import (
    DEFAULT_ALLOWED_PORTS,
    DEFAULT_SELF_SCAN_ALLOWLIST,
    validate_scan_target,
)
from app.scanner.tls_scanner import scan_tls_target


class ScannerService:
    """Runs SSRF-safe TLS/JWKS scans and AST-safe Python repo archive scans."""

    def __init__(
        self,
        *,
        policy_version: str = "2026.10-nist-ir-8547",
        allowed_ports: frozenset[int] = DEFAULT_ALLOWED_PORTS,
        self_scan_allowlist: frozenset[str] = DEFAULT_SELF_SCAN_ALLOWLIST,
        weights: dict[str, int] | None = None,
    ) -> None:
        self._policy_version = policy_version
        self._allowed_ports = allowed_ports
        self._self_scan_allowlist = self_scan_allowlist
        self._weights = weights or {"high": 5, "medium": 3, "low": 1}
        self._redis_client: Any | None = None

    def set_redis_client(self, redis_client: Any | None) -> None:
        self._redis_client = redis_client

    async def create_and_run_scan(
        self,
        session: AsyncSession,
        *,
        actor: AuthUser,
        scan_type: str,
        target: str,
        authorized: bool,
        assumptions: HNDLAssumptions,
        archive_bytes: bytes | None = None,
    ) -> dict[str, Any]:
        if scan_type not in ("tls", "jwks", "repo"):
            raise ScannerError(f"Unsupported scan type: {scan_type!r}")
        if scan_type in ("tls", "jwks") and not authorized:
            raise SSRFBlockedError("Explicit target authorization attestation is required")

        scan_id = str(uuid.uuid4())
        scan_row = Scan(
            id=scan_id,
            user_id=actor.id,
            type=scan_type,
            target=target,
            status="queued",
            policy_version=self._policy_version,
        )
        session.add(scan_row)
        session.add(AuditLog(actor=actor.id, action=f"scan.{scan_type}", object=f"scan:{scan_id}"))
        await session.flush()

        # Enqueue TLS/JWKS scans to RQ worker when Redis is configured.
        if scan_type in ("tls", "jwks") and self._redis_client is not None:
            validate_scan_target(
                target,
                allowed_ports=self._allowed_ports,
                self_scan_allowlist=self._self_scan_allowlist,
            )
            enqueued_id = enqueue_rq_job(
                self._redis_client,
                "worker.tasks.run_scan_job",
                kwargs={
                    "job_id": scan_id,
                    "user_id": actor.id,
                    "scan_type": scan_type,
                    "target": target,
                    "data_lifetime_y": assumptions.data_lifetime_years,
                    "migration_y": assumptions.migration_years,
                    "crqc_horizon_y": assumptions.crqc_horizon_years,
                    "policy_version": self._policy_version,
                },
                job_id=scan_id,
            )
            if enqueued_id is not None:
                return {
                    "job_id": scan_id,
                    "status": "queued",
                    "type": scan_type,
                    "target": target,
                    "policy_version": self._policy_version,
                    "assumptions": assumptions.to_dict(),
                }

        scan_row.status = "running"
        await session.flush()

        findings: list[ScanFinding] = []
        extra: dict[str, Any] = {}

        if scan_type == "tls":
            validated = validate_scan_target(
                target,
                allowed_ports=self._allowed_ports,
                self_scan_allowlist=self._self_scan_allowlist,
            )
            tls_res = await asyncio.to_thread(
                scan_tls_target, validated, assumptions=assumptions
            )
            findings = tls_res.pop("findings")
            extra["tls"] = tls_res
        elif scan_type == "jwks":
            validated = validate_scan_target(
                target,
                allowed_ports=self._allowed_ports,
                self_scan_allowlist=self._self_scan_allowlist,
            )
            jwks_doc = await self._fetch_jwks_ssrf_safe(validated)
            findings = analyze_jwks_document(jwks_doc, location=target)
        elif scan_type == "repo":
            if archive_bytes is None:
                raise ScannerError("Repository archive upload bytes are required")
            findings = await asyncio.to_thread(
                scan_python_zip_archive, archive_bytes, assumptions=assumptions
            )

        for f in findings:
            session.add(
                Finding(
                    id=str(uuid.uuid4()),
                    scan_id=scan_id,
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
            policy_version=self._policy_version,
            findings=findings,
        )
        cbom_errors = validate_cbom_1_7(cbom_doc)
        if cbom_errors:
            raise ScannerError(f"Generated CBOM failed validation: {cbom_errors}")

        session.add(CBOM(scan_id=scan_id, spec_version="1.7", document=cbom_doc))
        scan_row.status = "completed"
        await session.flush()

        return {
            "job_id": scan_id,
            "status": "completed",
            "type": scan_type,
            "target": target,
            "policy_version": self._policy_version,
            "assumptions": assumptions.to_dict(),
            "summary": summarize_findings(findings, self._weights),
            "findings": [f.to_dict() for f in findings],
            **extra,
        }

    async def get_scan(self, session: AsyncSession, *, actor: AuthUser, scan_id: str) -> dict[str, Any]:
        scan_row = await self._require_scan_owner(session, actor=actor, scan_id=scan_id)
        f_res = await session.execute(select(Finding).where(Finding.scan_id == scan_id))
        db_findings = f_res.scalars().all()
        cbom_res = await session.execute(select(CBOM).where(CBOM.scan_id == scan_id))
        cbom_row = cbom_res.scalar_one_or_none()

        # Reconstruct full finding metadata from stored CBOM 1.7 document (no schema migration)
        meta_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
        if cbom_row is not None and isinstance(cbom_row.document, dict):
            primitive_to_kind = {
                "kem": "key_establishment",
                "signature": "signature",
                "hash": "hash",
                "ae": "cipher",
            }
            for comp in cbom_row.document.get("components", []):
                props = {
                    p["name"]: p["value"]
                    for p in comp.get("properties", [])
                    if isinstance(p, dict) and "name" in p and "value" in p
                }
                c_props = comp.get("cryptoProperties", {}) if isinstance(comp.get("cryptoProperties"), dict) else {}
                asset_type = c_props.get("assetType", "other")
                prim = (
                    c_props.get("algorithmProperties", {}).get("primitive")
                    if isinstance(c_props.get("algorithmProperties"), dict)
                    else None
                )
                if asset_type == "certificate":
                    asset_kind = "certificate"
                else:
                    asset_kind = primitive_to_kind.get(str(prim), "other")
                occs = (
                    comp.get("evidence", {}).get("occurrences", [])
                    if isinstance(comp.get("evidence"), dict)
                    else []
                )
                for occ in occs:
                    loc = str(occ.get("location", ""))
                    key = (str(props.get("pqc:class", "")), str(comp.get("name", "")), loc)
                    meta_by_key[key] = {
                        "asset_kind": asset_kind,
                        "rule": str(props.get("pqc:rule", "")),
                        "detail": str(occ.get("additionalContext", "")),
                        "untested": str(props.get("pqc:untested", "false")).lower() == "true",
                    }

        domain_findings = []
        for f in db_findings:
            meta = meta_by_key.get((f.cls, f.algorithm, f.location), {})
            domain_findings.append(
                ScanFinding(
                    cls=f.cls,  # type: ignore[arg-type]
                    algorithm=f.algorithm,
                    asset_kind=meta.get("asset_kind", "other"),
                    location=f.location,
                    severity=f.severity,  # type: ignore[arg-type]
                    confidence=f.confidence,
                    rule=meta.get("rule", ""),
                    detail=meta.get("detail", ""),
                    hndl=f.hndl,
                    untested=meta.get("untested", False),
                )
            )
        return {
            "id": scan_row.id,
            "type": scan_row.type,
            "target": scan_row.target,
            "status": scan_row.status,
            "policy_version": scan_row.policy_version,
            "summary": summarize_findings(domain_findings, self._weights),
            "findings": [f.to_dict() for f in domain_findings],
        }

    async def get_cbom(self, session: AsyncSession, *, actor: AuthUser, scan_id: str) -> dict[str, Any]:
        await self._require_scan_owner(session, actor=actor, scan_id=scan_id)
        c_res = await session.execute(select(CBOM).where(CBOM.scan_id == scan_id))
        row = c_res.scalar_one_or_none()
        if row is None:
            raise ScanNotFoundError("CBOM not found for scan")
        return row.document

    async def _require_scan_owner(self, session: AsyncSession, *, actor: AuthUser, scan_id: str) -> Scan:
        res = await session.execute(select(Scan).where(Scan.id == scan_id))
        row = res.scalar_one_or_none()
        if row is None:
            raise ScanNotFoundError("Scan not found")
        if row.user_id != actor.id:
            raise ScanForbiddenError("Access denied to another user's scan")
        return row

    async def _fetch_jwks_ssrf_safe(self, target: Any) -> dict[str, Any]:
        # Pin connection to validated IP while preserving Host/SNI; never follow redirects blindly
        url = f"https://{target.pinned_ip}:{target.port}{target.path}"
        headers = {"Host": target.hostname, "Accept": "application/json"}
        async with httpx.AsyncClient(
            verify=not target.is_self_scan,
            follow_redirects=False,
            timeout=5.0,
        ) as client:
            resp = await client.get(
                url,
                headers=headers,
                extensions={"sni_hostname": target.hostname},
            )
            if resp.is_redirect:
                raise SSRFBlockedError("Redirects are blocked during SSRF-safe JWKS fetch")
            resp.raise_for_status()
            if len(resp.content) > 512 * 1024:
                raise ScannerError("JWKS response exceeds 512 KiB safety cap")
            return json.loads(resp.content.decode("utf-8"))
