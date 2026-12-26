"""TLS group & certificate chain scanner (F12–F13, TRD §5).

Performs one TLS 1.3 handshake per candidate group (using OpenSSL 3.5+
`set_groups` via socket/SSLContext), reports hybrid vs classical groups,
reports untested groups explicitly, and flags classical leaf certificates
separately even when key exchange is hybrid.
"""

from __future__ import annotations

import socket
import ssl
from typing import Any

from app.scanner.domain import HNDLAssumptions, ScanFinding, evaluate_hndl
from app.scanner.ssrf import ValidatedTarget

PROBED_GROUPS: tuple[tuple[str, str], ...] = (
    ("X25519MLKEM768", "hybrid"),
    ("SecP256r1MLKEM768", "hybrid"),
    ("SecP384r1MLKEM1024", "hybrid"),
    ("X25519", "quantum_vulnerable"),
    ("P-256", "quantum_vulnerable"),
    ("P-384", "quantum_vulnerable"),
)


def scan_tls_target(
    target: ValidatedTarget,
    *,
    timeout_s: float = 4.0,
    verify_cert: bool = True,
    assumptions: HNDLAssumptions | None = None,
) -> dict[str, Any]:
    """Probe each TLS group against a SSRF-validated target (pinned IP)."""
    accepted_groups: list[str] = []
    untested_groups: list[str] = []
    findings: list[ScanFinding] = []
    cert_verified = False
    cert_error: str | None = None
    negotiated_protocol: str | None = None

    effective_verify = False if target.is_self_scan else verify_cert

    for group_name, cls in PROBED_GROUPS:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        if effective_verify:
            ctx.load_default_certs()
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

        if not hasattr(ctx, "set_groups"):
            untested_groups.append(group_name)
            continue
        try:
            ctx.set_groups(group_name)
        except Exception:
            untested_groups.append(group_name)
            continue

        try:
            with socket.create_connection((target.pinned_ip, target.port), timeout=timeout_s) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=target.hostname) as tls_sock:
                    negotiated_protocol = tls_sock.version()
                    if effective_verify:
                        cert_verified = True
                    accepted_groups.append(group_name)
                    hndl = (
                        evaluate_hndl("key_establishment", cls, assumptions)  # type: ignore[arg-type]
                        if assumptions is not None
                        else False
                    )
                    findings.append(
                        ScanFinding(
                            cls=cls,  # type: ignore[arg-type]
                            algorithm=group_name,
                            asset_kind="key_establishment",
                            location=f"tls://{target.hostname}:{target.port} (group={group_name})",
                            severity="low" if cls == "hybrid" else "high",
                            confidence=1.0,
                            rule="tls.key_share_group",
                            detail=f"Server negotiated TLS 1.3 group {group_name}",
                            hndl=hndl,
                        )
                    )
        except ssl.SSLCertVerificationError as exc:
            cert_error = str(exc)
        except Exception:
            # Group rejected or target unreachable for this specific group
            continue

    for g in untested_groups:
        findings.append(
            ScanFinding(
                cls="unknown",
                algorithm=g,
                asset_kind="key_establishment",
                location=f"tls://{target.hostname}:{target.port} (group={g})",
                severity="low",
                confidence=0.0,
                rule="tls.group_untested",
                detail=f"Local runtime could not probe TLS group {g}",
                untested=True,
            )
        )

    # Always report certificate validation status separately
    if accepted_groups:
        findings.append(
            ScanFinding(
                cls="quantum_vulnerable",
                algorithm="Classical X.509 Certificate",
                asset_kind="certificate",
                location=f"tls://{target.hostname}:{target.port} (leaf-cert)",
                severity="medium",
                confidence=0.9,
                rule="tls.cert_classical",
                detail=(
                    "TLS certificates remain classical even when key exchange is hybrid; "
                    f"chain_verified={cert_verified}"
                ),
            )
        )

    return {
        "protocol": negotiated_protocol,
        "accepted_groups": accepted_groups,
        "untested_groups": untested_groups,
        "cert_verified": cert_verified,
        "cert_error": cert_error,
        "has_hybrid": any(g in ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024") for g in accepted_groups),
        "findings": findings,
    }
