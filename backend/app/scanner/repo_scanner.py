"""Safe Python AST repository & archive scanner (F14, TRD §5–§6).

Never executes scanned code. Enforces strict zip-bomb, file-count, and
path-traversal protections on uploaded ZIP archives.
"""

from __future__ import annotations

import ast
import io
import zipfile
from pathlib import PurePosixPath

from app.scanner.domain import (
    HNDLAssumptions,
    ScanFinding,
    UnsafeArchiveError,
    evaluate_hndl,
)

MAX_ARCHIVE_BYTES = 20 * 1024 * 1024       # 20 MiB compressed
MAX_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MiB total expanded
MAX_ARCHIVE_FILES = 1000
MAX_COMPRESSION_RATIO = 50.0


def _call_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _int_kwarg(call: ast.Call, name: str) -> int | None:
    for kw in call.keywords:
        if kw.arg == name and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, int):
            return kw.value.value
    return None


def scan_python_source(
    source: str,
    file_path: str,
    *,
    assumptions: HNDLAssumptions | None = None,
) -> list[ScanFinding]:
    """Parse Python AST safely and emit classified crypto findings."""
    findings: list[ScanFinding] = []
    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError:
        return findings

    def _emit(
        *,
        cls: str,
        alg: str,
        kind: str,
        lineno: int,
        severity: str,
        confidence: float,
        rule: str,
        detail: str,
    ) -> None:
        hndl = (
            evaluate_hndl(kind, cls, assumptions)  # type: ignore[arg-type]
            if assumptions is not None
            else False
        )
        findings.append(
            ScanFinding(
                cls=cls,  # type: ignore[arg-type]
                algorithm=alg,
                asset_kind=kind,  # type: ignore[arg-type]
                location=f"{file_path}:{lineno}",
                severity=severity,  # type: ignore[arg-type]
                confidence=confidence,
                rule=rule,
                detail=detail,
                hndl=hndl,
            )
        )

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _call_name(node.func)
            low = name.lower()
            lineno = getattr(node, "lineno", 1)

            if low.endswith(("hashlib.md5", "md5")):
                _emit(
                    cls="classically_weak",
                    alg="MD5",
                    kind="hash",
                    lineno=lineno,
                    severity="high",
                    confidence=0.95,
                    rule="py.weak_hash.md5",
                    detail="MD5 is cryptographically broken (collision attacks)",
                )
            elif low.endswith(("hashlib.sha1", "sha1")):
                _emit(
                    cls="classically_weak",
                    alg="SHA-1",
                    kind="hash",
                    lineno=lineno,
                    severity="high",
                    confidence=0.95,
                    rule="py.weak_hash.sha1",
                    detail="SHA-1 is classically weak (collision attacks)",
                )
            elif "rsa.generate_private_key" in low:
                key_size = _int_kwarg(node, "key_size")
                if key_size is not None and key_size < 2048:
                    _emit(
                        cls="classically_weak",
                        alg=f"RSA-{key_size}",
                        kind="key_establishment",
                        lineno=lineno,
                        severity="high",
                        confidence=0.98,
                        rule="py.rsa.weak_size",
                        detail=f"RSA-{key_size} is classically weak and quantum-vulnerable",
                    )
                else:
                    _emit(
                        cls="quantum_vulnerable",
                        alg=f"RSA-{key_size}" if key_size else "RSA",
                        kind="key_establishment",
                        lineno=lineno,
                        severity="high",
                        confidence=0.95,
                        rule="py.rsa.keygen",
                        detail="RSA public-key cryptography is vulnerable to Shor's algorithm",
                    )
            elif "ec.generate_private_key" in low:
                _emit(
                    cls="quantum_vulnerable",
                    alg="ECDSA/ECDH",
                    kind="key_establishment",
                    lineno=lineno,
                    severity="high",
                    confidence=0.92,
                    rule="py.ec.keygen",
                    detail="Elliptic-curve cryptography is vulnerable to Shor's algorithm",
                )
            elif "x25519privatekey.generate" in low or low.endswith("x25519.generate"):
                _emit(
                    cls="quantum_vulnerable",
                    alg="X25519",
                    kind="key_establishment",
                    lineno=lineno,
                    severity="high",
                    confidence=0.95,
                    rule="py.x25519.keygen",
                    detail="X25519 key agreement is vulnerable to HNDL / Shor's algorithm",
                )
            elif "ed25519privatekey.generate" in low:
                _emit(
                    cls="quantum_vulnerable",
                    alg="Ed25519",
                    kind="signature",
                    lineno=lineno,
                    severity="medium",
                    confidence=0.95,
                    rule="py.ed25519.keygen",
                    detail="Ed25519 signatures are quantum-vulnerable (not HNDL)",
                )
            elif "dsa.generate_private_key" in low:
                _emit(
                    cls="quantum_vulnerable",
                    alg="DSA",
                    kind="signature",
                    lineno=lineno,
                    severity="high",
                    confidence=0.95,
                    rule="py.dsa.keygen",
                    detail="DSA signatures are quantum-vulnerable",
                )
            elif "mlkem768x25519" in low or "xwing" in low:
                _emit(
                    cls="hybrid",
                    alg="X-Wing (ML-KEM-768+X25519)",
                    kind="key_establishment",
                    lineno=lineno,
                    severity="low",
                    confidence=0.95,
                    rule="py.pqc.hybrid_kem",
                    detail="Hybrid PQ/classical key establishment",
                )
            elif "mlkem" in low:
                _emit(
                    cls="pqc",
                    alg="ML-KEM",
                    kind="key_establishment",
                    lineno=lineno,
                    severity="low",
                    confidence=0.95,
                    rule="py.pqc.mlkem",
                    detail="Post-quantum ML-KEM (FIPS 203)",
                )
            elif "mldsa" in low:
                _emit(
                    cls="pqc",
                    alg="ML-DSA",
                    kind="signature",
                    lineno=lineno,
                    severity="low",
                    confidence=0.95,
                    rule="py.pqc.mldsa",
                    detail="Post-quantum ML-DSA (FIPS 204)",
                )
            elif low.endswith(("aesgcm", "chacha20poly1305")):
                _emit(
                    cls="symmetric_ok",
                    alg="AES-GCM" if "aesgcm" in low else "ChaCha20-Poly1305",
                    kind="cipher",
                    lineno=lineno,
                    severity="low",
                    confidence=0.90,
                    rule="py.symmetric.aead",
                    detail="Modern AEAD cipher (quantum-resistant at 256-bit key sizes)",
                )
            elif low.endswith(("hashlib.sha256", "hashlib.sha384", "hashlib.sha512")):
                alg_name = name.split(".")[-1].upper().replace("SHA", "SHA-")
                _emit(
                    cls="symmetric_ok",
                    alg=alg_name,
                    kind="hash",
                    lineno=lineno,
                    severity="low",
                    confidence=0.90,
                    rule="py.hash.sha2",
                    detail="SHA-2 family hash remains acceptable under Grover's bound",
                )
    return findings


def scan_python_zip_archive(
    archive_bytes: bytes,
    *,
    assumptions: HNDLAssumptions | None = None,
) -> list[ScanFinding]:
    """Safely inspect a ZIP archive containing Python source files without executing code."""
    if len(archive_bytes) > MAX_ARCHIVE_BYTES:
        raise UnsafeArchiveError(f"Archive exceeds {MAX_ARCHIVE_BYTES} byte limit")

    try:
        zf = zipfile.ZipFile(io.BytesIO(archive_bytes), "r")
    except zipfile.BadZipFile as exc:
        raise UnsafeArchiveError("Uploaded file is not a valid ZIP archive") from exc

    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ARCHIVE_FILES:
            raise UnsafeArchiveError(f"Archive contains too many entries ({len(infos)} > {MAX_ARCHIVE_FILES})")

        total_uncompressed = 0
        findings: list[ScanFinding] = []
        for info in infos:
            # Block path traversal and absolute paths
            posix = PurePosixPath(info.filename.replace("\\", "/"))
            if posix.is_absolute() or ".." in posix.parts:
                raise UnsafeArchiveError(f"Archive contains unsafe path entry: {info.filename!r}")
            # Block symlinks (Unix mode 0120000)
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise UnsafeArchiveError(f"Archive contains disallowed symlink: {info.filename!r}")
            if info.is_dir():
                continue

            total_uncompressed += info.file_size
            if total_uncompressed > MAX_UNCOMPRESSED_BYTES:
                raise UnsafeArchiveError("Archive exceeds maximum uncompressed size limit (zip bomb guard)")
            if info.compress_size > 0 and (info.file_size / info.compress_size) > MAX_COMPRESSION_RATIO:
                raise UnsafeArchiveError("Archive entry exceeds safe compression ratio (zip bomb guard)")

            if not posix.suffix == ".py":
                continue

            entry_bytes = bytearray()
            with zf.open(info, "r") as stream:
                while True:
                    piece = stream.read(65536)
                    if not piece:
                        break
                    entry_bytes.extend(piece)
                    actual_total = total_uncompressed - info.file_size + len(entry_bytes)
                    if actual_total > MAX_UNCOMPRESSED_BYTES:
                        raise UnsafeArchiveError(
                            "Archive exceeds maximum uncompressed size limit (zip bomb guard)"
                        )
                    if info.compress_size > 0 and (len(entry_bytes) / info.compress_size) > MAX_COMPRESSION_RATIO:
                        raise UnsafeArchiveError(
                            "Archive entry exceeds safe compression ratio (zip bomb guard)"
                        )
            # Reconcile actual expanded bytes when ZIP header under-reports file_size
            if len(entry_bytes) > info.file_size:
                total_uncompressed += len(entry_bytes) - info.file_size
                if total_uncompressed > MAX_UNCOMPRESSED_BYTES:
                    raise UnsafeArchiveError(
                        "Archive exceeds maximum uncompressed size limit (zip bomb guard)"
                    )
            try:
                text = bytes(entry_bytes).decode("utf-8")
            except UnicodeDecodeError:
                continue
            findings.extend(scan_python_source(text, str(posix), assumptions=assumptions))
        return findings
