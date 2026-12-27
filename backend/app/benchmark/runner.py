"""S1 Core server benchmark engine (TRD §7).

Isolated execution, warm-up discarded, randomized order, fixed payloads,
security-category labels, environment metadata, exact sizes, p50/p95/p99,
CPU time, and peak RSS.
"""

from __future__ import annotations

import hashlib
import math
import os
import platform
import random
try:
    import resource
except ImportError:
    resource = None  # windows has no posix resource module
import ssl
import time
from dataclasses import asdict, dataclass
from typing import Any, Callable

import cryptography
from cryptography.hazmat.bindings._rust import openssl as rust_openssl
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, padding, rsa, x25519

FIXED_MESSAGE = hashlib.sha256(b"pqc-platform/benchmark/fixed-payload/v1").digest() * 4  # 128 B
FIXED_SECRET = b"\x5a" * 32
RSA_KEYGEN_CAP = 10

SECURITY_CATEGORY: dict[str, str] = {
    "RSA-2048": "Classical (~112-bit, not PQ-safe)",
    "Ed25519": "Classical (~128-bit, not PQ-safe)",
    "X25519": "Classical (~128-bit, not PQ-safe)",
    "ML-KEM-768": "NIST Category 3",
    "ML-KEM-1024": "NIST Category 5",
    "ML-DSA-44": "NIST Category 2",
    "ML-DSA-65": "NIST Category 3",
    "ML-DSA-87": "NIST Category 5",
}


@dataclass(frozen=True, slots=True)
class OperationResult:
    algorithm: str
    security_category: str
    operation: str
    iterations: int
    warmup_discarded: int
    p50_ms: float
    p95_ms: float
    p99_ms: float
    cpu_time_ms: float
    peak_rss_kb: int
    raw_public_key_bytes: int | None
    encoded_public_key_bytes: int | None
    raw_private_key_bytes: int | None
    raw_output_bytes: int | None


@dataclass(frozen=True, slots=True)
class BenchmarkReport:
    environment: dict[str, str | int]
    seed: int
    results: list[OperationResult]
    unsupported: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "environment": self.environment,
            "seed": self.seed,
            "results": [asdict(r) for r in self.results],
            "unsupported": self.unsupported,
        }


def _percentile(sorted_samples_ns: list[int], pct: float) -> float:
    if not sorted_samples_ns:
        return 0.0
    idx = min(
        len(sorted_samples_ns) - 1,
        max(0, math.ceil((pct / 100.0) * len(sorted_samples_ns)) - 1),
    )
    return round(sorted_samples_ns[idx] / 1_000_000.0, 4)


def _measure(
    *,
    algorithm: str,
    operation: str,
    fn: Callable[[], int | None],
    iterations: int,
    warmup: int,
) -> OperationResult:
    for _ in range(warmup):
        fn()
    samples: list[int] = []
    out_bytes: int | None = None
    cpu_start = time.process_time_ns()
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        res = fn()
        t1 = time.perf_counter_ns()
        samples.append(t1 - t0)
        if res is not None:
            out_bytes = res
    cpu_end = time.process_time_ns()
    samples.sort()
    rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss if resource is not None else 0
    return OperationResult(
        algorithm=algorithm,
        security_category=SECURITY_CATEGORY[algorithm],
        operation=operation,
        iterations=iterations,
        warmup_discarded=warmup,
        p50_ms=_percentile(samples, 50),
        p95_ms=_percentile(samples, 95),
        p99_ms=_percentile(samples, 99),
        cpu_time_ms=round((cpu_end - cpu_start) / 1_000_000.0, 4),
        peak_rss_kb=rss_kb,
        raw_public_key_bytes=None,
        encoded_public_key_bytes=None,
        raw_private_key_bytes=None,
        raw_output_bytes=out_bytes,
    )


def _build_tasks(
    algorithms: list[str], iterations: int
) -> tuple[list[tuple[str, str, int, Callable[[], int | None], dict[str, int | None]]], dict[str, str]]:
    tasks: list[tuple[str, str, int, Callable[[], int | None], dict[str, int | None]]] = []
    unsupported: dict[str, str] = {}

    for alg in algorithms:
        if alg == "ML-KEM-512":
            if not hasattr(mlkem, "MLKEM512PrivateKey"):
                unsupported[alg] = "Not exposed by installed cryptography/OpenSSL build"
                continue
        if alg == "RSA-2048":
            sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            pk = sk.public_key()
            oaep = padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            )
            pss = padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            )
            enc_pk = pk.public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            ct = pk.encrypt(FIXED_SECRET, oaep)
            sig = sk.sign(FIXED_MESSAGE, pss, hashes.SHA256())
            sizes = {
                "raw_public_key_bytes": None,
                "encoded_public_key_bytes": len(enc_pk),
                "raw_private_key_bytes": None,
            }
            tasks.append((alg, "keygen", min(iterations, RSA_KEYGEN_CAP), lambda: len(rsa.generate_private_key(65537, 2048).public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)), sizes))
            tasks.append((alg, "encap_oaep", iterations, lambda pk=pk, oaep=oaep: len(pk.encrypt(FIXED_SECRET, oaep)), sizes))
            tasks.append((alg, "decap_oaep", iterations, lambda sk=sk, ct=ct, oaep=oaep: len(sk.decrypt(ct, oaep)), sizes))
            tasks.append((alg, "sign_pss", iterations, lambda sk=sk, pss=pss: len(sk.sign(FIXED_MESSAGE, pss, hashes.SHA256())), sizes))
            tasks.append((alg, "verify_pss", iterations, lambda pk=pk, sig=sig, pss=pss: (pk.verify(sig, FIXED_MESSAGE, pss, hashes.SHA256()) or len(sig)), sizes))
        elif alg == "Ed25519":
            sk = ed25519.Ed25519PrivateKey.generate()
            pk = sk.public_key()
            sig = sk.sign(FIXED_MESSAGE)
            sizes = {
                "raw_public_key_bytes": len(pk.public_bytes_raw()),
                "encoded_public_key_bytes": len(pk.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)),
                "raw_private_key_bytes": len(sk.private_bytes_raw()),
            }
            tasks.append((alg, "keygen", iterations, lambda: len(ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()), sizes))
            tasks.append((alg, "sign", iterations, lambda sk=sk: len(sk.sign(FIXED_MESSAGE)), sizes))
            tasks.append((alg, "verify", iterations, lambda pk=pk, sig=sig: (pk.verify(sig, FIXED_MESSAGE) or len(sig)), sizes))
        elif alg == "X25519":
            sk = x25519.X25519PrivateKey.generate()
            pk = sk.public_key()
            peer = x25519.X25519PrivateKey.generate().public_key()
            sizes = {
                "raw_public_key_bytes": len(pk.public_bytes_raw()),
                "encoded_public_key_bytes": len(pk.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)),
                "raw_private_key_bytes": len(sk.private_bytes_raw()),
            }
            tasks.append((alg, "keygen", iterations, lambda: len(x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()), sizes))
            tasks.append((alg, "exchange", iterations, lambda sk=sk, peer=peer: len(sk.exchange(peer)), sizes))
        elif alg in ("ML-KEM-768", "ML-KEM-1024"):
            cls = mlkem.MLKEM768PrivateKey if alg == "ML-KEM-768" else mlkem.MLKEM1024PrivateKey
            sk = cls.generate()
            pk = sk.public_key()
            ss, ct = pk.encapsulate()
            sizes = {
                "raw_public_key_bytes": len(pk.public_bytes_raw()),
                "encoded_public_key_bytes": len(pk.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)),
                "raw_private_key_bytes": len(sk.private_bytes_raw()),
            }
            tasks.append((alg, "keygen", iterations, lambda cls=cls: len(cls.generate().public_key().public_bytes_raw()), sizes))
            tasks.append((alg, "encap", iterations, lambda pk=pk: len(pk.encapsulate()[1]), sizes))
            tasks.append((alg, "decap", iterations, lambda sk=sk, ct=ct: len(sk.decapsulate(ct)), sizes))
            assert len(ss) == 32
        elif alg in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
            cls = {
                "ML-DSA-44": mldsa.MLDSA44PrivateKey,
                "ML-DSA-65": mldsa.MLDSA65PrivateKey,
                "ML-DSA-87": mldsa.MLDSA87PrivateKey,
            }[alg]
            sk = cls.generate()
            pk = sk.public_key()
            sig = sk.sign(FIXED_MESSAGE)
            sizes = {
                "raw_public_key_bytes": len(pk.public_bytes_raw()),
                "encoded_public_key_bytes": len(pk.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)),
                "raw_private_key_bytes": len(sk.private_bytes_raw()),
            }
            tasks.append((alg, "keygen", iterations, lambda cls=cls: len(cls.generate().public_key().public_bytes_raw()), sizes))
            tasks.append((alg, "sign", iterations, lambda sk=sk: len(sk.sign(FIXED_MESSAGE)), sizes))
            tasks.append((alg, "verify", iterations, lambda pk=pk, sig=sig: (pk.verify(sig, FIXED_MESSAGE) or len(sig)), sizes))
        else:
            unsupported[alg] = f"Unknown benchmark algorithm: {alg}"

    return tasks, unsupported


def run_benchmarks(
    algorithms: list[str] | None = None,
    iterations: int = 50,
    warmup: int = 5,
    seed: int = 42,
) -> BenchmarkReport:
    if iterations < 1 or iterations > 1000:
        raise ValueError("iterations must be in [1, 1000]")
    algs = algorithms or [
        "RSA-2048",
        "Ed25519",
        "X25519",
        "ML-KEM-512",
        "ML-KEM-768",
        "ML-KEM-1024",
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
    ]
    tasks, unsupported = _build_tasks(algs, iterations)
    rng = random.Random(seed)
    rng.shuffle(tasks)

    results: list[OperationResult] = []
    for alg, op, n, fn, sizes in tasks:
        measured = _measure(
            algorithm=alg,
            operation=op,
            fn=fn,
            iterations=n,
            warmup=min(warmup, max(1, n // 2)),
        )
        results.append(
            OperationResult(
                algorithm=measured.algorithm,
                security_category=measured.security_category,
                operation=measured.operation,
                iterations=measured.iterations,
                warmup_discarded=measured.warmup_discarded,
                p50_ms=measured.p50_ms,
                p95_ms=measured.p95_ms,
                p99_ms=measured.p99_ms,
                cpu_time_ms=measured.cpu_time_ms,
                peak_rss_kb=measured.peak_rss_kb,
                raw_public_key_bytes=sizes["raw_public_key_bytes"],
                encoded_public_key_bytes=sizes["encoded_public_key_bytes"],
                raw_private_key_bytes=sizes["raw_private_key_bytes"],
                raw_output_bytes=measured.raw_output_bytes,
            )
        )

    env: dict[str, str | int] = {
        "os": platform.platform(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count() or 0,
        "python": platform.python_version(),
        "cryptography": cryptography.__version__,
        "python_openssl": ssl.OPENSSL_VERSION,
        "rust_openssl": rust_openssl.openssl_version_text(),
    }
    return BenchmarkReport(environment=env, seed=seed, results=results, unsupported=unsupported)


if __name__ == "__main__":
    import json

    report = run_benchmarks(iterations=25, warmup=5, seed=2026)
    print(json.dumps(report.to_dict(), indent=2))
