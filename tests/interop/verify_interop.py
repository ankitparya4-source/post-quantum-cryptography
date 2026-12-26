"""Verifies Browser -> Python and Python -> Browser interop bundle (S1 Exit Gate)."""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

from app.crypto.envelope import (
    VaultManifest,
    build_envelope_aad,
    build_hpke_info,
    compute_user_fingerprint,
    verify_manifest_signature,
)
from app.crypto.interfaces import KeyRef
from app.crypto.providers import get_hpke_provider, get_signature_provider
from app.crypto.registry import SuiteRegistry, default_policy_path


def main(in_path: Path, out_path: Path) -> None:
    browser_bundle = json.loads(in_path.read_text(encoding="utf-8"))
    reg = SuiteRegistry.from_yaml(default_policy_path())
    py_to_browser: dict[str, dict[str, str | int]] = {}

    for suite_id, item in browser_bundle.items():
        spec = reg.get(suite_id)
        hpke_prov = get_hpke_provider(spec.hpke.kem)
        sig_prov = get_signature_provider(spec.signature.algorithm)

        kem_pk = base64.b64decode(item["kem_pk"])
        kem_sk = base64.b64decode(item["kem_sk"])
        sig_pk = base64.b64decode(item["sig_pk"])
        file_id = item["file_id"]
        version = int(item["version"])

        # 1. Byte-identical fingerprint, AAD, and HPKE info
        py_fpr = compute_user_fingerprint(suite_id, kem_pk, sig_pk)
        assert py_fpr == item["fpr"], f"{suite_id} fingerprint mismatch"
        assert build_envelope_aad(suite_id, file_id, version) == base64.b64decode(item["aad_b64"])
        info = build_hpke_info(suite_id, file_id, version, py_fpr)
        assert info == base64.b64decode(item["info_b64"]), f"{suite_id} HPKE info mismatch"

        # 2. Browser -> Python HPKE open
        wrapped = base64.b64decode(item["wrapped_dek_b64"])
        enc, ct = wrapped[: hpke_prov.enc_length], wrapped[hpke_prov.enc_length :]
        opened_dek = hpke_prov.open(
            KeyRef(hpke_prov.kem_name, _secret=kem_sk),
            enc,
            ct,
            info=info,
        )
        expected_dek = base64.b64decode(item["dek_b64"])
        assert opened_dek == expected_dek, f"{suite_id} HPKE Browser->Python DEK mismatch"

        # 3. Browser -> Python manifest signature verification
        manifest = VaultManifest.from_dict(item["manifest"])
        sig = base64.b64decode(item["signature_b64"])
        verify_manifest_signature(sig_prov, spec, sig_pk, manifest, sig)

        # 4. Produce Python -> Browser HPKE seal + signature
        py_dek = bytes(range(32))
        py_enc, py_ct = hpke_prov.seal(kem_pk, py_dek, info=info)
        py_sig_kp = sig_prov.keygen()
        ctx = spec.signature.manifest_context.encode("utf-8") if spec.signature.supports_context else b""
        py_msg = b"python-to-browser-interop-msg" if spec.signature.supports_context else spec.signature.manifest_context.encode("utf-8") + b"python-to-browser-interop-msg"
        py_sig = sig_prov.sign(KeyRef(sig_prov.algorithm, _secret=py_sig_kp.private_key), py_msg, ctx=ctx)

        py_to_browser[suite_id] = {
            "kem_sk": item["kem_sk"],
            "info_b64": base64.b64encode(info).decode("ascii"),
            "dek_b64": base64.b64encode(py_dek).decode("ascii"),
            "wrapped_dek_b64": base64.b64encode(py_enc + py_ct).decode("ascii"),
            "sig_pk_b64": base64.b64encode(py_sig_kp.public_key).decode("ascii"),
            "msg_b64": base64.b64encode(py_msg).decode("ascii"),
            "ctx_b64": base64.b64encode(ctx).decode("ascii"),
            "sig_b64": base64.b64encode(py_sig).decode("ascii"),
        }
        print(f"[PASS] {suite_id} Browser -> Python (fpr, AAD, info, HPKE open, manifest verify)")

    out_path.write_text(json.dumps(py_to_browser, indent=2), encoding="utf-8")
    print(f"Wrote Python->Browser bundle to {out_path}")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
