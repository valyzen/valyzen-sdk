"""Helpers shared by the receipt tests: fixtures and re-signing."""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from valyzen.keys import ArbiterKey
from valyzen.receipt import canonical_bytes

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"


def load(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text())


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def resign(
    receipt: dict[str, Any],
    log: list[dict[str, Any]] | None = None,
    kid: str = "ed25519-test-fixture",
    key: Ed25519PrivateKey | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]] | None, Ed25519PrivateKey]:
    """Re-sign ``signed_payload`` as the arbiter does; rebuild the agree envelope."""
    key = key or Ed25519PrivateKey.generate()
    header = {"alg": "EdDSA", "b64": False, "crit": ["b64"], "kid": kid}
    protected = b64u(canonical_bytes(header))
    out = copy.deepcopy(receipt)
    signature = key.sign(protected.encode() + b"." + canonical_bytes(out["signed_payload"]))
    out["artifact"] = {"protected": protected, "signature": b64u(signature)}
    x = b64u(key.public_key().public_bytes_raw())
    out["jwks"] = {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": x}]}
    new_log = copy.deepcopy(log) if log is not None else None
    if new_log:
        agree = new_log[-1]["payload"]
        agree["session_metadata"] = copy.deepcopy(out["signed_payload"]["session"])
        agree["agreement_artifact"] = copy.deepcopy(out["artifact"])
    return out, new_log, key


def trust(
    receipt: dict[str, Any], mode: str = "test", retired_at: str | None = None
) -> dict[str, ArbiterKey]:
    """Pin the receipt's own embedded key, as a caller with a staging gateway would."""
    jwk = receipt["jwks"]["keys"][0]
    return {jwk["kid"]: ArbiterKey(jwk["x"], "the local test arbiter", mode, retired_at)}  # type: ignore[arg-type]


def check(result: Any, check_id: str) -> Any:
    return next(c for c in result.checks if c.id == check_id)
