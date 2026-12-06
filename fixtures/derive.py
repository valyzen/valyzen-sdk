"""Derive the re-signed shared fixtures from the live sandbox pair.

``v02/sandbox-{receipt,log}.json`` came unchanged from a local valyzen-gateway
(memory store, ephemeral signing key ``ephemeral-test``) driven by
``valyzen try``; the log is the ``log`` of ``GET /v1/sessions/{id}`` after the
agreement. This script makes two variants that need a new signature, each with
a freshly generated key whose private half is thrown away:

* ``v02/short-*``: the signed ``chain_length`` is one less than the log, so the
  log is longer than the signed chain.
* ``v01/tail-*``: the v0.2 fields are removed from the signed session, as a 0.1
  gateway signs it.

The agree envelope carries the signed metadata and the signature, so it is
rebuilt too; it is the last envelope, so no link changes.

    uv run --project python python fixtures/derive.py
"""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
from typing import Any

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
V02_FIELDS = (
    "receipt_version",
    "chain_length",
    "genesis_hash",
    "agree_message_id",
    "agreed_at",
    "next_step",
)


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def resign(receipt: dict[str, Any], log: list[dict[str, Any]], kid: str) -> None:
    key = Ed25519PrivateKey.generate()
    header = {"alg": "EdDSA", "b64": False, "crit": ["b64"], "kid": kid}
    protected = b64u(rfc8785.dumps(header))
    signature = key.sign(protected.encode() + b"." + rfc8785.dumps(receipt["signed_payload"]))
    x = b64u(key.public_key().public_bytes_raw())
    receipt["artifact"] = {"protected": protected, "signature": b64u(signature)}
    receipt["jwks"] = {
        "keys": [{"x": x, "kty": "OKP", "crv": "Ed25519", "kid": kid, "alg": "EdDSA", "use": "sig"}]
    }
    agree = log[-1]["payload"]
    agree["session_metadata"] = copy.deepcopy(receipt["signed_payload"]["session"])
    agree["agreement_artifact"] = copy.deepcopy(receipt["artifact"])


def write(name: str, value: Any) -> None:
    (HERE / name).write_text(json.dumps(value, indent=2) + "\n")


def main() -> None:
    receipt = json.loads((HERE / "v02/sandbox-receipt.json").read_text())
    log = json.loads((HERE / "v02/sandbox-log.json").read_text())

    short, short_log = copy.deepcopy(receipt), copy.deepcopy(log)
    short["signed_payload"]["session"]["chain_length"] -= 1
    resign(short, short_log, "fixture-short-v02")
    write("v02/short-receipt.json", short)
    write("v02/short-log.json", short_log)

    tail, tail_log = copy.deepcopy(receipt), copy.deepcopy(log)
    for name in V02_FIELDS:
        tail["signed_payload"]["session"].pop(name, None)
    tail["receipt_version"] = "0.1"
    resign(tail, tail_log, "fixture-v01")
    write("v01/tail-receipt.json", tail)
    write("v01/tail-log.json", tail_log)


if __name__ == "__main__":
    main()
