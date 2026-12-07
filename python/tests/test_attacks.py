"""The independent verifier's reproducers (fixtures/mint_attacks.py), as permanent tests.

js/test/attacks.test.ts runs the same cases; both must give ``expect_ok``.
Verification must never raise, for any receipt input.
"""

from __future__ import annotations

import gzip
import json
from typing import Any

import pytest
from _support import FIXTURES, load

from valyzen import verify_receipt
from valyzen.keys import ArbiterKey

CASES: dict[str, dict[str, Any]] = json.loads(
    gzip.decompress((FIXTURES / "attacks.json.gz").read_bytes())
)["cases"]


def run(case: dict[str, Any]) -> Any:
    receipt = json.loads(case["receipt_text"])
    log = json.loads(case["log_text"]) if "log_text" in case else None
    trusted = {
        kid: ArbiterKey(k["x"], k["label"], k["mode"], k.get("retired_at"))
        for kid, k in case["trusted"].items()
    }
    return verify_receipt(
        receipt,
        log=log,
        trusted_keys=trusted,
        allow_test=case["allow_test"],
        partial=case["partial"],
    )


@pytest.mark.parametrize("name", sorted(CASES))
def test_verifier_reproducer(name: str) -> None:
    result = run(CASES[name])
    failing = [(c.id, c.detail) for c in result.checks if not c.ok and not c.skipped]
    assert result.ok is CASES[name]["expect_ok"], failing


def _nest(depth: int) -> Any:
    value: Any = []
    for _ in range(depth):
        value = [value]
    return value


@pytest.mark.parametrize("depth", [33, 600, 5000, 200_000])
@pytest.mark.parametrize("where", ["settlement", "handoff"])
def test_fr_sdk_003_deep_unsigned_fields_never_raise_and_never_change_ok(
    where: str, depth: int
) -> None:
    receipt = load("dev-receipt.json")
    receipt["hosted"][where] = _nest(depth)
    result = verify_receipt(receipt, allow_test=True)
    assert result.ok
    if where == "settlement":
        assert result.settlement is not None
        assert result.settlement["data"] is None
        assert result.settlement["shown"] == "present, too large or deep to show"


def test_fr_sdk_003_a_wide_settlement_is_not_copied_whole() -> None:
    receipt = load("dev-receipt.json")
    receipt["hosted"]["settlement"] = {f"k{i}": "v" * 100 for i in range(20_000)}
    result = verify_receipt(receipt, allow_test=True)
    assert result.ok and result.settlement["data"] is None


def test_fr_sdk_003_a_small_settlement_is_copied_as_data() -> None:
    receipt = load("dev-receipt.json")
    receipt["hosted"]["settlement"] = {"a": {"b": [1, 2, {"c": None}]}}
    result = verify_receipt(receipt, allow_test=True)
    assert result.settlement == {
        "signed": False,
        "evidence": "merchant_reported",
        "data": {"a": {"b": [1, 2, {"c": None}]}},
    }


@pytest.mark.parametrize("where", ["signed_payload", "final_terms", "jwks", "artifact", "log"])
def test_verification_never_raises_on_200k_deep_input(where: str) -> None:
    receipt, log = load("v02/sandbox-receipt.json"), load("v02/sandbox-log.json")
    deep = _nest(200_000)
    if where == "log":
        log[3]["payload"]["x"] = deep
    elif where in ("signed_payload", "final_terms"):
        receipt[where]["deep"] = deep
    else:
        receipt[where]["deep"] = deep
    result = verify_receipt(receipt, log=log, allow_test=True)
    assert result.ok is False


class _Hostile(dict):  # type: ignore[type-arg]
    def get(self, *_a: Any, **_k: Any) -> Any:
        raise RuntimeError("boom")


def test_an_unexpected_error_becomes_a_malformed_receipt_not_an_exception() -> None:
    result = verify_receipt(_Hostile(state="agreed"))
    assert result.ok is False
    assert [c.id for c in result.checks] == ["receipt"]
    assert "malformed" in result.checks[0].detail


def test_canonical_bytes_match_the_shared_differential_set() -> None:
    """fixtures/canonical.json.gz: the JS suite checks its canonicalize on the same set."""
    import rfc8785

    from valyzen.receipt import canonical_bytes

    cases = json.loads(gzip.decompress((FIXTURES / "canonical.json.gz").read_bytes()))
    assert len(cases) > 3000
    for case in cases:
        try:
            got: str | None = canonical_bytes(json.loads(case["text"])).decode("utf-8")
        except (rfc8785.CanonicalizationError, RecursionError):
            got = None
        assert got == case["canon"], case["text"][:200]
