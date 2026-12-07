"""FR-SDK-002/003: the shared verdicts in fixtures/cases.json (attack list 1-10).

js/test/shared.test.ts runs the same cases; both suites must agree on each.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest
from _support import load

from valyzen import commit, verify_receipt
from valyzen.keys import ARBITER_KEYS, ArbiterKey

CASES: list[dict[str, Any]] = load("cases.json")["cases"]


def _walk(root: Any, path: list[Any]) -> tuple[Any, Any]:
    node = root
    for step in path[:-1]:
        node = node[step]
    return node, path[-1]


def apply(op: dict[str, Any], receipt: dict[str, Any], log: Any) -> Any:
    kind = op["op"]
    if kind == "drop_first":
        return log[op["n"] :]
    if kind == "drop_last":
        return log[: -op["n"]]
    if kind == "insert_copy":
        log.insert(op["at"], copy.deepcopy(log[op["from"]]))
    elif kind == "swap":
        log[op["i"]], log[op["j"]] = log[op["j"]], log[op["i"]]
    elif kind == "replace_log":
        return copy.deepcopy(op["value"])
    elif kind == "chain_from_log":
        receipt["chain"] = {"head": commit(log[-1]), "length": len(log), "retention_days": 90}
    elif kind in ("set", "delete"):
        node, key = _walk(receipt if op["on"] == "receipt" else log, op["path"])
        if kind == "set":
            node[key] = copy.deepcopy(op["value"])
        else:
            del node[key]
    else:
        raise AssertionError(f"unknown op {kind}")
    return log


def trusted(case: dict[str, Any], receipt: dict[str, Any]) -> Any:
    spec = case.get("trust")
    if spec is None:
        return ARBITER_KEYS
    jwk = receipt["jwks"]["keys"][0]
    if spec == "embedded":
        return {jwk["kid"]: ArbiterKey(jwk["x"], "the local test arbiter", "test")}
    if spec.get("embedded"):
        return {
            jwk["kid"]: ArbiterKey(
                jwk["x"], "the local test arbiter", "test", retired_at=spec.get("retired_at")
            )
        }
    return {spec["kid"]: ArbiterKey(spec["x"], "the local test arbiter", "test")}


def run(case: dict[str, Any]) -> Any:
    receipt = load(case["receipt"])
    log = load(case["log"]) if case.get("log") else None
    for op in case.get("ops", []):
        log = apply(op, receipt, log)
    return verify_receipt(
        receipt,
        log=log,
        trusted_keys=trusted(case, receipt),
        allow_test=case.get("allow_test", False),
        partial=case.get("partial", False),
    )


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_fr_sdk_002_shared_case(case: dict[str, Any]) -> None:
    result = run(case)
    expect = case["expect"]
    by_id = {c.id: c for c in result.checks}
    assert result.ok is expect["ok"], [c.__dict__ for c in result.checks]
    if "chain_ok" in expect:
        chain = by_id["chain"]
        if expect["chain_ok"] == "skipped":
            assert chain.skipped
        else:
            assert not chain.skipped and chain.ok is expect["chain_ok"], chain.detail
    if "chain" in expect:
        assert expect["chain"] in by_id["chain"].detail
    if "signer_ok" in expect:
        assert by_id["signer"].ok is expect["signer_ok"]
    if "signer" in expect:
        assert expect["signer"] in by_id["signer"].detail
    if "mode_ok" in expect:
        assert by_id["mode"].ok is expect["mode_ok"]
    if "note" in expect:
        assert any(expect["note"] in n for n in result.notes), result.notes
    if "no_note" in expect:
        assert not any(expect["no_note"] in n for n in result.notes), result.notes
    if "receipt_version" in expect:
        assert result.receipt_version == expect["receipt_version"]
    if "settlement" in expect:
        if expect["settlement"] is None:
            assert result.settlement is None
        else:
            assert result.settlement is not None
            assert result.settlement["signed"] is False
            assert result.settlement["evidence"] == expect["settlement"]
