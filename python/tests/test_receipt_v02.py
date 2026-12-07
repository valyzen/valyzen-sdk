"""FR-SDK-002/003 beyond the shared cases: Python-only inputs and exhaustive edits."""

from __future__ import annotations

import copy
from typing import Any

import pytest
from _support import check, load, trust

from valyzen import verify_receipt


def sandbox() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    return load("v02/sandbox-receipt.json"), load("v02/sandbox-log.json")


def verify(receipt: dict[str, Any], log: Any, **kw: Any) -> Any:
    return verify_receipt(receipt, log=log, trusted_keys=trust(receipt), allow_test=True, **kw)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), 2**60, {1, 2}, object()])
def test_fr_sdk_002_a_non_canonicalisable_envelope_fails_cleanly(value: Any) -> None:
    receipt, log = sandbox()
    log[4]["payload"]["x"] = value
    result = verify(receipt, log)
    assert not result.ok
    assert check(result, "chain").detail == "an envelope is not canonicalisable"


@pytest.mark.parametrize("log", [None, (), [], "", b"x", 7, {"type": "session.agree"}, [None]])
def test_fr_sdk_002_odd_logs_never_raise(log: Any) -> None:
    receipt, _ = sandbox()
    result = verify(receipt, log)
    chain = check(result, "chain")
    assert chain.skipped if log is None else not chain.ok


def test_fr_sdk_002_a_tuple_log_is_a_log() -> None:
    receipt, log = sandbox()
    assert verify(receipt, tuple(log)).ok


def _edits(log: list[dict[str, Any]]) -> list[tuple[str, list[dict[str, Any]]]]:
    """Every single-field change to every envelope (top level and payload)."""
    out = []
    for i, envelope in enumerate(log):
        for key in envelope:
            for value in ("X", None):
                edited = copy.deepcopy(log)
                edited[i][key] = value
                out.append((f"{i}.{key}={value}", edited))
            dropped = copy.deepcopy(log)
            del dropped[i][key]
            out.append((f"{i}.{key} deleted", dropped))
        for key in envelope.get("payload") or {}:
            edited = copy.deepcopy(log)
            edited[i]["payload"][key] = "X"
            out.append((f"{i}.payload.{key}=X", edited))
        extra = copy.deepcopy(log)
        extra[i]["extra"] = 1
        out.append((f"{i}.extra added", extra))
    return out


# The reference (valyzen-gateway verify_chain_v02) binds the agree envelope's
# type, prev_hash, payload fields, sender, session_id and (v0.2) message_id,
# timestamp and next_step. It does not compare the agree envelope's own
# oanp_version or refuse extra fields, and this port matches it. Nothing signed
# changes meaning through those, but the gap is pinned here so it is a decision.
REFERENCE_GAP = {
    "12.oanp_version=X",
    "12.oanp_version=None",
    "12.oanp_version deleted",
    "12.extra added",
}


@pytest.mark.parametrize("partial", [False, True])
def test_fr_sdk_002_every_signed_field_of_every_envelope_is_bound(partial: bool) -> None:
    receipt, log = sandbox()
    assert verify(receipt, log, partial=partial).ok
    passed = {name for name, edited in _edits(log) if verify(receipt, edited, partial=partial).ok}
    assert passed == REFERENCE_GAP


def test_fr_sdk_002_full_mode_needs_every_envelope_partial_says_how_many() -> None:
    receipt, log = sandbox()
    for k in range(1, len(log) - 1):
        assert not verify(receipt, log[k:]).ok
        result = verify(receipt, log[k:], partial=True)
        assert result.ok
        assert f"partial: the last {len(log) - k} of {len(log)}" in check(result, "chain").detail


def test_fr_sdk_002_the_signed_chain_length_is_required_for_v02() -> None:
    from _support import resign

    receipt, log = sandbox()
    del receipt["signed_payload"]["session"]["chain_length"]
    receipt, log, _ = resign(receipt, log)
    result = verify(receipt, log)
    assert not result.ok and "chain_length is missing" in check(result, "chain").detail


def test_fr_sdk_003_settlement_is_copied_as_data_and_never_changes_ok() -> None:
    receipt, log = sandbox()
    baseline = verify(receipt, log)
    receipt["hosted"]["settlement"] = {"order_id": "A-1", "line_amount_minor": 39982}
    result = verify(receipt, log)
    assert result.ok is baseline.ok is True
    assert result.settlement == {
        "signed": False,
        "evidence": "merchant_reported",
        "data": {"order_id": "A-1", "line_amount_minor": 39982},
    }
    receipt["hosted"]["settlement"]["order_id"] = "changed later"
    assert result.settlement["data"]["order_id"] == "A-1"


def test_fr_sdk_003_a_handoff_is_noted_as_unsigned_without_its_contents() -> None:
    receipt, log = sandbox()
    receipt["hosted"]["handoff"] = {"code": "SECRET-DISCOUNT"}
    result = verify(receipt, log)
    assert result.ok
    assert any("hand-off" in n for n in result.notes)
    assert not any("SECRET" in n for n in result.notes)


def test_fr_sdk_002_rule_9_receipt_version_and_the_merchant_only_note() -> None:
    receipt, log = sandbox()
    result = verify(receipt, log)
    assert result.receipt_version == "0.2"
    assert "merchant verified; the buyer set no private limit" in result.notes
    unsigned = verify_receipt({"state": "closed"})
    assert unsigned.receipt_version is None and unsigned.settlement is None
