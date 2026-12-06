"""FR-SDK-001: the pinned keys match the gateways that sign today."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from _support import check, load, resign, trust

from valyzen import verify_receipt
from valyzen.keys import ARBITER_KEYS, ArbiterKey, signer_of

ROOT = Path(__file__).resolve().parents[2]


def shared() -> dict[str, ArbiterKey]:
    keys = json.loads((ROOT / "fixtures" / "arbiter-keys.json").read_text())["keys"]
    return {
        k["kid"]: ArbiterKey(k["x"], k["label"], k["mode"], retired_at=k["retired_at"])
        for k in keys
    }


def test_fr_sdk_001_python_pins_exactly_the_shared_key_list() -> None:
    assert dict(ARBITER_KEYS) == shared()


def test_fr_sdk_001_the_current_prod_keys_are_pinned_and_live() -> None:
    live = ARBITER_KEYS["ed25519-28dbcfef3eb77202"]
    test = ARBITER_KEYS["ed25519-779a790e0b53210b"]
    assert live.x == "xbfOLZLp1vhsCpEnVlC9bXVbbQV-esffE0Y4BCR391Y" and live.mode == "live"
    assert test.x == "BiXZSmi3hwsiTWMbopIO4yeKDnnokb6LyvwbKst0Gg8" and test.mode == "test"
    assert live.retired_at is None and test.retired_at is None


def test_fr_sdk_001_the_old_production_account_keys_are_kept_but_retired() -> None:
    for kid in ("ed25519-28860223a6941457", "ed25519-0190292b036517a6"):
        assert ARBITER_KEYS[kid].retired_at == "2026-11-25T00:00:00Z"
    assert ARBITER_KEYS["ed25519-2f3286feb69fb953"].retired_at is None


def test_fr_sdk_001_js_pins_the_same_keys_as_python() -> None:
    """Parse js/src/keys.ts so a key added in one language only fails here too."""
    source = (ROOT / "js" / "src" / "keys.ts").read_text()
    entries = re.findall(r"\['(ed25519-[0-9a-f]+)',\s*\{([^}]*)\}\]", source)
    parsed = {}
    for kid, body in entries:
        fields = dict(re.findall(r"(\w+):\s*'([^']*)'", body))
        parsed[kid] = ArbiterKey(
            fields["x"], fields["label"], fields["mode"], retired_at=fields.get("retiredAt")
        )
    assert parsed == shared()


# --- retired keys ---------------------------------------------------------

AGREED_AT = "2026-12-06T02:06:56Z"  # signed in fixtures/v02/sandbox-receipt.json


@pytest.mark.parametrize(
    ("retired_at", "ok"),
    [
        ("2027-01-01T00:00:00Z", True),  # retired after the signed signing time
        ("2026-12-06T02:06:57Z", True),
        (AGREED_AT, False),  # at retirement: no longer signs
        ("2026-12-06T02:06:55Z", False),
        ("2026-11-25T00:00:00Z", False),
        ("2026-12-06T03:06:56+01:00", False),  # the same instant with an offset
        ("not a time", False),
    ],
)
def test_fr_sdk_001_a_retired_key_only_counts_for_receipts_signed_before_it_retired(
    retired_at: str, ok: bool
) -> None:
    receipt = load("v02/sandbox-receipt.json")
    assert receipt["signed_payload"]["session"]["agreed_at"] == AGREED_AT
    result = verify_receipt(
        receipt, trusted_keys=trust(receipt, retired_at=retired_at), allow_test=True
    )
    assert result.ok is ok
    assert check(result, "signer").ok is ok
    assert "retired" in check(result, "signer").detail


def test_fr_sdk_001_a_v02_receipt_without_a_signed_agreed_at_fails_on_a_retired_key() -> None:
    receipt = load("v02/sandbox-receipt.json")
    del receipt["signed_payload"]["session"]["agreed_at"]
    receipt, _, _ = resign(receipt)
    result = verify_receipt(
        receipt, trusted_keys=trust(receipt, retired_at="2030-01-01T00:00:00Z"), allow_test=True
    )
    assert not result.ok and "a 0.2 receipt must sign agreed_at" in check(result, "signer").detail


def test_fr_sdk_001_the_unsigned_agreed_at_cannot_rescue_a_retired_key() -> None:
    receipt = load("v02/sandbox-receipt.json")
    receipt["agreed_at"] = "2020-01-01T00:00:00Z"  # top level: not signed
    receipt["hosted"]["agreed_at"] = "2020-01-01T00:00:00Z"
    result = verify_receipt(
        receipt, trusted_keys=trust(receipt, retired_at="2026-11-25T00:00:00Z"), allow_test=True
    )
    assert not result.ok


def test_fr_sdk_001_a_01_receipt_on_a_retired_key_passes_with_a_note() -> None:
    receipt = load("v01/tail-receipt.json")
    result = verify_receipt(
        receipt, trusted_keys=trust(receipt, retired_at="2026-11-25T00:00:00Z"), allow_test=True
    )
    signer = check(result, "signer")
    assert result.ok and signer.ok
    assert "retired" in signer.detail and "not signed" in signer.detail
    assert any("retired" in n for n in result.notes)


def test_fr_sdk_001_the_old_prod_live_key_is_retired_in_the_default_pins() -> None:
    jwks = {
        "keys": [
            {
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": "ed25519-28860223a6941457",
                "x": "wd270_PgIwLChz_kk9_wHgG26cb70_muCjnbN8WrkeE",
            }
        ]
    }
    signer = signer_of("ed25519-28860223a6941457", jwks)
    assert signer.kind == "arbiter" and signer.retired_at == "2026-11-25T00:00:00Z"
