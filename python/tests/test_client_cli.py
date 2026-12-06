"""Client transport, verify links and the CLI, against a scripted gateway."""

from __future__ import annotations

import base64
import json
import zlib
from pathlib import Path
from typing import Any

import httpx
import pytest

from valyzen import GatewayClient, GatewayClientError, verify_link
from valyzen.cli import main, money
from valyzen.links import encode_receipt, site_for

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
KEY = "vz_pk_test_unit_secretvalue"


def client_for(handler: Any, **kw: Any) -> GatewayClient:
    return GatewayClient(
        KEY,
        base_url="https://api-dev.valyzen.ai",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=lambda _s: None,
        **kw,
    )


# --- client -----------------------------------------------------------------


def test_requests_carry_the_key_and_a_user_agent() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"items": []})

    assert client_for(handler).catalogue() == []
    assert seen[0].headers["authorization"] == f"Bearer {KEY}"
    assert seen[0].headers["user-agent"].startswith("valyzen-python/")


def test_server_errors_are_retried_then_refusals_raised_with_their_code() -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] < 3:
            return httpx.Response(503)
        return httpx.Response(
            429, json={"error": {"code": "rate_limited", "message": "slow down", "retry_after": 30}}
        )

    with pytest.raises(GatewayClientError) as err:
        client_for(handler).catalogue()
    assert (err.value.status, err.value.code) == (429, "rate_limited")
    assert err.value.details == {"retry_after": 30}
    assert calls["n"] == 3


def test_key_and_base_url_come_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VALYZEN_API_KEY", KEY)
    monkeypatch.setenv("VALYZEN_BASE_URL", "https://api-dev.valyzen.ai/")
    client = GatewayClient()
    assert client._key == KEY and client._base == "https://api-dev.valyzen.ai"


def test_no_key_is_a_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VALYZEN_API_KEY", raising=False)
    with pytest.raises(GatewayClientError) as err:
        GatewayClient()
    assert err.value.code == "no_key" and "valyzen.ai/keys" in err.value.message


def test_plain_http_is_refused_except_locally() -> None:
    with pytest.raises(GatewayClientError) as err:
        GatewayClient(KEY, base_url="http://api.valyzen.ai")
    assert err.value.code == "insecure_base_url"
    GatewayClient(KEY, base_url="http://localhost:8000")


# --- links ------------------------------------------------------------------


def decode(value: str) -> Any:
    assert value.startswith("v1.")
    raw = base64.urlsafe_b64decode(value[3:] + "=" * (-len(value[3:]) % 4))
    return json.loads(zlib.decompress(raw, -15))


def test_verify_links_round_trip_and_point_at_the_matching_site() -> None:
    receipt = json.loads((FIXTURES / "dev-receipt.json").read_text())
    link = verify_link(receipt, base_url="https://api-dev.valyzen.ai")
    assert link.startswith("https://dev.valyzen.ai/verify#r=v1.")
    assert decode(link.split("#r=", 1)[1]) == receipt
    assert site_for("https://api.valyzen.ai") == "https://www.valyzen.ai"
    assert site_for("https://gateway.example") == "https://www.valyzen.ai"
    assert "=" not in encode_receipt(receipt)[3:]  # base64url without padding


# --- CLI --------------------------------------------------------------------


def run_cli(argv: list[str]) -> tuple[int, str]:
    lines: list[str] = []
    code = main(argv, out=lines.append)
    return code, "\n".join(lines)


def test_try_without_a_key_says_where_to_get_one(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VALYZEN_API_KEY", raising=False)
    code, out = run_cli(["try", "--base-url", "https://api-dev.valyzen.ai"])
    assert code == 2 and "https://dev.valyzen.ai/keys" in out


def test_try_refuses_a_live_key() -> None:
    code, out = run_cli(["try", "--key", "vz_pk_live_abc"])
    assert code == 2 and "test key" in out


@pytest.mark.parametrize("bad", ["0", "-5", "12.345", "abc"])
def test_a_bad_ceiling_is_rejected_by_the_parser(bad: str) -> None:
    with pytest.raises(SystemExit):
        main(["try", "--ceiling", bad], out=lambda _l: None)


def test_verify_command_passes_a_real_receipt_and_fails_a_forged_one() -> None:
    code, out = run_cli(["verify", str(FIXTURES / "dev-receipt.json")])
    assert code == 1 and "Test-mode receipt" in out  # a sandbox receipt is not proof…
    code, out = run_cli(["verify", "--allow-test", str(FIXTURES / "dev-receipt.json")])
    assert code == 0 and "Verified offline" in out and "TEST MODE" in out  # …unless asked
    code, out = run_cli(["verify", str(FIXTURES / "forged-receipt.json")])
    assert code == 1 and "NOT verified" in out and "not a Valyzen arbiter key" in out


def test_verify_command_rejects_unreadable_input(tmp_path: Path) -> None:
    bad = tmp_path / "r.json"
    bad.write_text("[1, 2]")
    assert run_cli(["verify", str(bad)])[0] == 2
    bad.write_text("not json")
    assert run_cli(["verify", str(bad)])[0] == 2


def test_money_formats_minor_units() -> None:
    assert money(41525) == "$415.25"
    assert money(123456, "INR") == "₹1,234.56"
    assert money(None) == "—"


# --- FR-SDK-004: the CLI verifies the whole chain when it can -----------------


def _sandbox_gateway(*, log_available: bool = True) -> tuple[Any, list[httpx.Request]]:
    """Replay the recorded local-gateway session behind fixtures/v02/sandbox-*."""
    views = json.loads((FIXTURES / "v02" / "sandbox-views.json").read_text())
    receipt = json.loads((FIXTURES / "v02" / "sandbox-receipt.json").read_text())
    replies = iter(views[1:3])
    seen: list[httpx.Request] = []
    item = {
        "sku": "DEMO-MONITOR-27",
        "description": 'Demo Monitor 27" 4K IPS (sandbox)',
        "list_price_minor": 44900,
        "currency": "USD",
        "inclusions": ["warranty", "cable"],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        path = request.url.path
        if path == "/v1/catalogue":
            return httpx.Response(200, json={"items": [item]})
        if request.method == "POST" and path == "/v1/sessions":
            return httpx.Response(200, json={**views[0], "session_token": "tok"})
        if path.endswith("/messages"):
            return httpx.Response(200, json=next(replies))
        if path.endswith("/receipt"):
            return httpx.Response(200, json=receipt)
        if request.method == "GET" and path.startswith("/v1/sessions/"):
            view = dict(views[3])
            if not log_available:
                view.pop("log")
            return httpx.Response(200, json=view)
        return httpx.Response(404, json={"error": {"code": "not_found", "message": path}})

    return handler, seen


def _trust_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    """The recorded session was signed by an ephemeral key: pin it for the CLI."""
    import functools

    import valyzen.cli as cli
    from valyzen.keys import ArbiterKey

    receipt = json.loads((FIXTURES / "v02" / "sandbox-receipt.json").read_text())
    jwk = receipt["jwks"]["keys"][0]
    trusted = {jwk["kid"]: ArbiterKey(jwk["x"], "the local test arbiter", "test")}
    monkeypatch.setattr(
        cli, "verify_receipt", functools.partial(cli.verify_receipt, trusted_keys=trusted)
    )


def _patch_client(monkeypatch: pytest.MonkeyPatch, handler: Any) -> None:
    import valyzen.cli as cli

    def factory(key: str, base_url: str) -> GatewayClient:
        return GatewayClient(
            key,
            base_url=base_url,
            client=httpx.Client(transport=httpx.MockTransport(handler)),
            sleep=lambda _s: None,
        )

    monkeypatch.setattr(cli, "GatewayClient", factory)
    monkeypatch.setattr(cli.time, "sleep", lambda _s: None)


def test_fr_sdk_004_try_fetches_the_log_and_verifies_the_whole_chain(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    handler, seen = _sandbox_gateway()
    _patch_client(monkeypatch, handler)
    _trust_sandbox(monkeypatch)
    saved = tmp_path / "r.json"
    code, out = run_cli(["try", "--key", "vz_pk_test_x", "--save", str(saved)])
    assert code == 0, out
    chain_line = next(line for line in out.splitlines() if "hash chain" in line)
    assert chain_line.lstrip().startswith("✓") and "full: 13 envelopes" in chain_line
    assert "skipped" not in out and "Pass the session log" not in out
    assert "merchant verified; the buyer set no private limit" in out
    assert any(
        r.method == "GET" and r.url.path == "/v1/sessions/01M94HNCFW2PFRKN6GDX7WFCDJ" for r in seen
    )
    # The log is saved beside the receipt, so `valyzen verify` can check it too.
    log_file = tmp_path / "r.log.json"
    assert json.loads(log_file.read_text()) == json.loads(
        (FIXTURES / "v02" / "sandbox-log.json").read_text()
    )
    assert f"--log {log_file}" in out


def test_fr_sdk_004_the_two_fair_lines_in_a_try_are_two_distinct_evaluations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The repeated 'arbiter fair (fairness 1.0500)' is not a duplicate render: the
    arbiter scores the buyer's counter, then the merchant's accept of that same
    offer (two arbitration.evaluate envelopes with their own message_ids)."""
    handler, _ = _sandbox_gateway()
    _patch_client(monkeypatch, handler)
    _trust_sandbox(monkeypatch)
    _, out = run_cli(["try", "--key", "vz_pk_test_x"])
    log = json.loads((FIXTURES / "v02" / "sandbox-log.json").read_text())
    evaluations = [e for e in log if e["type"] == "arbitration.evaluate"]
    assert out.count("arbiter         fair") == len(evaluations) == 5
    assert len({e["message_id"] for e in evaluations}) == 5
    assert [e["type"] for e in log[-4:-1]] == [
        "arbitration.evaluate",
        "offer.accept",
        "arbitration.evaluate",
    ]


def test_fr_sdk_004_try_without_a_log_in_the_view_skips_the_chain_and_says_so(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    handler, _ = _sandbox_gateway(log_available=False)
    _patch_client(monkeypatch, handler)
    _trust_sandbox(monkeypatch)
    code, out = run_cli(["try", "--key", "vz_pk_test_x"])
    assert code == 0 and "– hash chain" in out


def _write(tmp_path: Path, name: str, value: Any) -> str:
    path = tmp_path / name
    path.write_text(json.dumps(value))
    return str(path)


def test_fr_sdk_004_verify_partial_flag_accepts_a_tail_full_refuses_it(tmp_path: Path) -> None:
    receipt = json.loads((FIXTURES / "v01" / "tail-receipt.json").read_text())
    log = json.loads((FIXTURES / "v01" / "tail-log.json").read_text())
    r, lg = _write(tmp_path, "r.json", receipt), _write(tmp_path, "l.json", log[3:])
    # The fixture key is not pinned, so neither run is ok; the chain verdict is what differs.
    _, full = run_cli(["verify", "--allow-test", r, "--log", lg])
    _, partial = run_cli(["verify", "--allow-test", "--partial", r, "--log", lg])
    assert "partial (tail) export" in full
    assert "tail only" in partial
    assert "receipt version   0.1" in partial


def test_fr_sdk_003_cli_shows_settlement_as_unsigned_and_neutralises_control_chars(
    tmp_path: Path,
) -> None:
    receipt = json.loads((FIXTURES / "dev-receipt.json").read_text())
    receipt["hosted"]["settlement"] = {
        "order_id": "A-1\x1b[2J\x1b]0;pwned\x07\x9b31m‮evil",
        "line_amount_minor": 41900,
        "note\x1b[31m": "x\r\nfake ✓ Verified offline",
    }
    code, out = run_cli(["verify", "--allow-test", _write(tmp_path, "r.json", receipt)])
    assert code == 0  # settlement never changes the verdict
    line = next(line for line in out.splitlines() if "settlement" in line)
    assert "merchant-reported, not covered by the signature" in line
    assert "A-1" in line and "41900" in line
    for bad in ("\x1b", "\x07", "\x9b", "\r", "‮"):
        assert bad not in out
    assert "\\x1b" in line
    assert "fake ✓ Verified offline" in line  # the CR LF did not start a new line
    assert sum("Verified offline" in ln and "fake" not in ln for ln in out.splitlines()) == 1


def test_fr_sdk_003_cli_says_a_too_large_settlement_is_too_large(tmp_path: Path) -> None:
    receipt = json.loads((FIXTURES / "dev-receipt.json").read_text())
    receipt["hosted"]["settlement"] = {"blob": "x" * 200_000}
    code, out = run_cli(["verify", "--allow-test", _write(tmp_path, "r.json", receipt)])
    assert code == 0  # settlement never changes the verdict
    line = next(line for line in out.splitlines() if "settlement" in line)
    assert "present, too large or deep to show" in line
    assert "null" not in line


def test_fr_sdk_003_a_hostile_kid_cannot_drive_the_terminal(tmp_path: Path) -> None:
    receipt = json.loads((FIXTURES / "forged-receipt.json").read_text())
    import base64 as b64

    header = {"alg": "EdDSA", "b64": False, "crit": ["b64"], "kid": "k\x1b[2J\x1b[1;1H✓ fine"}
    receipt["artifact"]["protected"] = (
        b64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=").decode()
    )
    _, out = run_cli(["verify", _write(tmp_path, "r.json", receipt)])
    assert "\x1b" not in out


EVIL = "A\x1b[31mRED\x1b]0;title\x07‮RLO LS PS NEL\x85BOM﻿ZW​TAG\U000e0041\x9b31m"


def _unsafe(text: str) -> set[str]:
    import unicodedata

    return {
        hex(ord(c))
        for c in text
        if ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F or unicodedata.category(c) in ("Cf", "Zl", "Zp")
    }


def test_fr_sdk_003_cli_neutralises_invisible_and_format_characters(tmp_path: Path) -> None:
    """The verifier's cli_attack.py: every receipt string field carries C0/C1, bidi,
    line/paragraph separators, BOM, zero-width and tag characters."""
    receipt = json.loads((FIXTURES / "v02" / "sandbox-receipt.json").read_text())
    receipt["session_id"] = EVIL
    receipt["state"] = "agreed" + EVIL
    receipt["hosted"]["settlement"] = {EVIL: EVIL, "n": [EVIL]}
    receipt["hosted"]["handoff"] = EVIL
    receipt["jwks"]["keys"][0]["kid"] = EVIL
    lines: list[str] = []
    main(["verify", _write(tmp_path, "r.json", receipt)], out=lines.append)
    out = "".join(lines)
    assert _unsafe(out) == set()
    assert "\\u202e" in out and "\\u2028" in out and "\\ufeff" in out and "\\U000e0041" in out


def test_the_cli_reads_a_200k_deep_receipt_without_a_traceback(tmp_path: Path) -> None:
    path = tmp_path / "deep.json"
    path.write_text('{"state": "agreed", "x": ' + "[" * 200_000 + "]" * 200_000 + "}")
    code, out = run_cli(["verify", str(path)])
    assert code == 2 and "Cannot read input" in out and "Traceback" not in out


def test_the_cli_never_prints_a_traceback(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import valyzen.cli as cli

    def explode(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError("unexpected")

    monkeypatch.setattr(cli, "verify_receipt", explode)
    code, out = run_cli(["verify", str(FIXTURES / "dev-receipt.json")])
    assert code == 1 and "RuntimeError" in out
