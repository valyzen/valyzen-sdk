"""Offline receipt verification. Never contacts the gateway.

A receipt is self-contained: ``artifact`` is a detached Ed25519 JWS (RFC 7797,
``b64: false``) over the RFC 8785 canonical bytes of ``signed_payload``, and
``jwks`` carries the key by ``kid``. The checks, in order:

* ``header``    the JWS header is EdDSA, detached, with a kid
* ``key``       an Ed25519 key with that kid is embedded in the receipt
* ``signature`` it verifies over the canonical signed payload
* ``signer``    that embedded key is a pinned Valyzen arbiter key (:mod:`valyzen.keys`)
                and, if that key is retired, the SIGNED signing time (v0.2
                ``agreed_at``) is before its retirement (FR-SDK-001)
* ``mode``      a test-mode (sandbox) key only counts with ``allow_test=True``
* ``terms``     ``final_terms`` and ``session_id`` equal what was signed
* ``chain``     with the session log, the receipt v0.2 verifier rules
                (FR-SDK-002, valyzen-docs ``core/gateway/sdks``): every envelope
                links to the one before; the one before the last is the signed
                chain head; the last is the ``session.agree`` the arbiter signed,
                byte for byte. Full mode (the default) also demands the signed
                genesis and the signed length; ``partial=True`` accepts a
                contiguous tail and says so. A 0.1 receipt signs no genesis or
                length, so it can only pass as a partial (tail) export.

Only signed fields are evidence: ``final_terms`` and the chain binding are read
from ``signed_payload``; the top-level ``chain`` is not signed and is never
compared. Verdicts, invariants, ``hosted.settlement`` and ``hosted.handoff``
are the gateway's report: :attr:`Verification.settlement` carries the
settlement as merchant-reported data that never affects ``ok`` (FR-SDK-003).
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from valyzen.keys import ARBITER_KEYS, ArbiterKey, Signer, signer_of

__all__ = ["Check", "Verification", "canonical_bytes", "commit", "verify_receipt"]

Status = Literal["valid", "invalid", "unverifiable", "unsigned"]

RECEIPT_VERSION = "0.2"
LEGACY_RECEIPT_VERSION = "0.1"
NO_BUYER_LIMIT = "merchant verified; the buyer set no private limit"


@dataclass(frozen=True)
class Check:
    id: str
    ok: bool
    detail: str
    skipped: bool = False


@dataclass(frozen=True)
class Verification:
    """``ok`` is True only for a receipt signed by a pinned Valyzen arbiter key
    whose terms match what was signed (and, given a log, whose chain holds)."""

    ok: bool
    status: Status
    kid: str | None
    signer: Signer
    checks: list[Check] = field(default_factory=list)
    #: The terms the arbiter signed: the only terms to act on.
    signed_terms: dict[str, Any] | None = None
    #: Information that never changes ``ok`` (a retired key on a 0.1 receipt, …).
    notes: list[str] = field(default_factory=list)
    #: ``signed_payload.session.receipt_version`` ("0.1" when absent); None unsigned.
    receipt_version: str | None = None
    #: ``hosted.settlement`` as merchant evidence, never proof: ``{"signed": False,
    #: "evidence": "merchant_reported", "data": <the raw fields>}``, or None.
    settlement: dict[str, Any] | None = None

    def __getitem__(self, key: str) -> Any:
        # Dict-style access for callers of the 0.0 gateway SDK.
        if key == "signature":
            return {"status": self.status, "kid": self.kid}
        if key == "checks":
            return [c.__dict__ for c in self.checks]
        return getattr(self, key)


#: Deepest nesting either SDK canonicalises (JS overflows its stack at a different depth
#: than Python, so both refuse at the same, explicit, bound).
MAX_DEPTH = 256
#: Numbers beyond this magnitude are refused. Python's rfc8785 refuses integers beyond it;
#: once JSON.parse has run, JS cannot tell 9007199254740993 (an integer that lost a digit)
#: from 1e308, so both SDKs refuse every number beyond it. Receipts carry money as integer
#: minor units and ratios as strings, so no receipt the gateway signs comes near it.
MAX_SAFE = 2**53 - 1
_SURROGATE = re.compile("[\ud800-\udfff]")


class _Uncanonical(rfc8785.CanonicalizationError):
    pass


def _check_canonical(value: Any) -> None:
    """Refuse what either SDK cannot canonicalise identically (iterative: no recursion)."""
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_DEPTH:
            raise _Uncanonical(f"nested deeper than {MAX_DEPTH}")
        if item is None or isinstance(item, bool):
            continue
        if isinstance(item, int):
            if abs(item) > MAX_SAFE:
                raise _Uncanonical("integer beyond 2^53 - 1")
        elif isinstance(item, float):
            if not math.isfinite(item) or abs(item) > MAX_SAFE:
                raise _Uncanonical("number beyond 2^53 - 1 or not finite")
        elif isinstance(item, str):
            if _SURROGATE.search(item):
                raise _Uncanonical("lone surrogate")
        elif isinstance(item, (list, tuple)):
            stack.extend((v, depth + 1) for v in item)
        elif isinstance(item, dict):
            for k, v in item.items():
                if not isinstance(k, str) or _SURROGATE.search(k):
                    raise _Uncanonical("object keys must be strings without lone surrogates")
                stack.append((v, depth + 1))
        else:
            raise _Uncanonical(f"unsupported type: {type(item).__name__}")


def canonical_bytes(value: Any) -> bytes:
    """RFC 8785 (JCS) canonical UTF-8 bytes.

    Raises :class:`rfc8785.CanonicalizationError` for NaN/Infinity, lone surrogates,
    non-string keys, nesting deeper than :data:`MAX_DEPTH` and any number whose
    magnitude exceeds 2^53 - 1: the same rules as the JS SDK's ``canonicalize``.
    """
    _check_canonical(value)
    return rfc8785.dumps(value)


def commit(value: Any) -> str:
    """``sha256:<hex>`` over the canonical bytes: the form the chain uses."""
    return "sha256:" + hashlib.sha256(canonical_bytes(value)).hexdigest()


_B64URL = re.compile(r"[A-Za-z0-9_-]*")


def _unb64url(text: str) -> bytes:
    """Strict base64url: its alphabet only, no padding, no whitespace (as the JS SDK)."""
    if not isinstance(text, str) or not _B64URL.fullmatch(text) or len(text) % 4 == 1:
        raise ValueError("not base64url")
    return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _header(protected: str) -> dict[str, Any] | None:
    try:
        text = _unb64url(protected).decode("utf-8")
        parsed = json.loads(text, parse_constant=_no_constant)
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None
    return parsed if isinstance(parsed, dict) else None


_RFC3339 = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]+)?"
    r"(Z|[+-][0-9]{2}:[0-9]{2})"
)


def _parse_time(value: Any) -> datetime | None:
    """A strict RFC 3339 timestamp, or None. Python 3.10's fromisoformat refuses ``Z``."""
    if not isinstance(value, str):
        return None
    m = _RFC3339.fullmatch(value)
    if not m:
        return None
    year, month, day, hour, minute, second = (int(g) for g in m.groups()[:6])
    fraction, zone = m.group(7), m.group(8)
    if year < 100:  # as the JS SDK, whose Date.UTC maps 0-99 to 1900-1999
        return None
    try:
        offset = timedelta(0)
        if zone != "Z":
            sign = -1 if zone[0] == "-" else 1
            offset = sign * timedelta(hours=int(zone[1:3]), minutes=int(zone[4:6]))
        micro = int((fraction[1:] + "000000")[:6]) if fraction else 0
        return datetime(year, month, day, hour, minute, second, micro, tzinfo=timezone(offset))
    except ValueError:
        return None


def _signer_check(signer: Signer, kid: str, session: Mapping[str, Any], notes: list[str]) -> Check:
    """FR-SDK-001: a pinned key, and if it is retired, signed before it retired."""
    if signer.kind != "arbiter":
        return Check(
            "signer",
            False,
            f"Key {kid} is not a Valyzen arbiter key: the signature proves only that "
            "whoever made this receipt signed it.",
        )
    who = f"Signed by {signer.label} ({signer.mode} key {kid})"
    retired_at = signer.retired_at
    if retired_at is None:
        return Check("signer", True, f"{who}.")
    version = session.get("receipt_version")
    if "agreed_at" not in session:
        if version == RECEIPT_VERSION:
            return Check(
                "signer",
                False,
                f"Key {kid} is retired since {retired_at}, and a 0.2 receipt must sign "
                "agreed_at; this one does not.",
            )
        if version not in (None, LEGACY_RECEIPT_VERSION):
            return Check(
                "signer",
                False,
                f"Key {kid} is retired since {retired_at}, and this receipt (version "
                f"{version!r}) signs no signing time to show it was signed before that.",
            )
        notes.append(
            f"Key {kid} is retired since {retired_at}; this 0.1 receipt's signing time is "
            "not signed, so nothing shows it was signed before the retirement."
        )
        return Check(
            "signer",
            True,
            f"{who}; the key is retired since {retired_at}, and this 0.1 receipt's signing "
            "time is not signed.",
        )
    agreed_at = session.get("agreed_at")
    agreed, retired = _parse_time(agreed_at), _parse_time(retired_at)
    if agreed is None or retired is None:
        return Check(
            "signer",
            False,
            f"Key {kid} is retired since {retired_at}, and the receipt has no valid signed "
            "signing time (agreed_at) to show it was signed before that.",
        )
    if agreed >= retired:
        return Check(
            "signer",
            False,
            f"Key {kid} was retired at {retired_at}, but the receipt was signed at "
            f"{agreed_at} (signed agreed_at): a retired key no longer signs.",
        )
    return Check(
        "signer",
        True,
        f"{who}, at {agreed_at} (signed), before the key was retired at {retired_at}.",
    )


def verify_receipt(
    receipt: Mapping[str, Any],
    *,
    log: Sequence[Mapping[str, Any]] | None = None,
    trusted_keys: Mapping[str, ArbiterKey] = ARBITER_KEYS,
    allow_test: bool = False,
    partial: bool = False,
) -> Verification:
    """Verify a receipt (and its session log, if given) offline.

    With a log, the chain check demands the whole session by default (FR-SDK-002):
    from the signed genesis to the signed agreement, exactly the signed length.
    ``partial=True`` accepts a contiguous tail ending in the signed agreement and
    says so in the chain check's detail; a 0.1 receipt passes only that way.

    Test-mode receipts (sandbox, free test keys) are never ``ok`` unless
    ``allow_test=True``: anyone can mint one, so they prove nothing to a third
    party.

    Every check that can run does, so a caller can show all of them; a check
    that cannot run says why and is marked ``skipped``. It never raises: input
    it cannot read at all gives ``ok=False`` with a single ``receipt`` check.
    """
    try:
        return _verify(
            receipt, log=log, trusted_keys=trusted_keys, allow_test=allow_test, partial=partial
        )
    except Exception as exc:  # any receipt input, however hostile, is a verdict
        return Verification(
            ok=False,
            status="unverifiable",
            kid=None,
            signer=Signer("unknown"),
            checks=[
                Check(
                    "receipt",
                    False,
                    f"The receipt is malformed: the verifier could not read it "
                    f"({type(exc).__name__}).",
                )
            ],
        )


def _verify(
    receipt: Mapping[str, Any],
    *,
    log: Sequence[Mapping[str, Any]] | None = None,
    trusted_keys: Mapping[str, ArbiterKey] = ARBITER_KEYS,
    allow_test: bool = False,
    partial: bool = False,
) -> Verification:
    checks: list[Check] = []
    state = receipt.get("state")
    artifact = receipt.get("artifact")
    payload = receipt.get("signed_payload")
    status: Status = "unsigned"
    kid: str | None = None
    sig_ok = False
    signer = Signer("unknown")
    signed_terms: dict[str, Any] | None = None
    notes: list[str] = []
    meta = payload.get("session") if isinstance(payload, dict) else None
    session: Mapping[str, Any] = meta if isinstance(meta, dict) else {}
    receipt_version: str | None = None
    if isinstance(payload, dict):
        version = session.get("receipt_version")
        receipt_version = version if isinstance(version, str) else LEGACY_RECEIPT_VERSION

    if not isinstance(artifact, dict) or not isinstance(payload, dict):
        agreed = state == "agreed"
        why = (
            "the receipt says agreed but carries no signed artifact"
            if agreed
            else "no agreement was signed; the session closed without one"
        )
        checks.append(Check("header", False, why, skipped=not agreed))
        checks.append(Check("signature", False, "nothing to verify", skipped=not agreed))
        if agreed:
            status = "unverifiable"
    else:
        protected = artifact.get("protected")
        header = _header(protected) if isinstance(protected, str) else None
        kid = header.get("kid") if header and isinstance(header.get("kid"), str) else None
        header_ok = (
            header is not None
            and header.get("alg") == "EdDSA"
            and header.get("b64") is False
            and header.get("crit") == ["b64"]
            and kid is not None
        )
        checks.append(
            Check(
                "header",
                header_ok,
                f"EdDSA, detached payload, key {kid}."
                if header_ok
                else "The protected header is not an EdDSA detached JWS with a kid.",
            )
        )
        if not header_ok:
            status = "unverifiable"
            checks.append(Check("signature", False, "Cannot verify without a well-formed header."))
        else:
            keys = (
                (receipt.get("jwks") or {}).get("keys")
                if isinstance(receipt.get("jwks"), dict)
                else None
            )
            embedded = (
                [k for k in keys if isinstance(k, dict) and k.get("kid") == kid]
                if isinstance(keys, list)
                else []
            )
            jwk = embedded[0] if len(embedded) == 1 else None
            key_ok = bool(
                jwk
                and jwk.get("kty") == "OKP"
                and jwk.get("crv") == "Ed25519"
                and isinstance(jwk.get("x"), str)
            )
            checks.append(
                Check(
                    "key",
                    key_ok,
                    f"Ed25519 key {kid} is embedded in the receipt."
                    if key_ok
                    else f"No single Ed25519 key with kid {kid} in the receipt's JWKS.",
                )
            )
            if not key_ok or jwk is None:
                status = "unverifiable"
                checks.append(Check("signature", False, "Cannot verify without the key."))
            else:
                try:
                    public_key = Ed25519PublicKey.from_public_bytes(_unb64url(jwk["x"]))
                    signing_input = protected.encode("ascii") + b"." + canonical_bytes(payload)
                    public_key.verify(_unb64url(str(artifact.get("signature"))), signing_input)
                    sig_ok = True
                except (InvalidSignature, RecursionError, ValueError, TypeError):
                    sig_ok = False
                status = "valid" if sig_ok else "invalid"
                checks.append(
                    Check(
                        "signature",
                        sig_ok,
                        "The signature verifies over the canonical signed payload."
                        if sig_ok
                        else "The signature does not verify: the signed payload, the "
                        "signature, or the key is not what was signed.",
                    )
                )
                signer = signer_of(kid, receipt.get("jwks"), trusted_keys)
                checks.append(_signer_check(signer, kid, session, notes))
                if signer.kind == "arbiter" and signer.mode == "test":
                    checks.append(
                        Check(
                            "mode",
                            allow_test,
                            "Test-mode receipt (sandbox): accepted because allow_test is set."
                            if allow_test
                            else "Test-mode receipt (sandbox): anyone with a free test key can "
                            "make one, so it is not accepted as proof. Pass allow_test=True "
                            "to accept it.",
                        )
                    )

        signed = payload.get("final_terms")
        signed_terms = signed if isinstance(signed, dict) else None
        try:
            terms_ok = canonical_bytes(receipt.get("final_terms")) == canonical_bytes(signed)
        except _CANON_ERRORS:
            terms_ok = False
        signed_id = session.get("session_id")
        id_ok = isinstance(signed_id, str) and signed_id == receipt.get("session_id")
        checks.append(
            Check(
                "terms",
                terms_ok and id_ok,
                "final_terms and session_id match what was signed."
                if terms_ok and id_ok
                else "The receipt's final_terms differ from the signed terms."
                if not terms_ok
                else "The signed session id differs from the receipt.",
            )
        )

    if log is None:
        length = _signed_length(session.get("chain_length"))
        hint = (
            f"Pass the session log to verify the chain; the signature covers "
            f"{length + 1} envelopes."
            if receipt_version == RECEIPT_VERSION and length is not None
            else "Pass the session log to verify the chain."
        )
        checks.append(Check("chain", False, hint, skipped=True))
    else:
        chain_ok, detail = _verify_chain(receipt, log, partial=partial)
        checks.append(Check("chain", chain_ok, detail))

    hosted = receipt.get("hosted") if isinstance(receipt.get("hosted"), dict) else {}
    if hosted.get("buyer_commitment_by") == "gateway":
        notes.append(NO_BUYER_LIMIT)  # rule 9: I3 held for the merchant only
    if hosted.get("handoff") is not None:
        notes.append("The hand-off is merchant-reported and not covered by the signature.")
    settlement = _settlement(hosted["settlement"]) if hosted.get("settlement") is not None else None

    ok = all(c.ok for c in checks if not c.skipped) and sig_ok and signer.kind == "arbiter"
    return Verification(
        ok=ok,
        status=status,
        kid=kid,
        signer=signer,
        checks=checks,
        signed_terms=signed_terms,
        notes=notes,
        receipt_version=receipt_version,
        settlement=settlement,
    )


#: Bounds for copying unsigned, untrusted data (settlement) into the result.
COPY_MAX_DEPTH = 32
COPY_MAX_NODES = 10_000
COPY_MAX_CHARS = 100_000
TOO_LARGE = "present, too large or deep to show"


class _TooLarge(Exception):
    pass


def _bounded_copy(value: Any) -> Any:
    """A copy of JSON-like ``value`` within the bounds above, or :class:`_TooLarge`."""
    budget = {"nodes": COPY_MAX_NODES, "chars": COPY_MAX_CHARS}

    def copy_(item: Any, depth: int) -> Any:
        budget["nodes"] -= 1
        if depth > COPY_MAX_DEPTH or budget["nodes"] < 0:
            raise _TooLarge
        if isinstance(item, str):
            budget["chars"] -= len(item)
            if budget["chars"] < 0:
                raise _TooLarge
            return item
        if item is None or isinstance(item, (bool, int, float)):
            return item
        if isinstance(item, (list, tuple)):
            return [copy_(v, depth + 1) for v in item]
        if isinstance(item, Mapping):
            return {str(copy_(k, depth + 1)): copy_(v, depth + 1) for k, v in item.items()}
        raise _TooLarge

    return copy_(value, 0)


def _settlement(raw: Any) -> dict[str, Any]:
    """FR-SDK-003: merchant-reported data, never proof, copied within bounds."""
    out: dict[str, Any] = {"signed": False, "evidence": "merchant_reported"}
    try:
        out["data"] = _bounded_copy(raw)
    except _TooLarge:
        out["data"] = None
        out["shown"] = TOO_LARGE
    return out


def _signed_length(value: Any) -> int | None:
    """``chain_length`` as an integer: 12 and 12.0 are the same canonical bytes."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= MAX_SAFE else None
    if isinstance(value, float) and math.isfinite(value) and value.is_integer():
        return int(value) if 0 <= value <= MAX_SAFE else None
    return None


_CANON_ERRORS = (rfc8785.CanonicalizationError, TypeError, ValueError, RecursionError)


def _same(a: Any, b: Any) -> bool:
    """Equal as canonical JSON (so ``1`` and ``True`` differ, as in the JS SDK)."""
    return canonical_bytes(a) == canonical_bytes(b)


def _verify_chain(
    receipt: Mapping[str, Any], log: Any, *, partial: bool = False
) -> tuple[bool, str]:
    """Rules 2-8 of the receipt v0.2 verifier rules (FR-SDK-002).

    A port of ``verify_chain_v02`` in valyzen-gateway ``hosted/receipt_v02.py``:
    the same order and the same reasons. It compares the log only with SIGNED
    values; the result counts only alongside a signature by a pinned key, which
    :func:`verify_receipt` requires for ``ok``.
    """
    payload = receipt.get("signed_payload")
    meta = payload.get("session") if isinstance(payload, Mapping) else None
    if not isinstance(payload, Mapping) or not isinstance(meta, Mapping):
        return False, "no signed payload: nothing binds the log"
    if (
        not isinstance(log, (list, tuple))
        or not log
        or not all(isinstance(e, Mapping) for e in log)
    ):
        return False, "the log must be a non-empty list of envelopes"
    entries: list[Mapping[str, Any]] = list(log)
    try:
        hashes = [commit(dict(e)) for e in entries]
    except _CANON_ERRORS:
        return False, "an envelope is not canonicalisable"
    for i in range(1, len(entries)):
        if entries[i].get("prev_hash") != hashes[i - 1]:
            return False, f"envelope {i} does not link to envelope {i - 1}"

    if len(entries) < 2 or hashes[-2] != meta.get("chain_head"):
        return False, "the envelope before the last is not the signed chain head"
    problem = _agree_problem(receipt, payload, meta, entries[-1])
    if meta.get("receipt_version") != RECEIPT_VERSION:
        if problem is None and partial:
            return (
                True,
                "0.1 receipt: the tail links to the signed chain head; its start and "
                "length are not signed, so this proves the tail only",
            )
        return False, problem or (
            "0.1 receipt: the start and length of the chain are not signed; "
            "verify it as a partial (tail) export"
        )
    if problem is not None:
        return False, problem

    length = _signed_length(meta.get("chain_length"))
    if length is None:
        return False, "the signed chain_length is missing or not a whole number"
    if partial:
        if len(entries) > length + 1:
            return False, "the log is longer than the signed chain"
        return (
            True,
            f"partial: the last {len(entries)} of {length + 1} envelopes, linked and "
            "ending in the signed agreement; earlier rounds are not shown",
        )
    if "prev_hash" in entries[0]:
        return False, "the first envelope has a prev_hash: not genesis"
    if entries[0].get("type") != "session.open":
        return False, "the first envelope is not session.open"
    if hashes[0] != meta.get("genesis_hash"):
        return False, "the first envelope is not the signed genesis"
    if len(entries) != length + 1:
        return False, f"the log holds {len(entries)} envelopes; the signature says {length + 1}"
    return (
        True,
        f"full: {len(entries)} envelopes from the signed genesis to the signed "
        "agreement, each linked to its predecessor",
    )


def _agree_problem(
    receipt: Mapping[str, Any],
    payload: Mapping[str, Any],
    meta: Mapping[str, Any],
    agree: Mapping[str, Any],
) -> str | None:
    """Why the last envelope is not the agreement the arbiter signed, or None."""
    if agree.get("type") != "session.agree":
        return "the last envelope is not session.agree"
    if agree.get("prev_hash") != meta.get("chain_head"):
        return "session.agree does not follow the signed chain head"
    body = agree.get("payload")
    if not isinstance(body, Mapping):
        return "session.agree has no payload"
    v02 = meta.get("receipt_version") == RECEIPT_VERSION
    try:
        same_terms = _same(body.get("final_terms"), payload.get("final_terms"))
        same_meta = _same(body.get("session_metadata"), dict(meta))
        same_sig = _same(body.get("agreement_artifact"), receipt.get("artifact"))
        sender = agree.get("sender")
        by_arbiter = isinstance(sender, Mapping) and sender.get("role") == "arbiter"
        same_arbiter = by_arbiter and _same(sender.get("agent_id"), meta.get("arbiter_agent_id"))
        same_session = _same(agree.get("session_id"), meta.get("session_id"))
        same_id = _same(agree.get("message_id"), meta.get("agree_message_id"))
        same_time = _same(agree.get("timestamp"), meta.get("agreed_at"))
        same_step = _same(body.get("next_step"), meta.get("next_step"))
    except _CANON_ERRORS:
        return "session.agree is not canonicalisable"
    if not same_terms:
        return "session.agree carries terms other than the signed terms"
    if not same_meta:
        return "session.agree carries metadata other than the signed metadata"
    if not same_sig:
        return "session.agree carries a signature other than the receipt's"
    if not by_arbiter:
        return "session.agree was not sent by the arbiter"
    if not same_arbiter:
        return "session.agree was sent by another arbiter"
    if not same_session:
        return "session.agree belongs to another session"
    if v02:
        if not same_id:
            return "session.agree has another message_id than the signed one"
        if not same_time:
            return "session.agree has another timestamp than the signed one"
        if not same_step:
            return "session.agree has another next_step than the signed one"
    return None
