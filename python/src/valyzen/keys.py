"""Valyzen's arbiter signing keys, pinned by kid AND public key.

A receipt carries the key that signed it, and anyone can embed a key under any
kid, including ours. A valid signature therefore proves only that the embedded
key signed; a receipt is a Valyzen receipt when the embedded key for its kid is
byte-for-byte one of these. Source: each gateway's ``/.well-known/jwks.json``.
The same list is pinned on www.valyzen.ai/verify and in ``js/src/keys.ts``
(``fixtures/arbiter-keys.json`` is the list both test suites compare with).

FR-SDK-001: Production moved AWS accounts on 2026-11-25 and its signing keys
were re-created. The old Production-account keys stay pinned, marked
``retired_at``, so receipts signed before the move still verify; a receipt whose
SIGNED signing time (``signed_payload.session.agreed_at``, receipt v0.2) is at
or after ``retired_at`` fails the signer check.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Literal

__all__ = ["ARBITER_KEYS", "ArbiterKey", "Signer", "signer_of"]


@dataclass(frozen=True)
class ArbiterKey:
    x: str
    label: str
    mode: Literal["live", "test"]
    #: RFC 3339 time from which this key no longer signs (None: in service).
    retired_at: str | None = None


_RETIRED_2026_11_25 = "2026-11-25T00:00:00Z"  # Production account move


ARBITER_KEYS: Mapping[str, ArbiterKey] = MappingProxyType(
    {
        # Production (valyzen-travel-prod) since 2026-11-25.
        "ed25519-28dbcfef3eb77202": ArbiterKey(
            "xbfOLZLp1vhsCpEnVlC9bXVbbQV-esffE0Y4BCR391Y", "the Valyzen arbiter", "live"
        ),
        "ed25519-779a790e0b53210b": ArbiterKey(
            "BiXZSmi3hwsiTWMbopIO4yeKDnnokb6LyvwbKst0Gg8", "the Valyzen arbiter", "test"
        ),
        # Development (api-dev.valyzen.ai).
        "ed25519-2f3286feb69fb953": ArbiterKey(
            "Er_WT_nxhGzA8212gQp8dCBwvQRC4TmT1s8n185Znyg",
            "the Valyzen development arbiter",
            "test",
        ),
        # The old Production account, until 2026-11-25.
        "ed25519-28860223a6941457": ArbiterKey(
            "wd270_PgIwLChz_kk9_wHgG26cb70_muCjnbN8WrkeE",
            "the Valyzen arbiter",
            "live",
            retired_at=_RETIRED_2026_11_25,
        ),
        "ed25519-0190292b036517a6": ArbiterKey(
            "4xj3LRerKGkc3sRyYORRE3mJRiyNIEePDEp25XMfkjE",
            "the Valyzen arbiter",
            "test",
            retired_at=_RETIRED_2026_11_25,
        ),
    }
)


@dataclass(frozen=True)
class Signer:
    """Who signed: ``arbiter`` (a pinned Valyzen key) or ``unknown``."""

    kind: Literal["arbiter", "unknown"]
    label: str | None = None
    mode: Literal["live", "test"] | None = None
    #: When the pinned key was retired, if it was (see :class:`ArbiterKey`).
    retired_at: str | None = None


def signer_of(
    kid: str | None,
    jwks: Any,
    trusted: Mapping[str, ArbiterKey] = ARBITER_KEYS,
) -> Signer:
    if not isinstance(kid, str):
        return Signer("unknown")
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    embedded = (
        [k for k in keys if isinstance(k, dict) and k.get("kid") == kid]
        if isinstance(keys, list)
        else []
    )
    pinned = trusted.get(kid)
    if (
        pinned is not None
        and len(embedded) == 1
        and embedded[0].get("kty") == "OKP"
        and embedded[0].get("crv") == "Ed25519"
        and embedded[0].get("x") == pinned.x
    ):
        return Signer("arbiter", pinned.label, pinned.mode, pinned.retired_at)
    return Signer("unknown")
