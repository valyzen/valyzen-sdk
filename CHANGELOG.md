# Changelog

## Unreleased

### Changed

- **Pinned keys (FR-SDK-001).** Production moved AWS accounts on 2026-11-25 and its signing
  keys were re-created. The new keys are pinned: live `ed25519-28dbcfef3eb77202` and test
  `ed25519-779a790e0b53210b`. The old Production-account keys (`ed25519-28860223a6941457`,
  `ed25519-0190292b036517a6`) stay pinned with `retired_at` / `retiredAt`
  `2026-11-25T00:00:00Z`. A receipt v0.2 whose signed `agreed_at` is at or after its key's
  retirement fails the signer check. A 0.1 receipt on a retired key passes, with a note that
  its signing time is not signed. 0.1.0 does not pin the new prod keys, so it refuses every
  receipt the production gateway signs today.
- **Receipt v0.2 chain verification (FR-SDK-002).** With a log, the chain check now applies the
  v0.2 verifier rules: links, the signed chain head, the signed `session.agree`, and in full
  mode (the default) the signed genesis and length. A log with its first rounds dropped no
  longer passes. New `partial` option (`verify_receipt(..., partial=True)`,
  `{ partial: true }`, `valyzen verify --partial`) for tail exports. 0.1 receipts pass only
  as a partial export. The unsigned top-level `receipt.chain` is no longer compared. Results
  gain `receipt_version` / `receiptVersion` and `notes`, which include "merchant verified;
  the buyer set no private limit" when the gateway held the buyer's commitment.
- **Settlement is merchant evidence (FR-SDK-003).** Results gain `settlement`:
  `{signed: false, evidence: "merchant_reported", data}` or null. It never affects `ok`.
- **CLI (FR-SDK-004).** `valyzen try` fetches the session log after the agreement and verifies
  the whole chain. `--save FILE` also writes `FILE.log.json`. `valyzen verify --partial` is
  new. Output shows the receipt version, notes and settlement, and escapes terminal control
  characters from receipts and the gateway.
- JS `canonicalize` throws on NaN, ±Infinity and BigInt, as RFC 8785 and the Python SDK do.

## 0.1.0 (2026-10-05)

First release on PyPI (`valyzen`) and npm (`@valyzen/sdk`).
