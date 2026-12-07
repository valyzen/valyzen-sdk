/**
 * Valyzen's arbiter signing keys, pinned by kid AND public key.
 *
 * A receipt carries the key that signed it, and anyone can embed a key under any
 * kid, including ours. A receipt is a Valyzen receipt only when the embedded key
 * for its kid is byte-for-byte one of these. Source: each gateway's
 * /.well-known/jwks.json; the same list is pinned on www.valyzen.ai/verify and
 * in python/src/valyzen/keys.py (fixtures/arbiter-keys.json is the list both
 * test suites compare with).
 *
 * FR-SDK-001: Production moved AWS accounts on 2026-11-25 and its signing keys
 * were re-created. The old Production-account keys stay pinned with `retiredAt`
 * so receipts signed before the move still verify; a receipt whose SIGNED
 * signing time (`signed_payload.session.agreed_at`, receipt v0.2) is at or after
 * `retiredAt` fails the signer check.
 */
export interface ArbiterKey {
  readonly x: string
  readonly label: string
  readonly mode: 'live' | 'test'
  /** RFC 3339 time from which this key no longer signs (absent: in service). */
  readonly retiredAt?: string
}

export const ARBITER_KEYS: ReadonlyMap<string, ArbiterKey> = new Map<string, ArbiterKey>([
  // Production (valyzen-travel-prod) since 2026-11-25.
  ['ed25519-28dbcfef3eb77202', { x: 'xbfOLZLp1vhsCpEnVlC9bXVbbQV-esffE0Y4BCR391Y', label: 'the Valyzen arbiter', mode: 'live' }],
  ['ed25519-779a790e0b53210b', { x: 'BiXZSmi3hwsiTWMbopIO4yeKDnnokb6LyvwbKst0Gg8', label: 'the Valyzen arbiter', mode: 'test' }],
  // Development (api-dev.valyzen.ai).
  ['ed25519-2f3286feb69fb953', { x: 'Er_WT_nxhGzA8212gQp8dCBwvQRC4TmT1s8n185Znyg', label: 'the Valyzen development arbiter', mode: 'test' }],
  // The old Production account, retired at the move on 2026-11-25.
  ['ed25519-28860223a6941457', { x: 'wd270_PgIwLChz_kk9_wHgG26cb70_muCjnbN8WrkeE', label: 'the Valyzen arbiter', mode: 'live', retiredAt: '2026-11-25T00:00:00Z' }],
  ['ed25519-0190292b036517a6', { x: '4xj3LRerKGkc3sRyYORRE3mJRiyNIEePDEp25XMfkjE', label: 'the Valyzen arbiter', mode: 'test', retiredAt: '2026-11-25T00:00:00Z' }],
])

export type Signer = { kind: 'arbiter'; label: string; mode: 'live' | 'test'; retiredAt?: string } | { kind: 'unknown' }

type JwkLike = { kid?: unknown; kty?: unknown; crv?: unknown; x?: unknown }

export function signerOf(
  kid: string | null,
  jwks: { keys?: unknown } | null | undefined,
  trusted: ReadonlyMap<string, ArbiterKey> = ARBITER_KEYS,
): Signer {
  if (typeof kid !== 'string') return { kind: 'unknown' }
  const keys = Array.isArray(jwks?.keys) ? (jwks.keys as JwkLike[]) : []
  const embedded = keys.filter((k) => k && typeof k === 'object' && k.kid === kid)
  const pinned = trusted.get(kid) // a Map: no prototype keys
  const only = embedded.length === 1 ? embedded[0] : undefined
  if (pinned && only && only.kty === 'OKP' && only.crv === 'Ed25519' && only.x === pinned.x) {
    return pinned.retiredAt === undefined
      ? { kind: 'arbiter', label: pinned.label, mode: pinned.mode }
      : { kind: 'arbiter', label: pinned.label, mode: pinned.mode, retiredAt: pinned.retiredAt }
  }
  return { kind: 'unknown' }
}
