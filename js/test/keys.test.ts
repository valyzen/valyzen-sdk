import { describe, expect, it } from 'vitest'
import { ARBITER_KEYS, signerOf, verifyReceipt, type ArbiterKey, type Receipt } from '../src/index'
import { load, trust } from './support'

type Shared = { keys: { kid: string; x: string; label: string; mode: 'live' | 'test'; retired_at: string | null }[] }
const check = (r: Awaited<ReturnType<typeof verifyReceipt>>, id: string) => r.checks.find((c) => c.id === id)!
const AGREED_AT = '2026-12-06T02:06:56Z' // signed in fixtures/v02/sandbox-receipt.json

describe('FR-SDK-001 pinned keys', () => {
  it('pins exactly the shared key list (the Python suite checks the same file)', () => {
    const shared = new Map<string, ArbiterKey>(
      load<Shared>('arbiter-keys.json').keys.map((k) => [
        k.kid,
        k.retired_at === null ? { x: k.x, label: k.label, mode: k.mode } : { x: k.x, label: k.label, mode: k.mode, retiredAt: k.retired_at },
      ]),
    )
    expect(new Map(ARBITER_KEYS)).toEqual(shared)
  })

  it('pins the current prod keys as in service and the old Production-account keys as retired', () => {
    expect(ARBITER_KEYS.get('ed25519-28dbcfef3eb77202')).toEqual({ x: 'xbfOLZLp1vhsCpEnVlC9bXVbbQV-esffE0Y4BCR391Y', label: 'the Valyzen arbiter', mode: 'live' })
    expect(ARBITER_KEYS.get('ed25519-779a790e0b53210b')?.x).toBe('BiXZSmi3hwsiTWMbopIO4yeKDnnokb6LyvwbKst0Gg8')
    expect(ARBITER_KEYS.get('ed25519-28860223a6941457')?.retiredAt).toBe('2026-11-25T00:00:00Z')
    expect(ARBITER_KEYS.get('ed25519-0190292b036517a6')?.retiredAt).toBe('2026-11-25T00:00:00Z')
    const jwks = { keys: [{ kty: 'OKP', crv: 'Ed25519', kid: 'ed25519-28860223a6941457', x: 'wd270_PgIwLChz_kk9_wHgG26cb70_muCjnbN8WrkeE' }] }
    expect(signerOf('ed25519-28860223a6941457', jwks)).toMatchObject({ kind: 'arbiter', retiredAt: '2026-11-25T00:00:00Z' })
  })

  it.each<[string, boolean]>([
    ['2027-01-01T00:00:00Z', true],
    ['2026-12-06T02:06:57Z', true],
    [AGREED_AT, false],
    ['2026-12-06T02:06:55Z', false],
    ['2026-11-25T00:00:00Z', false],
    ['2026-12-06T03:06:56+01:00', false],
    ['not a time', false],
  ])('a retired key (retired at %s) counts only for receipts signed before it retired: ok=%s', async (retiredAt, ok) => {
    const receipt = load('v02/sandbox-receipt.json')
    expect(receipt.signed_payload!.session.agreed_at).toBe(AGREED_AT)
    const r = await verifyReceipt(receipt, { trustedKeys: trust(receipt, 'test', retiredAt), allowTest: true })
    expect(r.ok).toBe(ok)
    expect(check(r, 'signer').ok).toBe(ok)
    expect(check(r, 'signer').detail).toContain('retired')
  })

  it('does not let the unsigned top-level time rescue a retired key', async () => {
    const receipt = load('v02/sandbox-receipt.json') as Receipt & { agreed_at?: string }
    receipt.agreed_at = '2020-01-01T00:00:00Z'
    const r = await verifyReceipt(receipt, { trustedKeys: trust(receipt, 'test', '2026-11-25T00:00:00Z'), allowTest: true })
    expect(r.ok).toBe(false)
  })

  it('passes a 0.1 receipt on a retired key, with a note that its signing time is not signed', async () => {
    const receipt = load('v01/tail-receipt.json')
    const r = await verifyReceipt(receipt, { trustedKeys: trust(receipt, 'test', '2026-11-25T00:00:00Z'), allowTest: true })
    expect(r.ok).toBe(true)
    expect(check(r, 'signer').detail).toContain('not signed')
    expect(r.notes.some((n) => n.includes('retired'))).toBe(true)
  })
})
