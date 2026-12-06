import { readFileSync } from 'node:fs'
import type { ArbiterKey, Receipt } from '../src/index'

type Json = Record<string, unknown>

export const load = <T = Receipt>(name: string): T =>
  JSON.parse(readFileSync(new URL(`../../fixtures/${name}`, import.meta.url), 'utf8')) as T

/** Pin the receipt's own embedded key, as a caller with a staging gateway would. */
export function trust(receipt: Receipt, mode: 'live' | 'test' = 'test', retiredAt?: string): Map<string, ArbiterKey> {
  const jwk = receipt.jwks!.keys[0]!
  const key: ArbiterKey =
    retiredAt === undefined ? { x: jwk.x!, label: 'the local test arbiter', mode } : { x: jwk.x!, label: 'the local test arbiter', mode, retiredAt }
  return new Map([[jwk.kid!, key]])
}

export type Log = Json[]
