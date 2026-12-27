import { describe, expect, it } from 'vitest';
import { destroySecret } from '../src/lib/destroy';
import type { RelayError, Result } from '../src/lib/relay';

const id = new Uint8Array(16).fill(7);
const token = new Uint8Array(32).fill(9);

/** A relay that gives these answers, in order. */
function relayAnswering(...answers: (RelayError | 'ok')[]) {
  return {
    revoke: (): Promise<Result<true>> => {
      const next = answers.shift();
      if (next === undefined) throw new Error('one call too many');
      return Promise.resolve(next === 'ok' ? { ok: true, value: true } : { ok: false, error: next });
    },
  };
}

describe('destroying a secret', () => {
  it('says destroyed when the relay had it', async () => {
    expect(await destroySecret(relayAnswering('ok'), id, token, new Set())).toBe('Destroyed');
  });

  it('says it was gone already when the relay had nothing: it may have been read', async () => {
    expect(await destroySecret(relayAnswering('NotFound'), id, token, new Set())).toBe('AlreadyGone');
  });

  it('passes on any other failure', async () => {
    for (const error of ['Network', 'RateLimited', 'VaultUnavailable', 'Unexpected'] as RelayError[]) {
      expect(await destroySecret(relayAnswering(error), id, token, new Set()), error).toBe(error);
    }
  });

  describe('adversary', () => {
    it('a second press on what this page destroyed is no alarm', async () => {
      const ours = new Set<string>();
      const relay = relayAnswering('ok', 'NotFound', 'NotFound');
      for (let press = 0; press < 3; press++) expect(await destroySecret(relay, id, token, ours)).toBe('Destroyed');
    });

    it('a retry after a lost reply is no alarm: the first try may have destroyed it', async () => {
      for (const lost of ['Network', 'Unexpected', 'VaultUnavailable'] as RelayError[]) {
        const ours = new Set<string>();
        const relay = relayAnswering(lost, 'NotFound');
        await destroySecret(relay, id, token, ours);
        expect(await destroySecret(relay, id, token, ours), lost).toBe('Destroyed');
      }
    });

    it('a refused try destroyed nothing: the warning still comes', async () => {
      const ours = new Set<string>();
      const relay = relayAnswering('RateLimited', 'NotFound');
      await destroySecret(relay, id, token, ours);
      expect(await destroySecret(relay, id, token, ours)).toBe('AlreadyGone');
    });

    it('destroying one secret does not silence the warning for another', async () => {
      const ours = new Set<string>();
      const relay = relayAnswering('ok', 'NotFound');
      await destroySecret(relay, id, token, ours);
      expect(await destroySecret(relay, new Uint8Array(16).fill(8), token, ours)).toBe('AlreadyGone');
    });
  });
});
