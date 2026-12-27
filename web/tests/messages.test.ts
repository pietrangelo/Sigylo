import { describe, expect, it } from 'vitest';
import { t } from '../src/lib/i18n';
import { anotherTryMayOpen, answerMessage, mayHaveArrived } from '../src/lib/messages';
import type { RelayError } from '../src/lib/relay';

describe('messages', () => {
  it('a send that broke off may have arrived; a refusal surely did not', () => {
    for (const error of ['Network', 'Unexpected', 'VaultUnavailable'] as RelayError[]) expect(mayHaveArrived(error), error).toBe(true);
    for (const error of ['NotFound', 'RateLimited', 'PayloadTooLarge', 'StorageFull', 'NotAuthentic'] as RelayError[]) {
      expect(mayHaveArrived(error), error).toBe(false);
    }
  });

  it('a wrong passphrase or a dropped download can be tried again on this page', () => {
    expect(anotherTryMayOpen('NotAuthentic', true)).toBe(true);
    for (const error of ['Network', 'VaultUnavailable', 'RateLimited', 'Unknown'] as const) expect(anotherTryMayOpen(error, false), error).toBe(true);
  });

  describe('adversary', () => {
    it('nobody is told to keep a page that can never open its secret', () => {
      // Tampered, with no passphrase to correct.
      expect(anotherTryMayOpen('NotAuthentic', false)).toBe(false);
      for (const error of ['UnexpectedSender', 'PassphraseExpectationMismatch', 'NotFound'] as const) {
        expect(anotherTryMayOpen(error, true), error).toBe(false);
      }
    });

    it('a request "already used" right after a send that broke off is not shown as someone else answering', () => {
      expect(answerMessage('NotFound', false)).toBe(t.requestGone);
      expect(answerMessage('NotFound', true)).toBe(t.answerMaybeSent);
      expect(answerMessage('RateLimited', true)).toBe(t.errRateLimited);
    });
  });
});
