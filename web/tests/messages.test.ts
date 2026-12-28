import { describe, expect, it } from 'vitest';
import { t } from '../src/lib/i18n';
import { anotherTryMayOpen, answerMessage, mayHaveArrived, openMessage } from '../src/lib/messages';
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

  it('an opening that broke off says that it may have burned the secret', () => {
    for (const error of ['Network', 'Unexpected', 'VaultUnavailable'] as RelayError[]) expect(openMessage(error, false, false), error).toBe(t.openBrokeOff);
    expect(openMessage('NotFound', false, true)).toBe(t.openMaybeLost);
    expect(openMessage('NotFound', true, true)).toBe(t.openMaybeLost);
    expect(openMessage('RateLimited', false, true)).toBe(t.errRateLimited);
  });

  it('nothing to open tells the reader to warn the sender, and an inbox that nobody may have answered', () => {
    expect(openMessage('NotFound', false, false)).toBe(`${t.gone} ${t.goneUnread}`);
    expect(openMessage('NotFound', true, false)).toBe(t.inboxEmpty);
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
