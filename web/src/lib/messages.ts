// Turns engine and relay error codes into sentences for people.

import type { AccountError } from './account';
import type { SealErrorCode } from './crypto';
import { t } from './i18n';
import type { RelayError } from './relay';

export function sealMessage(code: SealErrorCode): string {
  switch (code) {
    case 'NotAuthentic':
    case 'PassphraseExpectationMismatch':
      return t.errNotAuthentic;
    case 'FingerprintMismatch':
      return t.errFingerprint;
    case 'PlaintextTooLarge':
      return t.errTooLarge;
    case 'PlaintextEmpty':
      return t.errEmpty;
    case 'FileTooLarge':
      return t.errFileTooLarge;
    case 'InvalidFileName':
      return t.errFileName;
    case 'InvalidSenderCode':
      return t.errSenderCode;
    case 'UnexpectedSender':
      return t.errUnexpectedSender;
    default:
      return t.errGeneric;
  }
}

export function relayMessage(error: RelayError): string {
  switch (error) {
    case 'NotFound':
      return t.gone;
    case 'Network':
    case 'VaultUnavailable':
      return t.errNetwork;
    case 'RateLimited':
      return t.errRateLimited;
    case 'PayloadTooLarge':
      return t.errTooLarge;
    case 'StorageFull':
      return t.errStorageFull;
    default:
      return t.errGeneric;
  }
}

/**
 * A send that broke off before the relay's answer may still have been kept.
 * VaultUnavailable too: the relay says so when it lost the vault's reply,
 * which may come after the vault committed (specs/pq_request_handshake.qnt,
 * finding F2).
 */
export function mayHaveArrived(error: RelayError): boolean {
  return error === 'Network' || error === 'Unexpected' || error === 'VaultUnavailable';
}

/**
 * Why an answer to a request did not go. A request already used right after
 * one of our own sends broke off is most likely that send, not someone else
 * answering first: say so, instead of the warning about a stranger.
 */
export function answerMessage(error: RelayError, earlierSendBrokeOff: boolean): string {
  if (error === 'NotFound') return earlierSendBrokeOff ? t.answerMaybeSent : t.requestGone;
  return relayMessage(error);
}

/**
 * Why a secret did not open. The relay may have burned it for a try whose
 * reply was lost: gone right after that is most likely our own doing, not a
 * stranger's.
 */
export function openMessage(error: RelayError, inbox: boolean, earlierTryBrokeOff: boolean): string {
  if (error === 'NotFound') {
    if (earlierTryBrokeOff) return t.openMaybeLost;
    return inbox ? t.inboxEmpty : `${t.gone} ${t.goneUnread}`;
  }
  return mayHaveArrived(error) ? t.openBrokeOff : relayMessage(error);
}

/**
 * A secret that burned as it was fetched is now only in this page. Can another
 * try here still open it? Then the page must not be closed.
 */
export function anotherTryMayOpen(error: SealErrorCode | RelayError, withPassphrase: boolean): boolean {
  switch (error) {
    case 'NotAuthentic':
      return withPassphrase;
    case 'UnexpectedSender':
    case 'PassphraseExpectationMismatch':
    case 'NotFound':
      return false;
    default:
      return true;
  }
}

export function accountMessage(error: AccountError): string {
  switch (error) {
    case 'NotAuthentic':
      return t.errBadLogin;
    case 'AlreadyRegistered':
      return t.errTaken;
    case 'InvalidUsername':
      return t.errUsername;
    case 'InvalidPassword':
      return t.errPassword;
    case 'CommonPassword':
      return t.errCommonPassword;
    case 'KeyringFull':
      return t.notSaved;
    case 'Unauthorized':
      return t.errSessionEnded;
    case 'Throttled':
      return t.errThrottled;
    case 'NotConfigured':
      return t.errAccountsOff;
    case 'KeyringUnreadable':
      return t.errKeyring;
    case 'KeyringRolledBack':
      return t.errKeyringRolledBack;
    case 'StoreUnavailable':
      return t.errNetwork;
    default:
      return relayMessage(error);
  }
}

/** "3.4 MB", "820 kB", "12 byte", in the page's language. */
export function formatSize(bytes: number, locale = document.documentElement.lang): string {
  const [value, unit] = bytes >= 1_000_000 ? [bytes / 1_000_000, 'megabyte'] : bytes >= 1_000 ? [bytes / 1_000, 'kilobyte'] : [bytes, 'byte'];
  return new Intl.NumberFormat(locale, { style: 'unit', unit, unitDisplay: 'short', maximumFractionDigits: 1 }).format(value);
}

export function formatExpiry(unixSeconds: number, timeStyle: 'short' | 'medium' = 'short'): string {
  return new Date(unixSeconds * 1000).toLocaleString(document.documentElement.lang, { dateStyle: 'medium', timeStyle });
}
