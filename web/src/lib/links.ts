// Links live entirely in the URL fragment (after '#'). Browsers never send
// the fragment to any server, so neither the host serving the page nor the
// relay ever learns the key, the seed or the revocation token.
//
//   #/s/<id>/<key>       open a secret (link mode)
//   #/s/<id>/<key>/p     ... that also needs a passphrase
//   #/x/<id>/<token>     revoke a secret before it is read (sender only)
//   #/r/<id>/<fpr>       answer a request: seal to the recipient's public key
//   #/r/<id>/<fpr>/<pin> ... that only the expected sender may answer
//   #/k/<inbox>/<seed>   the recipient's private link to read the answer
//   #/k/<inbox>/<seed>/<pin> ... refusing an answer from anyone but that sender
//   #/me                 this browser's sender code
//   #/terms, #/privacy   the terms of service and the privacy notice
//   #/account            sign in, and the seals of a signed-in sender
//
// The pin is a per-request commitment to the expected sender's code, never
// the code itself, so links to the same sender cannot be linked together.

import { decodeExact, encode } from './base64url';

export const ID_LEN = 16;
export const KEY_LEN = 32;
export const PIN_LEN = 32;

export type Route =
  | { kind: 'compose' }
  | { kind: 'secret'; id: Uint8Array; key: Uint8Array; passphrase: boolean }
  | { kind: 'revoke'; id: Uint8Array; token: Uint8Array }
  | { kind: 'answer'; id: Uint8Array; fingerprint: Uint8Array; expectedSender: Uint8Array | null }
  | { kind: 'inbox'; id: Uint8Array; seed: Uint8Array; expectedSender: Uint8Array | null }
  | { kind: 'me' }
  | { kind: 'terms' }
  | { kind: 'privacy' }
  | { kind: 'account' }
  | { kind: 'invalid' };

export function parseFragment(fragment: string): Route {
  const path = fragment.replace(/^#/, '');
  if (path === '' || path === '/') return { kind: 'compose' };
  if (path === '/terms') return { kind: 'terms' };
  if (path === '/privacy') return { kind: 'privacy' };
  if (path === '/account') return { kind: 'account' };
  if (path === '/me') return { kind: 'me' };
  const parts = path.split('/');
  if (parts[0] !== '') return { kind: 'invalid' };
  const [, kind, idText, secretText, flag, ...rest] = parts;
  if (rest.length > 0 || idText === undefined || secretText === undefined) return { kind: 'invalid' };
  const id = decodeExact(idText, ID_LEN);
  const secret = decodeExact(secretText, KEY_LEN);
  if (id === null || secret === null) return { kind: 'invalid' };
  if (kind === 's' && (flag === undefined || flag === 'p')) {
    return { kind: 'secret', id, key: secret, passphrase: flag === 'p' };
  }
  const pin = flag === undefined ? null : decodeExact(flag, PIN_LEN);
  if (flag !== undefined && pin === null) return { kind: 'invalid' };
  switch (kind) {
    case 'x':
      return pin === null ? { kind: 'revoke', id, token: secret } : { kind: 'invalid' };
    case 'r':
      return { kind: 'answer', id, fingerprint: secret, expectedSender: pin };
    case 'k':
      return { kind: 'inbox', id, seed: secret, expectedSender: pin };
    default:
      return { kind: 'invalid' };
  }
}

function link(origin: string, ...parts: string[]): string {
  return `${origin}/#/${parts.join('/')}`;
}

/**
 * Drops the fragment, and the key in it, from the address bar and the current
 * history entry, once the key has done its job. The page always lives at '/',
 * so that is the new address: the path it was reached by is whatever a server
 * answers with the page, and one like `//x.example/` would resolve to another
 * origin and make `replaceState` throw, leaving the key in place. Never throws: the
 * caller has nothing to show for a refusal, and must not fail because of one.
 */
export function dropKeyFromAddress(history: Pick<History, 'replaceState'> = globalThis.history): boolean {
  try {
    history.replaceState(null, '', '/');
    return true;
  } catch {
    return false;
  }
}

/** Pages whose content is gone once left: an opened secret, an inbox, an answer being written. */
export function leavingLoses(route: Route): boolean {
  return route.kind === 'secret' || route.kind === 'inbox' || route.kind === 'answer';
}

export function secretLink(origin: string, id: Uint8Array, key: Uint8Array, passphrase: boolean): string {
  const parts = ['s', encode(id), encode(key)];
  if (passphrase) parts.push('p');
  return link(origin, ...parts);
}

export function revokeLink(origin: string, id: Uint8Array, token: Uint8Array): string {
  return link(origin, 'x', encode(id), encode(token));
}

export function requestLink(origin: string, id: Uint8Array, fingerprint: Uint8Array, pin?: Uint8Array): string {
  return link(origin, 'r', encode(id), encode(fingerprint), ...(pin ? [encode(pin)] : []));
}

export function inboxLink(origin: string, id: Uint8Array, seed: Uint8Array, pin?: Uint8Array): string {
  return link(origin, 'k', encode(id), encode(seed), ...(pin ? [encode(pin)] : []));
}

const SITE = 'https://sigylo.net';

/**
 * The fragment of a Sigylo link pasted into the app, or null. Only links of
 * the public site that carry a secret, a request or an inbox are accepted:
 * the app never follows a pasted address anywhere else.
 */
export function linkFragment(text: string): string | null {
  let url: URL;
  try {
    url = new URL(text.trim());
  } catch {
    return null;
  }
  if (url.origin !== SITE || url.username !== '' || url.password !== '' || url.pathname !== '/' || url.search !== '') return null;
  const kind = parseFragment(url.hash).kind;
  return kind === 'secret' || kind === 'revoke' || kind === 'answer' || kind === 'inbox' ? url.hash : null;
}

/**
 * Opens a link pasted into the app in memory: the route to show, or null for
 * a link `linkFragment` refuses. The link is never written into the address.
 * The app's webview on Windows is WebView2, that is Chromium, which records
 * every address the page goes to, fragment and all, in a History database on
 * disk, and `replaceState` adds a visit there without removing the old one:
 * an address carrying the key would outlive the secret's opening on disk.
 * The address goes to the root without a fragment instead, so a click on
 * `#/` afterwards is a hashchange that leaves the opened page.
 */
export function openPasted(text: string, history: Pick<History, 'replaceState'> = globalThis.history): Route | null {
  const fragment = linkFragment(text);
  if (fragment === null) return null;
  dropKeyFromAddress(history);
  return parseFragment(fragment);
}
