// Destroying a secret one sealed, and what the relay's answer means.

import { encode } from './base64url';
import { mayHaveArrived } from './messages';
import type { Relay, RelayError } from './relay';

/** AlreadyGone: the relay had nothing left, so someone may have read it. */
export type Destruction = 'Destroyed' | 'AlreadyGone' | Exclude<RelayError, 'NotFound'>;

/** What this page destroyed, or may have: a "not found" about these is its own doing. */
const destroyedHere = new Set<string>();

export async function destroySecret(relay: Pick<Relay, 'revoke'>, id: Uint8Array, token: Uint8Array, ours = destroyedHere): Promise<Destruction> {
  const key = encode(id);
  const result = await relay.revoke(id, token);
  if (result.ok) {
    ours.add(key);
    return 'Destroyed';
  }
  if (result.error === 'NotFound') return ours.has(key) ? 'Destroyed' : 'AlreadyGone';
  if (mayHaveArrived(result.error)) ours.add(key);
  return result.error;
}
