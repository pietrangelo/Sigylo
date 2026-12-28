<script lang="ts">
  import { destroySecret } from '../lib/destroy';
  import { t } from '../lib/i18n';
  import { dropKeyFromAddress } from '../lib/links';
  import { relayMessage } from '../lib/messages';
  import { settled } from '../lib/page.svelte';
  import { Relay } from '../lib/relay';
  import { relayFetch } from '../lib/platform';

  let { id, token }: { id: Uint8Array; token: Uint8Array } = $props();

  const relay = new Relay(relayFetch);
  let busy = $state(false);
  let error = $state('');
  let done: 'Destroyed' | 'AlreadyGone' | null = $state(null);

  async function revoke() {
    busy = true;
    error = '';
    const result = await destroySecret(relay, id, token);
    busy = false;
    if (result === 'Destroyed' || result === 'AlreadyGone') {
      // The token has done its job: drop it from the address bar and history entry.
      dropKeyFromAddress();
      done = result;
    } else {
      error = relayMessage(result);
    }
  }
</script>

<section class="card stack">
  <h2>{t.revokeTitle}</h2>
  {#if done === 'Destroyed'}
    <p class="success" data-testid="revoked">{t.revoked}</p>
  {:else if done === 'AlreadyGone'}
    <p class="notice" role="alert" data-testid="already-gone">{t.alreadyGone}</p>
  {:else}
    <p class="muted">{t.revokeIntro}</p>
    {#if error}<p class="error" role="alert">{error}</p>{/if}
    <button class="primary" onclick={revoke} disabled={busy || !settled.yet} data-testid="revoke">{t.revoke}</button>
  {/if}
</section>
