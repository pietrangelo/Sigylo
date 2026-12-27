<script lang="ts">
  // This browser's sender code, to hand over before a request is made for it.
  import { engine, loadEngine, randomBytes } from '../lib/crypto';
  import { t } from '../lib/i18n';
  import { SEED_LEN, browserStore, isKept, loadOrCreateSeed, replaceSeed } from '../lib/identity';

  const create = () => randomBytes(SEED_LEN);
  let seed = $state.raw(loadOrCreateSeed(browserStore(), create));
  let code = $state('');
  let confirmingReplace = $state(false);

  $effect(() => {
    const current = seed;
    loadEngine().then(() => (code = engine.senderCode(current)));
  });

  function replace() {
    seed = replaceSeed(browserStore(), create);
    confirmingReplace = false;
  }
</script>

<section class="card stack">
  <h2>{t.myCodeTitle}</h2>
  <div class="sender">
    <p class="code" data-testid="sender-code">{code || '…'}</p>
  </div>
  {#if isKept(browserStore(), seed)}
    <p class="muted">{t.myCodeIntro}</p>
  {:else}
    <p class="notice" role="alert" data-testid="code-not-kept">{t.codeNotKept}</p>
  {/if}
  {#if confirmingReplace}
    <p class="error">{t.replaceCodeWarning}</p>
    <button class="primary" onclick={replace} data-testid="confirm-replace-code">{t.replaceCodeConfirm}</button>
  {:else}
    <button class="secondary" onclick={() => (confirmingReplace = true)} data-testid="replace-code">{t.replaceCode}</button>
  {/if}
</section>
