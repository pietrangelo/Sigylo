<script lang="ts">
  import { copyText } from '../lib/copy';
  import { t } from '../lib/i18n';

  let { label, value, testid, oncopied }: { label: string; value: string; testid: string; oncopied?: () => void } = $props();
  let copied = $state(false);
  let refused = $state(false);

  async function copy() {
    copied = await copyText(value);
    refused = !copied;
    if (!copied) return;
    oncopied?.();
    setTimeout(() => (copied = false), 1618);
  }
</script>

<div class="box">
  <label for={testid}>{label}</label>
  <div class="row">
    <input id={testid} data-testid={testid} readonly autocomplete="off" spellcheck="false" {value} onfocus={(e) => e.currentTarget.select()} oncopy={() => oncopied?.()} />
    <button class="secondary" onclick={copy}>{copied ? t.copied : t.copy}</button>
  </div>
  {#if refused}<p class="error small" role="alert">{t.notCopied}</p>{/if}
</div>

<style>
  .row {
    display: flex;
    gap: var(--s3);
  }

  input {
    font-family: ui-monospace, 'SF Mono', Menlo, Consolas, monospace;
    font-size: var(--t-small);
  }
</style>
