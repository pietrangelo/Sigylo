<script lang="ts">
  // Opens a secret from a link (link mode) or from the recipient's private
  // inbox link (request mode). The envelope is fetched with one POST, which
  // may burn it, so it stays in memory: a mistyped passphrase can be retried
  // without asking the relay again. A file's chunks are kept as they arrive
  // for the same reason: a burning chunk comes only once.
  import { untrack } from 'svelte';
  import { bytesText, engine, errorCode, loadEngine, passphraseBytes } from '../lib/crypto';
  import { downloadChunks, mayRun } from '../lib/files';
  import { copyText } from '../lib/copy';
  import { t } from '../lib/i18n';
  import { anotherTryMayOpen, formatSize, mayHaveArrived, openMessage, relayMessage, sealMessage } from '../lib/messages';
  import { dropKeyFromAddress } from '../lib/links';
  import { onlyHere, settled } from '../lib/page.svelte';
  import { Relay, type Opened } from '../lib/relay';
  import { relayFetch, saveOpened } from '../lib/platform';

  let {
    mode,
    id,
    secret,
    expectsPassphrase,
    expectedSender = null,
  }: { mode: 'link' | 'inbox'; id: Uint8Array; secret: Uint8Array; expectsPassphrase: boolean;
    expectedSender?: Uint8Array | null;
  } = $props();

  const relay = new Relay(relayFetch);
  // A recipient usually comes without the engine cached: fetch it while they read the page.
  // Nothing here touches the relay, so nothing burns before the click.
  loadEngine().catch(() => {});
  let opened: Opened | null = null;
  const chunks: Uint8Array[] = [];
  let burned = $state(false);
  // Burned, not open yet, and another try can still open it: this page holds the only copy.
  let onlyCopyHere = $state(false);
  let needsPassphrase = $state(untrack(() => expectsPassphrase));
  let passphrase = $state('');
  let busy = $state(false);
  let downloading = $state(false);
  let error = $state('');
  let plaintext: string | null = $state(null);
  let file: { name: string; size: number; contents: Uint8Array } | null = $state(null);
  // Inbox only: the verified sender code, or null for an unsigned answer.
  let senderCode: string | null = $state(null);
  let visible = $state(true);
  // In the app: whether the last save worked. A browser never tells.
  let saved: boolean | null = $state(null);
  let savedOnce = $state(false);
  let copied: boolean | null = $state(null);
  // A try broke off before the relay's reply: "nothing here" next may be its doing.
  let brokeOff = false;

  $effect(() => {
    onlyHere.held = onlyCopyHere || (burned && file !== null && !savedOnce);
    return () => (onlyHere.held = false);
  });

  async function save() {
    if (file === null) return;
    saved = null;
    saved = await saveOpened(file.name, file.contents);
    savedOnce ||= saved !== false;
  }

  /** The file a manifest stands for, once every chunk is in. */
  async function openFile(manifest: Uint8Array): Promise<boolean> {
    const info = engine.fileInfo(manifest);
    if (info === undefined) return false;
    const { name, size } = info;
    const expected = info.chunks;
    info.free();
    // The relay's count is only a hint; the sealed manifest decides.
    if (opened?.chunks !== expected) throw new Error('NotAuthentic');
    downloading = true;
    onlyCopyHere = burned;
    const result = await downloadChunks(relay, id, expected, opened.claim, chunks);
    if (!result.ok) {
      error = result.error === 'NotFound' ? t.errFileIncomplete : relayMessage(result.error);
      onlyCopyHere = burned && anotherTryMayOpen(result.error, needsPassphrase);
      return true;
    }
    file = { name, size, contents: engine.openFile(manifest, result.value) };
    chunks.length = 0;
    return true;
  }

  async function open(event: SubmitEvent) {
    event.preventDefault();
    busy = true;
    error = '';
    try {
      await loadEngine();
      if (opened === null) {
        const result = await relay.open(id);
        if (!result.ok) {
          error = openMessage(result.error, mode === 'inbox', brokeOff);
          // The relay may have burned it with only its reply lost.
          brokeOff ||= mayHaveArrived(result.error);
          return;
        }
        opened = result.value;
        burned = result.value.burned;
        // The sealed data says it, not the link: a stray or missing `/p` changes nothing.
        needsPassphrase = engine.envelopeNeedsPassphrase(opened.envelope);
        if (needsPassphrase && passphrase === '') {
          onlyCopyHere = burned;
          return;
        }
      }
      const pass = passphraseBytes(needsPassphrase ? passphrase : '');
      const envelope = opened.envelope;
      let bytes: Uint8Array;
      if (mode === 'link') {
        bytes = engine.openLink(envelope, secret, pass);
      } else {
        // Throws NotAuthentic, like a tampered envelope, if a signature does not verify.
        const received = engine.openAsRecipient(envelope, secret, pass, expectedSender ?? undefined);
        bytes = received.plaintext;
        senderCode = received.senderCode ?? null;
        received.free();
      }
      try {
        const isFile = await openFile(bytes);
        if (!isFile) plaintext = bytesText(bytes);
      } finally {
        bytes.fill(0);
      }
      if (plaintext === null && file === null) return;
      opened = null;
      // The key has done its job: drop it from the address bar and history entry.
      dropKeyFromAddress();
    } catch (e) {
      const code = errorCode(e);
      error = sealMessage(code);
      onlyCopyHere = burned && anotherTryMayOpen(code, needsPassphrase);
      // A damaged piece of a file still on the relay: fetch all of them again.
      if (!burned) chunks.length = 0;
    } finally {
      busy = false;
      downloading = false;
    }
  }

  async function copy() {
    if (plaintext !== null) copied = await copyText(plaintext);
  }
</script>

<section class="card stack">
  {#if file !== null}
    <h2>{mode === 'inbox' ? t.inboxTitle : t.revealTitle}</h2>
    <p class={burned ? 'notice' : 'success'} data-testid="retention-note">{burned ? t.burnedFile : t.readableUntil}</p>
    {#if mode === 'inbox' && senderCode !== null}
      <div class="sender" data-testid="signed">
        <p class="small muted">{t.signedBy}</p>
        <p class="code" data-testid="sender-code">{senderCode}</p>
        <p class="small muted">{expectedSender === null ? t.signedHint : t.expectedSenderOk}</p>
      </div>
    {:else if mode === 'inbox'}
      <p class="notice" data-testid="unsigned">{t.unsigned}</p>
    {/if}
    <!-- The name is the sealer's word, not the page's: framed, and kept from reordering the text around it. -->
    <p class="file"><span class="muted small">{t.fileNamed}</span><br /><bdi class="name" data-testid="file-name">{file.name}</bdi> <span class="muted">{formatSize(file.size)}</span></p>
    {#if mayRun(file.name)}<p class="notice" data-testid="file-runs">{t.fileRuns}</p>{/if}
    <p class="muted small" data-testid="file-unchecked">{t.fileUnchecked}{#if mode === 'link'}{' '}{t.senderUnknown}{/if}</p>
    <button class="primary" onclick={save} data-testid="save-file">{t.saveFile}</button>
    {#if saved !== null}<p class={saved ? 'success' : 'error'} role="status" data-testid="saved">{saved ? t.fileSaved : t.fileNotSaved}</p>{/if}
  {:else if plaintext !== null}
    <h2>{mode === 'inbox' ? t.inboxTitle : t.revealTitle}</h2>
    <p class={burned ? 'notice' : 'success'} data-testid="retention-note">{burned ? t.burned : t.readableUntil}</p>
    {#if mode === 'inbox' && senderCode !== null}
      <div class="sender" data-testid="signed">
        <p class="small muted">{t.signedBy}</p>
        <p class="code" data-testid="sender-code">{senderCode}</p>
        <p class="small muted">{expectedSender === null ? t.signedHint : t.expectedSenderOk}</p>
      </div>
    {:else if mode === 'inbox'}
      <p class="notice" data-testid="unsigned">{t.unsigned}</p>
    {/if}
    {#if visible}
      <textarea readonly autocomplete="off" spellcheck="false" data-testid="plaintext" value={plaintext}></textarea>
    {:else}
      <p class="muted">••••••••</p>
    {/if}
    <div class="row">
      <button class="primary" onclick={copy}>{t.copy}</button>
      <button class="secondary" onclick={() => (visible = !visible)}>{visible ? t.hide : t.show}</button>
    </div>
    {#if copied !== null}<p class={copied ? 'success' : 'error'} role="status" data-testid="copied">{copied ? t.copied : t.notCopied}</p>{/if}
    {#if mode === 'link'}<p class="muted small" data-testid="sender-unknown">{t.senderUnknown}</p>{/if}
  {:else}
    <h2>{mode === 'inbox' ? t.inboxTitle : t.revealTitle}</h2>
    <p class="muted">{t.revealIntro}</p>
    <form class="stack" onsubmit={open}>
      {#if onlyCopyHere}<p class="notice" role="status" data-testid="only-copy">{t.onlyCopyHere}</p>{/if}
      {#if needsPassphrase}
        <div>
          <label for="open-passphrase">{t.needPassphrase}</label>
          <!-- Not type="password": the browser would save it as the account's password. -->
          <input id="open-passphrase" type="text" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" bind:value={passphrase} required data-testid="open-passphrase" />
        </div>
      {/if}
      {#if error}<p class="error" role="alert" data-testid="open-error">{error}</p>{/if}
      <button class="primary" type="submit" disabled={busy || !settled.yet} data-testid="reveal">{downloading ? t.downloading : busy ? t.opening : error ? t.retry : t.reveal}</button>
    </form>
  {/if}
</section>

<style>
  .row {
    display: flex;
    gap: var(--s3);
  }

  .file {
    overflow-wrap: anywhere;
  }

  .name {
    display: inline-block;
    border: 1px solid var(--line);
    border-radius: var(--radius);
    padding: var(--s2) var(--s4);
    font-weight: 600;
  }
</style>
