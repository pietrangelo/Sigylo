import { execFile } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import { promisify } from 'node:util';
import { type APIRequestContext, type Browser, type Page, type Request } from '@playwright/test';
import { expect, test } from './fixtures';
import { catalogs } from '../src/lib/i18n';
import { legal } from '../src/lib/legal';

const SECRET = 'password del DB: cavallo-corretto-batteria-graffetta 🔐';

let freshClients = 0;

async function freshPage(browser: Browser, address?: string): Promise<Page> {
  // Its own client address, so the per-address write limit of the rest of the suite does not apply.
  // Without one, every fresh page of the run would share a single allowance.
  freshClients += 1;
  const own = address ?? `172.${16 + (process.pid % 16)}.${freshClients >> 8}.${freshClients & 255}`;
  const context = await browser.newContext({ extraHTTPHeaders: { 'CF-Connecting-IP': own } });
  return context.newPage();
}

async function sealSecret(page: Page, options: { passphrase?: string; retention?: 'burn' | 'expiry' } = {}) {
  await page.goto('/');
  await page.getByTestId('secret').fill(SECRET);
  if (options.retention === 'expiry') await page.getByTestId('retention-expiry').check();
  if (options.passphrase) {
    await page.getByTestId('with-passphrase').check();
    await page.getByTestId('passphrase').fill(options.passphrase);
  }
  await page.getByTestId('seal').click();
  await expect(page.getByTestId('sent')).toBeVisible();
  return {
    link: await page.getByTestId('secret-link').inputValue(),
    revoke: await page.getByTestId('revoke-link').inputValue(),
  };
}

/** Copies a link by hand, as from a browser that refuses the clipboard to pages. */
async function copied(page: Page, testid: string): Promise<void> {
  await page.getByTestId(testid).focus();
  await page.getByTestId(testid).press('ControlOrMeta+c');
}

test('burn after reading: opens once with the passphrase, then is gone', async ({ page, browser }) => {
  const { link } = await sealSecret(page, { passphrase: 'seconda chiave' });
  expect(link).toMatch(/\/#\/s\/[A-Za-z0-9_-]{22}\/[A-Za-z0-9_-]{43}\/p$/);

  const reader = await freshPage(browser);
  await reader.goto(link);
  await reader.getByTestId('open-passphrase').fill('sbagliata');
  await reader.getByTestId('reveal').click();
  await expect(reader.getByTestId('open-error')).toBeVisible();
  // The envelope was burned by that read but is still in memory: retry works,
  // and the page says that closing it would lose the secret.
  await expect(reader.getByTestId('only-copy')).toHaveText(catalogs.it.onlyCopyHere);
  await reader.getByTestId('open-passphrase').fill('seconda chiave');
  await reader.getByTestId('reveal').click();
  await expect(reader.getByTestId('plaintext')).toHaveValue(SECRET);
  await expect(reader.getByTestId('retention-note')).toHaveClass(/notice/);
  expect(new URL(reader.url()).hash).toBe('');
  // Neither the secret nor the links are kept by the browser's form memory (Firefox's session store).
  for (const field of [reader.getByTestId('plaintext'), page.getByTestId('secret-link'), page.getByTestId('revoke-link')]) {
    await expect(field).toHaveAttribute('autocomplete', 'off');
    await expect(field).toHaveAttribute('spellcheck', 'false');
  }

  const latecomer = await freshPage(browser);
  await latecomer.goto(link);
  await latecomer.getByTestId('open-passphrase').fill('seconda chiave');
  await latecomer.getByTestId('reveal').click();
  await expect(latecomer.getByTestId('open-error')).toContainText('Non c');
});

// 2.5 MiB: three chunks, the last one short. The marker sits at both ends.
const MARKER = 'contenuto riservato del file 4c1d';
function fileContents(): Buffer {
  const contents = Buffer.alloc(2.5 * 1024 * 1024, 0x2e);
  contents.write(MARKER, 0);
  contents.write(MARKER, contents.length - MARKER.length);
  return contents;
}

async function sealFile(page: Page, options: { retention?: 'burn' | 'expiry' } = {}) {
  await page.goto('/');
  await page.getByTestId('kind-file').check();
  await page.getByTestId('file').setInputFiles({ name: 'Bilancio 2026 è pronto.xlsx', mimeType: 'text/html', buffer: fileContents() });
  if (options.retention === 'expiry') await page.getByTestId('retention-expiry').check();
  await page.getByTestId('seal').click();
  await expect(page.getByTestId('sent')).toBeVisible();
  return { link: await page.getByTestId('secret-link').inputValue(), revoke: await page.getByTestId('revoke-link').inputValue() };
}

async function openAndSave(reader: Page, link: string): Promise<{ name: string; contents: Buffer }> {
  await reader.goto(link);
  await reader.getByTestId('reveal').click();
  const name = reader.getByTestId('file-name');
  const error = reader.getByTestId('open-error');
  await expect(name.or(error)).toBeVisible({ timeout: 15_000 });
  // If the page said why it could not open the file, the report shows it.
  expect(await error.allTextContents()).toEqual([]);
  await expect(name).toHaveText('Bilancio 2026 è pronto.xlsx');
  const [download] = await Promise.all([reader.waitForEvent('download'), reader.getByTestId('save-file').click()]);
  return { name: download.suggestedFilename(), contents: await readFile((await download.path())!) };
}

test('a file sealed by link: saved once, then gone', async ({ page, browser }) => {
  const { link } = await sealFile(page);
  const reader = await freshPage(browser);
  const saved = await openAndSave(reader, link);
  expect(saved.name).toBe('Bilancio 2026 è pronto.xlsx');
  expect(saved.contents.equals(fileContents())).toBe(true);
  await expect(reader.getByTestId('retention-note')).toHaveClass(/notice/);
  expect(new URL(reader.url()).hash).toBe('');

  const latecomer = await freshPage(browser);
  await latecomer.goto(link);
  await latecomer.getByTestId('reveal').click();
  await expect(latecomer.getByTestId('open-error')).toContainText('Non c');
});

test('a file kept until expiry can be saved more than once', async ({ page, browser }) => {
  const { link } = await sealFile(page, { retention: 'expiry' });
  for (let i = 0; i < 2; i++) {
    const saved = await openAndSave(await freshPage(browser), link);
    expect(saved.contents.equals(fileContents())).toBe(true);
  }
});

/** How many objects the local R2 bucket holds (scripts/e2e.sh passes its state directory). */
function r2Objects(): number {
  try {
    return readdirSync(`${process.env.SIGYLO_E2E_STATE}/v3/r2/sigylo-chunks/blobs`).length;
  } catch {
    return 0;
  }
}

test('a file lives in R2, its records in the vault; revoking empties R2', async ({ page }) => {
  test.skip(!process.env.SIGYLO_E2E_STATE, 'needs scripts/e2e.sh');
  const before = r2Objects();
  const { revoke } = await sealFile(page, { retention: 'expiry' });
  // The sealed manifest and its three chunks.
  expect(r2Objects()).toBe(before + 4);

  const sender = await page.context().newPage();
  await sender.goto(revoke);
  await sender.getByTestId('revoke').click();
  await expect(sender.getByTestId('revoked')).toBeVisible();
  // Revoking deletes a file's chunks from R2 at once, not at the next cron,
  // so revoking in a loop cannot pile objects up in R2.
  await expect.poll(r2Objects).toBe(before);
});

/** Runs the relay's cron (every 15 minutes in production): its status is the run's outcome. */
async function cron(request: APIRequestContext): Promise<number> {
  return (await request.get('/cdn-cgi/local/scheduled')).status();
}

/** Edits the local vault's records, as time or damage would, and gives back what `edit` returns. */
function inVault<T>(edit: (vault: DatabaseSync) => T): T {
  const directory = `${process.env.SIGYLO_E2E_STATE}/v3/do/sigylo-SigyloVault`;
  const file = readdirSync(directory).find((name) => name.endsWith('.sqlite') && name !== 'metadata.sqlite');
  const vault = new DatabaseSync(`${directory}/${file}`);
  try {
    return edit(vault);
  } finally {
    vault.close();
  }
}

/**
 * Makes the last entry of a time index (`x` expiry, `g` garbage: see
 * crates/vault/src/core/keys.rs) due a minute ago, in its key and in the
 * record it names, and gives back that record's key.
 */
function makeDue(index: 'x' | 'g'): string {
  return inVault((vault) => {
    const last = vault.prepare('SELECT key FROM _cf_KV WHERE key GLOB ? ORDER BY key DESC LIMIT 1');
    const key = String(last.get(`${index}*`)?.key);
    const [due, rest] = [key.slice(1, 17), key.slice(17)];
    const past = (BigInt(Math.floor(Date.now() / 1000)) - 60n).toString(16).padStart(16, '0');
    const record = index === 'x' ? rest : `o${rest}`;
    const hex = String(vault.prepare('SELECT hex(value) AS hex FROM _cf_KV WHERE key = ?').get(record)?.hex);
    const aged = hex.toLowerCase().replace(due, past);
    expect(aged).not.toBe(hex.toLowerCase());
    vault.prepare('UPDATE _cf_KV SET value = ? WHERE key = ?').run(Buffer.from(aged, 'hex'), record);
    vault.prepare('UPDATE _cf_KV SET key = ? WHERE key = ?').run(`${index}${past}${rest}`, key);
    return record;
  });
}

const inStore = (key: string) =>
  inVault((vault) => vault.prepare('SELECT 1 FROM _cf_KV WHERE key = ?').get(key) !== undefined);

test('the cron deletes what expired, first its record and then its ciphertext', async ({ page, request }) => {
  test.skip(!process.env.SIGYLO_E2E_STATE, 'needs scripts/e2e.sh');
  const before = r2Objects();
  await sealSecret(page, { retention: 'expiry' });
  expect(await cron(request)).toBe(200);
  expect(r2Objects()).toBe(before + 1);

  const deposit = makeDue('x');
  expect(await cron(request)).toBe(200);
  expect(inStore(deposit)).toBe(false);
  // The ciphertext waits a few minutes more, for whoever was reading it.
  expect(r2Objects()).toBe(before + 1);
  const object = makeDue('g');
  expect(await cron(request)).toBe(200);
  expect(r2Objects()).toBe(before);
  expect(inStore(object)).toBe(false);
});

test('a record nobody can read fails one cron run, where the owner sees it, and stops nothing', async ({
  page,
  browser,
  request,
}) => {
  test.skip(!process.env.SIGYLO_E2E_STATE, 'needs scripts/e2e.sh');
  await sealSecret(page, { retention: 'expiry' });
  const damaged = makeDue('x');
  // Another version of the record, in the first byte after the storage's own four.
  const newer = "UPDATE _cf_KV SET value = substr(value, 1, 4) || x'09' || substr(value, 6) WHERE key = ?";
  inVault((vault) => vault.prepare(newer).run(damaged));
  await sealSecret(await freshPage(browser), { retention: 'expiry' });
  const next = makeDue('x');
  expect(await cron(request)).toBe(500);
  expect(inStore(next)).toBe(false);
  expect(inStore(damaged)).toBe(true);
  expect(await cron(request)).toBe(200);
});

test('the operator destroys a reported secret by its id alone', async ({ page, browser }) => {
  test.skip(!process.env.SIGYLO_E2E_STATE, 'needs scripts/e2e.sh');
  const other = await sealSecret(page, { retention: 'expiry' });
  // Cloudflare's own way to list and delete the bucket's objects, over the local bucket.
  const r2 = `${process.env.SIGYLO_E2E_STATE}/v3/r2/miniflare-R2BucketObject`;
  const file = readdirSync(r2).find((name) => name.endsWith('.sqlite') && name !== 'metadata.sqlite');
  const bucket = new DatabaseSync(`${r2}/${file}`);
  const cloudflare = createServer((asked, reply) => {
    const { pathname } = new URL(asked.url!, 'http://localhost');
    const objects = '/accounts/me/r2/buckets/sigylo-chunks/objects';
    const allowed = asked.headers.authorization === 'Bearer token' && asked.headers['cf-r2-jurisdiction'] === 'eu';
    if (allowed && asked.method === 'GET' && pathname === objects) {
      const result = bucket.prepare('SELECT key, etag FROM _mf_objects').all();
      reply.end(JSON.stringify({ success: true, result, result_info: { is_truncated: false } }));
    } else if (allowed && asked.method === 'DELETE' && pathname.startsWith(`${objects}/`)) {
      bucket.prepare('DELETE FROM _mf_objects WHERE key = ?').run(pathname.slice(objects.length + 1));
      reply.end('{"success":true}');
    } else reply.writeHead(403).end();
  });
  await new Promise<void>((listening) => cloudflare.listen(0, '127.0.0.1', listening));
  const { port } = cloudflare.address() as AddressInfo;
  const destroy = (id: string) =>
    promisify(execFile)(
      'python3',
      ['-I', '../scripts/destroy-reported.py', id, '--relay', new URL(page.url()).origin, '--cloudflare', `http://127.0.0.1:${port}`],
      { env: { ...process.env, CLOUDFLARE_ACCOUNT_ID: 'me', CLOUDFLARE_API_TOKEN: 'token' } },
    );
  try {
    const kept = await sealFile(page, { retention: 'expiry' });
    const [id, key] = new URL(kept.link).hash.split('/').slice(2);
    // The key is refused, wherever it comes from.
    await expect(destroy(`${id}/${key}`)).rejects.toThrow(/what follows them is the key/);
    expect((await destroy(id!)).stdout).toContain('deleted 4 of 4 objects');
    const reader = await freshPage(browser);
    await reader.goto(kept.link);
    await reader.getByTestId('reveal').click();
    await expect(reader.getByTestId('open-error')).toBeVisible();
    await reader.goto('/');
    await reader.goto(other.link);
    await reader.getByTestId('reveal').click();
    await expect(reader.getByTestId('plaintext')).toHaveValue(SECRET);
    // A read-once one goes by being opened.
    const once = await sealSecret(page);
    expect((await destroy(new URL(once.link).hash.split('/')[2]!)).stdout).toContain('gone');
  } finally {
    cloudflare.close();
    bucket.close();
  }
});

test('the API answers no other method, no page elsewhere, and nothing that could be framed', async ({ request }) => {
  const address = `/api/requests/${'A'.repeat(22)}`;
  const reply = await request.get(address);
  expect(reply.status()).toBe(404);
  expect(reply.headers()['content-security-policy']).toBe("default-src 'none'; frame-ancestors 'none'");
  expect(reply.headers()['cross-origin-resource-policy']).toBe('same-origin');
  expect(reply.headers()['strict-transport-security']).toContain('max-age=');
  // The runtime's library takes a method it does not know for a GET.
  for (const method of ['PROPFIND', 'PURGE', 'DELETE']) {
    expect((await request.fetch(address, { method })).status(), method).toBe(405);
  }
  // What a page elsewhere sends when it prefetches the address on speculation.
  const prefetch = await request.get(address, { headers: { 'Sec-Fetch-Site': 'none' } });
  expect(prefetch.status()).toBe(403);
});

test('a burned secret leaves R2 as it is read', async ({ page, browser }) => {
  test.skip(!process.env.SIGYLO_E2E_STATE, 'needs scripts/e2e.sh');
  const before = r2Objects();
  const { link } = await sealSecret(page);
  expect(r2Objects()).toBe(before + 1);
  const reader = await freshPage(browser);
  await reader.goto(link);
  await reader.getByTestId('reveal').click();
  await expect(reader.getByTestId('plaintext')).toHaveValue(SECRET);
  await expect.poll(r2Objects).toBe(before);
});

test('request mode: a file sealed to the recipient’s post-quantum key', async ({ page, browser }) => {
  await page.goto('/');
  await page.getByTestId('tab-receive').click();
  await page.getByTestId('create-request').click();
  const requestLink = await page.getByTestId('request-link').inputValue();
  const inboxLink = await page.getByTestId('inbox-link').inputValue();

  const sender = await freshPage(browser);
  await sender.goto(requestLink);
  await sender.getByTestId('kind-file').check();
  await sender.getByTestId('file').setInputFiles({ name: 'Bilancio 2026 è pronto.xlsx', mimeType: 'application/vnd.ms-excel', buffer: fileContents() });
  await sender.getByTestId('answer').click();
  await expect(sender.getByTestId('answered')).toBeVisible();

  const saved = await openAndSave(await freshPage(browser), inboxLink);
  expect(saved.contents.equals(fileContents())).toBe(true);
});

test('until expiry: readable more than once', async ({ page, browser }) => {
  const { link } = await sealSecret(page, { retention: 'expiry' });
  for (let i = 0; i < 2; i++) {
    const reader = await freshPage(browser);
    await reader.goto(link);
    await reader.getByTestId('reveal').click();
    await expect(reader.getByTestId('plaintext')).toHaveValue(SECRET);
    await expect(reader.getByTestId('retention-note')).toHaveClass(/success/);
  }
});

test('the sender can destroy a secret before it is read', async ({ page, browser }) => {
  const { link, revoke } = await sealSecret(page);
  const sender = await freshPage(browser);
  await sender.goto(revoke);
  await sender.getByTestId('revoke').click();
  await expect(sender.getByTestId('revoked')).toBeVisible();

  const reader = await freshPage(browser);
  await reader.goto(link);
  await reader.getByTestId('reveal').click();
  await expect(reader.getByTestId('open-error')).toBeVisible();
});

test('destroying a secret someone already opened says so', async ({ page, browser }) => {
  const { link, revoke } = await sealSecret(page);
  const reader = await freshPage(browser);
  await reader.goto(link);
  await reader.getByTestId('reveal').click();
  await expect(reader.getByTestId('plaintext')).toHaveValue(SECRET);

  const sender = await freshPage(browser);
  await sender.goto(revoke);
  await sender.getByTestId('revoke').click();
  await expect(sender.getByTestId('already-gone')).toHaveText(catalogs.it.alreadyGone);
  await expect(sender.getByTestId('revoked')).toHaveCount(0);
});

test('a passphrase survives a tab change, is never empty, and the result says if it is needed', async ({ page, browser }) => {
  await page.goto('/');
  await page.getByTestId('secret').fill(SECRET);
  await page.getByTestId('with-passphrase').check();
  // Ticked but empty: refused, not sealed without.
  await page.getByTestId('seal').click();
  await expect(page.getByTestId('passphrase')).toBeFocused();
  await expect(page.getByTestId('sent')).toHaveCount(0);

  await page.getByTestId('passphrase').fill('quattro parole a caso');
  await page.getByTestId('tab-receive').click();
  await page.getByTestId('tab-send').click();
  await expect(page.getByTestId('with-passphrase')).toBeChecked();
  await expect(page.getByTestId('passphrase')).toHaveValue('quattro parole a caso');
  await page.getByTestId('seal').click();
  await expect(page.getByTestId('opens-with')).toHaveText(catalogs.it.opensWithPassphrase);

  // Opened without the link's hint, the page finds out only once the server copy is gone.
  const reader = await freshPage(browser);
  await reader.goto((await page.getByTestId('secret-link').inputValue()).replace(/\/p$/, ''));
  await reader.getByTestId('reveal').click();
  await expect(reader.getByTestId('only-copy')).toBeVisible();
  await reader.getByTestId('open-passphrase').fill('quattro parole a caso');
  await reader.getByTestId('reveal').click();
  await expect(reader.getByTestId('plaintext')).toHaveValue(SECRET);
  await expect(reader.getByTestId('only-copy')).toHaveCount(0);

  // The next secret starts clean, and a tick taken off drops the passphrase.
  await page.getByRole('button', { name: catalogs.it.another }).click();
  await expect(page.getByTestId('with-passphrase')).not.toBeChecked();
  await page.getByTestId('secret').fill(SECRET);
  await page.getByTestId('with-passphrase').check();
  await page.getByTestId('passphrase').fill('ripensamento');
  await page.getByTestId('with-passphrase').uncheck();
  await page.getByTestId('seal').click();
  await expect(page.getByTestId('opens-with')).toHaveText(catalogs.it.opensWithLink);
  expect(await page.getByTestId('secret-link').inputValue()).not.toMatch(/\/p$/);
});

test('a secret kept until expiry is not called the only copy after a wrong passphrase', async ({ page, browser }) => {
  const { link } = await sealSecret(page, { passphrase: 'quella giusta', retention: 'expiry' });
  const reader = await freshPage(browser);
  await reader.goto(link);
  await reader.getByTestId('open-passphrase').fill('sbagliata');
  await reader.getByTestId('reveal').click();
  await expect(reader.getByTestId('open-error')).toBeVisible();
  await expect(reader.getByTestId('only-copy')).toHaveCount(0);
});

test('switching tabs keeps the links just made, and a request keeps its own lifetime', async ({ page }) => {
  await page.goto('/');
  await page.getByTestId('lifetime').selectOption('300');
  await page.getByTestId('secret').fill(SECRET);
  await page.getByTestId('seal').click();
  const link = await page.getByTestId('secret-link').inputValue();
  // A click on the tab already open, by habit, must not throw the only copy away.
  await page.getByTestId('tab-send').click();
  await expect(page.getByTestId('secret-link')).toHaveValue(link);

  await page.getByTestId('tab-receive').click();
  // The five minutes chosen for the secret are not a request lifetime.
  await expect(page.locator('#request-lifetime')).toHaveValue('86400');
  await page.getByTestId('create-request').click();
  const inbox = await page.getByTestId('inbox-link').inputValue();
  await page.getByTestId('tab-receive').click();
  await page.getByTestId('tab-send').click();
  await expect(page.getByTestId('secret-link')).toHaveValue(link);
  await page.getByTestId('tab-receive').click();
  await expect(page.getByTestId('inbox-link')).toHaveValue(inbox);

  await page.getByTestId('another-request').click();
  await expect(page.getByTestId('create-request')).toBeVisible();
});

async function createRequest(page: Page, expectedSender?: string): Promise<{ requestLink: string; inboxLink: string }> {
  await page.goto('/');
  await page.getByTestId('tab-receive').click();
  if (expectedSender !== undefined) await page.getByTestId('expected-sender').fill(expectedSender);
  await page.getByTestId('create-request').click();
  return {
    requestLink: await page.getByTestId('request-link').inputValue(),
    inboxLink: await page.getByTestId('inbox-link').inputValue(),
  };
}

const SENDER_CODE = /^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){4}$/;

test('request mode: sealed to the recipient’s post-quantum key and signed by the sender', async ({ page, browser }) => {
  const { requestLink, inboxLink } = await createRequest(page);

  const sender = await freshPage(browser);
  await sender.goto(requestLink);
  await expect(sender.getByTestId('sender-code')).toHaveText(SENDER_CODE);
  const code = await sender.getByTestId('sender-code').textContent();
  await expect(sender.getByTestId('who-asks')).toHaveText(catalogs.it.answerWho);
  await sender.getByTestId('secret').fill(SECRET);
  await sender.getByTestId('answer').click();
  await expect(sender.getByTestId('answered')).toBeVisible();

  const recipient = await freshPage(browser);
  await recipient.goto(inboxLink);
  await recipient.getByTestId('reveal').click();
  await expect(recipient.getByTestId('plaintext')).toHaveValue(SECRET);
  await expect(recipient.getByTestId('sender-code')).toHaveText(code!);
  await expect(recipient.getByTestId('unsigned')).toHaveCount(0);

  // The answer burned: a second visit warns that someone else may have read it.
  const later = await freshPage(browser);
  await later.goto(inboxLink);
  await later.getByTestId('reveal').click();
  await expect(later.getByTestId('open-error')).toHaveText(catalogs.it.inboxEmpty);
});

async function senderCodeOf(page: Page): Promise<string> {
  await page.goto('/#/me');
  await expect(page.getByTestId('sender-code')).toHaveText(SENDER_CODE);
  return (await page.getByTestId('sender-code').textContent())!;
}

test('a request can wait for one expected sender, and only that sender', async ({ page, browser }) => {
  const alice = await freshPage(browser);
  const code = await senderCodeOf(alice);
  await alice.reload();
  await expect(alice.getByTestId('sender-code'), 'the code survives a reload').toHaveText(code);
  // Typed loosely, as dictated over the phone.
  const { requestLink, inboxLink } = await createRequest(page, code.toLowerCase().replaceAll('-', ' '));
  expect(requestLink).not.toContain(code);
  expect(requestLink.split('/')).toHaveLength(8);

  const stranger = await freshPage(browser);
  await stranger.goto(requestLink);
  await expect(stranger.getByTestId('not-expected')).toBeVisible();
  await expect(stranger.getByTestId('sender-code'), 'another browser is another sender').not.toHaveText(code);
  await expect(stranger.getByTestId('answer')).toHaveCount(0);

  await alice.goto(requestLink);
  await alice.getByTestId('secret').fill(SECRET);
  await alice.getByTestId('answer').click();
  await expect(alice.getByTestId('answered')).toBeVisible();

  const recipient = await freshPage(browser);
  await recipient.goto(inboxLink);
  await recipient.getByTestId('reveal').click();
  await expect(recipient.getByTestId('plaintext')).toHaveValue(SECRET);
  await expect(recipient.getByTestId('sender-code')).toHaveText(code);
  // Checked against the request, whoever made it: no promise about the person.
  await expect(recipient.getByTestId('signed')).toContainText(catalogs.it.expectedSenderOk);
});

test('a sender code can be replaced by a new one, for good', async ({ browser }) => {
  const page = await freshPage(browser);
  const code = await senderCodeOf(page);
  await page.getByTestId('replace-code').click();
  await expect(page.getByTestId('sender-code'), 'nothing changes before the warning is accepted').toHaveText(code);
  await page.getByTestId('confirm-replace-code').click();
  await expect(page.getByTestId('sender-code')).not.toHaveText(code);
  await expect(page.getByTestId('sender-code')).toHaveText(SENDER_CODE);
  const replaced = (await page.getByTestId('sender-code').textContent())!;
  await page.reload();
  await expect(page.getByTestId('sender-code')).toHaveText(replaced);
});

test.describe('adversary', () => {
  test('an answer from anyone but the expected sender is refused unread, even bypassing the page', async ({ page, browser }) => {
    const alice = await freshPage(browser);
    const { requestLink, inboxLink } = await createRequest(page, await senderCodeOf(alice));
    // Mallory drops the pin from the request link, so her page lets her answer.
    const mallory = await freshPage(browser);
    await mallory.goto(requestLink.replace(/\/[A-Za-z0-9_-]{43}$/, ''));
    await mallory.getByTestId('secret').fill('a fake secret from mallory');
    await mallory.getByTestId('answer').click();
    await expect(mallory.getByTestId('answered')).toBeVisible();
    // The real sender learns the request was used up.
    await alice.goto(requestLink);
    await alice.getByTestId('secret').fill(SECRET);
    await alice.getByTestId('answer').click();
    await expect(alice.getByTestId('answer-error')).toHaveText(catalogs.it.requestGone);

    const recipient = await freshPage(browser);
    await recipient.goto(inboxLink);
    await recipient.getByTestId('reveal').click();
    await expect(recipient.getByTestId('open-error')).toHaveText(catalogs.it.errUnexpectedSender);
    // Burned, but no retry can open it: nobody is told to keep this page.
    await expect(recipient.getByTestId('only-copy')).toHaveCount(0);
    await expect(recipient.getByTestId('plaintext')).toHaveCount(0);
  });

  test('a mistyped expected sender code is refused before any request exists', async ({ page }) => {
    const posts: Request[] = [];
    page.on('request', (r) => r.url().includes('/api/requests') && posts.push(r));
    await page.goto('/');
    await page.getByTestId('tab-receive').click();
    await page.getByTestId('expected-sender').fill('GHDW-RWEX-C79Z-J2JG-YKF');
    await page.getByTestId('create-request').click();
    await expect(page.getByRole('alert')).toHaveText(catalogs.it.errSenderCode);
    expect(posts).toHaveLength(0);
  });

  test('a request link with another fingerprint refuses to seal and sends nothing', async ({ page, browser }) => {
    await page.goto('/');
    await page.getByTestId('tab-receive').click();
    await page.getByTestId('create-request').click();
    const requestLink = await page.getByTestId('request-link').inputValue();
    const forged = requestLink.replace(/\/[A-Za-z0-9_-]{43}$/, `/${'A'.repeat(42)}Q`);

    const victim = await freshPage(browser);
    const answers: Request[] = [];
    victim.on('request', (r) => r.url().includes('/answer') && answers.push(r));
    await victim.goto(forged);
    await victim.getByTestId('secret').fill(SECRET);
    await victim.getByTestId('answer').click();
    await expect(victim.getByTestId('answer-error')).toContainText('non corrisponde');
    expect(answers).toHaveLength(0);
  });

  test('no key, passphrase or plaintext ever leaves the browser', async ({ page, browser }) => {
    const outgoing: { url: string; body: string }[] = [];
    const record = (r: Request) => outgoing.push({ url: r.url(), body: r.postData() ?? '' });
    page.on('request', record);
    const { link } = await sealSecret(page, { passphrase: 'seconda chiave' });

    const reader = await freshPage(browser);
    reader.on('request', record);
    await reader.goto(link);
    await reader.getByTestId('open-passphrase').fill('seconda chiave');
    await reader.getByTestId('reveal').click();
    await expect(reader.getByTestId('plaintext')).toHaveValue(SECRET);

    const key = link.split('/').at(-2)!;
    const origin = new URL(link).origin;
    for (const { url, body } of outgoing) {
      expect(new URL(url).origin, url).toBe(origin);
      for (const leak of [key, 'seconda chiave', 'cavallo-corretto']) {
        expect(url.includes(leak) || body.includes(leak), `${leak} leaked in ${url}`).toBe(false);
      }
    }
  });

  test('no file byte, file name or key leaves the browser unsealed', async ({ page, browser }) => {
    const outgoing: { url: string; body: Buffer }[] = [];
    const record = (r: Request) => outgoing.push({ url: r.url(), body: r.postDataBuffer() ?? Buffer.alloc(0) });
    page.on('request', record);
    const { link } = await sealFile(page);
    const reader = await freshPage(browser);
    reader.on('request', record);
    await openAndSave(reader, link);

    const key = link.split('/').at(-1)!;
    expect(outgoing.filter((o) => o.url.includes('/chunks/')).length).toBe(6);
    for (const { url, body } of outgoing) {
      for (const leak of [key, MARKER, 'Bilancio']) {
        expect(url.includes(leak) || body.includes(leak), `${leak} leaked in ${url}`).toBe(false);
      }
    }
  });

  test('chunks of a burned file go only to whoever opened it', async ({ page, request, browser }) => {
    const { link } = await sealFile(page);
    const id = link.split('/').at(-2)!;
    // Before anyone opens it, chunks are not served, and a GET never is.
    expect((await request.get(`/api/secrets/${id}/chunks/0/open`)).status()).toBe(405);
    expect((await request.post(`/api/secrets/${id}/chunks/0/open`, { data: {} })).status()).toBe(404);

    const reader = await freshPage(browser);
    const responses: string[] = [];
    reader.on('response', (r) => r.url().endsWith('/open') && !r.url().includes('/chunks/') && responses.push(r.url()));
    await openAndSave(reader, link);
    // Afterwards the chunks are gone, claim or no claim, and nothing can be added,
    // not even a chunk of a size the sealer makes (256 + 16 bytes).
    for (const body of [{}, { claim: 'A'.repeat(43) }]) {
      expect((await request.post(`/api/secrets/${id}/chunks/2/open`, { data: body })).status()).toBe(404);
    }
    const refill = await request.post(`/api/secrets/${id}/chunks/0`, { data: Buffer.alloc(272, 1), headers: { 'Content-Type': 'application/octet-stream' } });
    expect(refill.status()).toBe(404);
    expect(responses).toHaveLength(1);
  });

  test('the page runs under the strict policy without violations', async ({ page, browser }) => {
    const violations: string[] = [];
    // Every violation (Trusted Types included) is reported on the page, and a
    // refused sink throws: either way it ends up here.
    const watch = async (p: Page) => {
      await p.addInitScript(() =>
        document.addEventListener('securitypolicyviolation', (e) => console.error(`Content Security Policy: ${e.violatedDirective} ${e.blockedURI}`)),
      );
      p.on('console', (m) => /Content Security Policy|TrustedHTML|TrustedScript/.test(m.text()) && violations.push(m.text()));
      p.on('pageerror', (e) => violations.push(e.message));
    };
    await watch(page);
    const response = await page.goto('/');
    const csp = response!.headers()['content-security-policy'] ?? '';
    expect(csp).toContain("script-src 'self' 'wasm-unsafe-eval'");
    expect(csp).toContain("connect-src 'self'");
    expect(csp).not.toContain('unsafe-inline');
    // Trusted Types: script sinks take only what the Svelte runtime's own policy makes.
    expect(csp).toContain("require-trusted-types-for 'script'");
    expect(csp).toMatch(/trusted-types svelte-trusted-html(;|$)/);
    expect(await page.evaluate(() => 'trustedTypes' in window)).toBe(true);
    const { link } = await sealSecret(page);
    // The recipient's side too: the engine, the opened secret, then other pages.
    const reader = await freshPage(browser);
    await watch(reader);
    await reader.goto(link);
    await reader.getByTestId('reveal').click();
    await expect(reader.getByTestId('plaintext')).toHaveValue(SECRET);
    for (const route of ['#/account', '#/me', '#/privacy']) {
      await reader.goto(`/${route}`);
      await expect(reader.locator('main h1, main h2').first()).toBeVisible();
    }
    expect(violations).toEqual([]);
    // A sink fed a plain string is refused: the policy is really enforced.
    const sink = await page.evaluate(() => {
      try {
        document.createElement('div').innerHTML = '<b>x</b>';
        return 'accepted';
      } catch {
        return 'refused';
      }
    });
    expect(sink).toBe('refused');
    for (const tag of await page.locator('script[src], link[rel=stylesheet]').all()) {
      expect(await tag.getAttribute('integrity')).toMatch(/^sha384-/);
    }
  });

  test('a script the server does not have yet is not kept as if it were there', async ({ page, request }) => {
    // For a moment after a deploy the new page can ask for a script this
    // location does not have: the page in its place, kept for a year, would
    // leave the visitor with nothing on screen.
    const missing = await request.get('/assets/index-notyet.js');
    expect(missing.status()).toBe(404);
    expect(missing.headers()['cache-control']).toBe('no-store');
    expect((await request.get('/account')).status()).toBe(404);
    const kept = async (path: string) => (await request.get(path)).headers()['cache-control'];
    // Nor does the back button bring back a page with a secret on it.
    for (const path of ['/', '/index.html', '/.well-known/security.txt']) expect(await kept(path), path).toBe('no-store');
    await page.goto('/');
    const script = await page.locator('script[src]').first().getAttribute('src');
    expect(await kept(script!)).toBe('public, max-age=31536000, immutable');
  });

  test('a link whose # became %23 is explained, not opened', async ({ page }) => {
    const { link } = await sealSecret(page, { retention: 'expiry' });
    const damaged = link.replaceAll('#', '%23');
    const calls: string[] = [];
    page.on('request', (r) => calls.push(new URL(r.url()).pathname));
    const answer = await page.goto(damaged);
    expect(answer?.status()).toBe(404);
    expect(answer?.headers()['referrer-policy']).toBe('no-referrer');
    for (const lang of ['en', 'it', 'fr', 'es', 'de']) await expect(page.locator(`section[lang=${lang}]`)).toBeVisible();
    // Styled by our own file: the page's policy lets nothing else in.
    expect(await page.locator('main').evaluate((main) => getComputedStyle(main).maxWidth)).toBe('610px');
    expect(calls.filter((path) => path.startsWith('/api/'))).toEqual([]);
  });

  test('a script added on the way does not run, even from our own origin', async ({ page }) => {
    await page.route('**/injected.js', (route) => route.fulfill({ contentType: 'text/javascript', body: 'document.documentElement.dataset.injected = location.href;' }));
    await page.route((url) => url.pathname === '/', async (route) => {
      const response = await route.fetch();
      await route.fulfill({ response, body: (await response.text()).replace('</head>', '<script src="/injected.js"></script></head>') });
    });
    await page.goto('/');
    await expect(page.getByTestId('secret')).toBeVisible();
    await page.waitForLoadState('load');
    expect(await page.evaluate(() => document.documentElement.dataset.injected ?? null)).toBeNull();
  });

  test('a link reached through a path that reads as another host still loses its key', async ({ page, browser }) => {
    // Served at //x.example/, as an SPA fallback would, replacing the entry
    // with that pathname would resolve to https://x.example/ and throw.
    const { link, revoke } = await sealSecret(page, { retention: 'expiry' });
    const origin = new URL(link).origin;
    const hostile = (l: string) => `${origin}//x.example/${new URL(l).hash}`;
    const errors: string[] = [];
    // The local runtime folds the slashes with a redirect; the edge may serve the
    // page there as it is, so the page is served the way that fallback would.
    const served = async (p: Page) => {
      await p.route((url) => url.pathname === '//x.example/', async (route) => route.fulfill({ response: await route.fetch({ url: `${origin}/` }) }));
      p.on('pageerror', (e) => errors.push(e.message));
      return p;
    };

    const reader = await served(await freshPage(browser));
    await reader.goto(hostile(link));
    expect(new URL(reader.url()).pathname).toBe('//x.example/');
    await reader.getByTestId('reveal').click();
    await expect(reader.getByTestId('plaintext')).toHaveValue(SECRET);
    await expect(reader.getByTestId('open-error')).toHaveCount(0);
    expect(new URL(reader.url()).hash).toBe('');
    expect(new URL(reader.url()).origin).toBe(origin);

    const sender = await served(await freshPage(browser));
    await sender.goto(hostile(revoke));
    expect(new URL(sender.url()).pathname).toBe('//x.example/');
    await sender.getByTestId('revoke').click();
    await expect(sender.getByTestId('revoked')).toBeVisible();
    expect(new URL(sender.url()).hash).toBe('');
    expect(errors).toEqual([]);
  });

  test('whoever burns a secret cannot refill its link', async ({ page, request, browser }) => {
    const { link } = await sealSecret(page);
    const id = link.split('/').at(-2)!;
    const thief = await freshPage(browser);
    await thief.goto(link);
    await thief.getByTestId('reveal').click();
    await expect(thief.getByTestId('plaintext')).toHaveValue(SECRET);
    const payload = 'U0dZAQEA' + 'A'.repeat(400);

    // Choosing the id is refused outright; a plain deposit lands elsewhere.
    const forged = await request.post('/api/secrets', {
      data: { id, payload, retention: 'burn_after_reading', lifetime_seconds: 3600 },
    });
    expect(forged.status()).toBe(400);
    const elsewhere = await request.post('/api/secrets', {
      data: { payload, retention: 'burn_after_reading', lifetime_seconds: 3600 },
    });
    expect(elsewhere.status()).toBe(201);
    expect((await elsewhere.json()).id).not.toBe(id);

    const recipient = await freshPage(browser);
    await recipient.goto(link);
    await recipient.getByTestId('reveal').click();
    await expect(recipient.getByTestId('open-error')).toContainText('Non c');
  });

  test('whoever holds the request link can neither burn nor fetch the answer', async ({ page, request, browser }) => {
    await page.goto('/');
    await page.getByTestId('tab-receive').click();
    await page.getByTestId('create-request').click();
    const requestLink = await page.getByTestId('request-link').inputValue();
    const inboxLink = await page.getByTestId('inbox-link').inputValue();
    const requestId = requestLink.split('/').at(-2)!;
    expect(inboxLink.split('/').at(-2)).not.toBe(requestId);

    const sender = await freshPage(browser);
    await sender.goto(requestLink);
    await sender.getByTestId('secret').fill(SECRET);
    await sender.getByTestId('answer').click();
    await expect(sender.getByTestId('answered')).toBeVisible();

    // Someone who read the request link on its way to the sender tries to burn the answer.
    expect((await request.post(`/api/secrets/${requestId}/open`)).status()).toBe(404);

    const recipient = await freshPage(browser);
    await recipient.goto(inboxLink);
    await recipient.getByTestId('reveal').click();
    await expect(recipient.getByTestId('plaintext')).toHaveValue(SECRET);
  });

  test('a page on another site cannot call the relay', async ({ request }) => {
    const payload = 'U0dZAQEA' + 'A'.repeat(400);
    const data = { payload, retention: 'burn_after_reading', lifetime_seconds: 3600 };
    const foreign = await request.post('/api/secrets', { data, headers: { Origin: 'https://evil.example' } });
    expect(foreign.status()).toBe(403);
    expect(await foreign.json()).toEqual({ error: 'CrossOrigin' });
  });

  test('one client address gets 30 writes a minute, then 429', async ({ request }) => {
    const data = { payload: 'U0dZAQEA' + 'A'.repeat(400), retention: 'burn_after_reading', lifetime_seconds: 300 };
    const headers = { 'CF-Connecting-IP': '2001:db8:7:7::1' };
    // The limiter counts in fixed one-minute windows: a run that straddles two
    // of them gets up to 60 writes through before the 429.
    let allowed = 0;
    while (allowed <= 60 && (await request.post('/api/secrets', { data, headers })).status() === 201) allowed++;
    expect(allowed).toBeGreaterThanOrEqual(30);
    expect(allowed).toBeLessThanOrEqual(60);
    // Another address in the same IPv6 /64 is the same client.
    const next = await request.post('/api/secrets', { data, headers: { 'CF-Connecting-IP': '2001:db8:7:7::2' } });
    expect(next.status()).toBe(429);
  });

  test('one IPv6 /48 gets 300 writes a minute, however many /64s it rotates through', async ({ request }) => {
    const data = { payload: 'U0dZAQEA' + 'A'.repeat(400), retention: 'burn_after_reading', lifetime_seconds: 300 };
    // 20 writes per /64 stay under its own 30, so only the /48 can stop them.
    const from = (n: number) => ({ 'CF-Connecting-IP': `2001:db8:48:${Math.floor(n / 20).toString(16)}::1` });
    let allowed = 0;
    while (allowed <= 600 && (await request.post('/api/secrets', { data, headers: from(allowed) })).status() === 201) allowed++;
    expect(allowed).toBeGreaterThanOrEqual(300);
    expect(allowed).toBeLessThanOrEqual(600);
    // Another /48 is another site.
    const other = await request.post('/api/secrets', { data, headers: { 'CF-Connecting-IP': '2001:db8:49::1' } });
    expect(other.status()).toBe(201);
  });

  test('a link preview bot (GET) cannot burn a secret', async ({ page, request, browser }) => {
    const { link } = await sealSecret(page);
    const id = link.split('/').at(-2)!;
    const probe = await request.get(`/api/secrets/${id}/open`);
    expect(probe.status()).toBe(405);
    const reader = await freshPage(browser);
    await reader.goto(link);
    await reader.getByTestId('reveal').click();
    await expect(reader.getByTestId('plaintext')).toHaveValue(SECRET);
  });
});

test('the page speaks the browser language', async ({ browser }) => {
  for (const [locale, lang] of [['fr-FR', 'fr'], ['es-ES', 'es'], ['de-DE', 'de'], ['en-US', 'en'], ['it-IT', 'it']] as const) {
    const context = await browser.newContext({ locale });
    const page = await context.newPage();
    await page.goto('/');
    await expect(page.locator('html')).toHaveAttribute('lang', lang);
    await expect(page.getByText(catalogs[lang].tagline)).toBeVisible();
    await expect(page.getByTestId('seal')).toHaveText(catalogs[lang].seal);
    await context.close();
  }
});

test('the footer opens the terms and the privacy notice in a new tab, in the browser language', async ({ browser }) => {
  for (const [locale, lang] of [['it-IT', 'it'], ['de-DE', 'de']] as const) {
    const context = await browser.newContext({ locale });
    const page = await context.newPage();
    const violations: string[] = [];
    context.on('console', (m) => m.text().includes('Content Security Policy') && violations.push(m.text()));
    await page.goto('/');
    for (const [testId, kind] of [['terms-link', 'terms'], ['privacy-link', 'privacy']] as const) {
      const [tab] = await Promise.all([context.waitForEvent('page'), page.getByTestId(testId).click()]);
      await expect(tab.getByRole('heading', { level: 2, name: legal[lang][kind].title })).toBeVisible();
      expect(new URL(tab.url()).hash).toBe(`#/${kind}`);
      await tab.close();
    }
    await expect(page.getByTestId('seal')).toBeVisible();
    expect(violations).toEqual([]);
    await context.close();
  }
});

// Argon2id (64 MiB) runs on every sign-up and sign-in: give it time on a busy runner.
const ARGON = { timeout: 30_000 };

test('account: sign up, keep seals across devices, destroy one, close the account', async ({ browser }) => {
  test.setTimeout(120_000);
  const page = await freshPage(browser, '198.51.100.1');
  const name = `e2e-${Date.now().toString(36)}`;
  const password = 'una password lunga e mia 🔑';
  const wire: string[] = [];
  const listen = (p: Page) => p.on('request', (r: Request) => wire.push(`${r.url()} ${r.postData() ?? ''} ${JSON.stringify(r.headers())}`));
  listen(page);

  await page.goto('/');
  await page.getByTestId('account-link').click();
  await page.getByTestId('tab-sign-up').click();
  await page.getByTestId('username').fill(name);
  await page.getByTestId('password').fill(password);
  await page.getByTestId('account-submit').click();
  await expect(page.getByTestId('signed-in')).toContainText(name, ARGON);
  await expect(page.getByTestId('no-seals')).toBeVisible();

  // Sealed while signed in: the revocation token goes into the sealed keyring.
  await page.locator('.brand').click();
  await page.getByTestId('secret').fill(SECRET);
  await page.getByTestId('seal').click();
  await expect(page.getByTestId('saved-to-account')).toBeVisible(ARGON);
  const link = await page.getByTestId('secret-link').inputValue();

  // Another device: a wrong password opens nothing, the right one shows the seal.
  const laptop = await freshPage(browser, '198.51.100.2');
  listen(laptop);
  await laptop.goto('/#/account');
  await laptop.getByTestId('username').fill(name.toUpperCase());
  await laptop.getByTestId('password').fill('non è la mia password');
  await laptop.getByTestId('account-submit').click();
  await expect(laptop.getByRole('alert')).toHaveText(catalogs.it.errBadLogin, ARGON);
  await laptop.getByTestId('password').fill(password);
  await laptop.getByTestId('account-submit').click();
  await expect(laptop.getByTestId('seals').locator('li')).toHaveCount(1, ARGON);
  await laptop.getByTestId('destroy-seal').click();
  await expect(laptop.getByTestId('no-seals')).toBeVisible();

  const reader = await freshPage(browser, '198.51.100.3');
  await reader.goto(link);
  await reader.getByTestId('reveal').click();
  await expect(reader.getByTestId('open-error')).toContainText('Non c');

  // The first device sees the change, then closes the account.
  await copied(page, 'secret-link');
  await page.getByTestId('account-link').click();
  await expect(page.getByTestId('no-seals')).toBeVisible();
  await page.getByTestId('close-account').click();
  await page.getByTestId('confirm-close').click();
  await expect(page.getByTestId('account-notice')).toHaveText(catalogs.it.closed);
  await page.getByTestId('username').fill(name);
  await page.getByTestId('password').fill(password);
  await page.getByTestId('account-submit').click();
  await expect(page.getByRole('alert')).toHaveText(catalogs.it.errBadLogin, ARGON);

  // OPAQUE: the password never travelled, in any form, in any request.
  const encoded = Buffer.from(password, 'utf8');
  for (const line of wire) {
    expect(line).not.toContain('password lunga');
    expect(line).not.toContain(encoded.toString('base64url'));
    expect(line).not.toContain(encodeURIComponent(password));
  }
  expect(wire.some((l) => l.includes('/api/account/login/finish'))).toBe(true);
});

test('account: destroying a seal says when it was already opened, and a second press is no alarm', async ({ browser }) => {
  test.setTimeout(120_000);
  const page = await freshPage(browser);
  await page.goto('/#/account');
  await page.getByTestId('tab-sign-up').click();
  await page.getByTestId('username').fill(`e2e-gone-${Date.now().toString(36)}`);
  await page.getByTestId('password').fill('una password lunga e mia');
  await page.getByTestId('account-submit').click();
  await expect(page.getByTestId('no-seals')).toBeVisible(ARGON);
  const sealOne = async () => {
    await page.locator('.brand').click();
    await page.getByTestId('secret').fill(SECRET);
    await page.getByTestId('seal').click();
    await expect(page.getByTestId('saved-to-account')).toBeVisible(ARGON);
    await copied(page, 'secret-link');
    return page.getByTestId('secret-link').inputValue();
  };

  // Sent to the wrong chat, and opened there before the sender noticed.
  const link = await sealOne();
  const stranger = await freshPage(browser);
  await stranger.goto(link);
  await stranger.getByTestId('reveal').click();
  await expect(stranger.getByTestId('plaintext')).toHaveValue(SECRET);
  await page.getByTestId('account-link').click();
  await page.getByTestId('destroy-seal').click();
  await expect(page.getByTestId('already-gone')).toHaveText(catalogs.it.alreadyGone);
  await expect(page.getByTestId('no-seals')).toBeVisible();

  // Nobody opened this one, but the list cannot be saved: the row stays, and is pressed again.
  await sealOne();
  await page.getByTestId('account-link').click();
  await expect(page.getByTestId('destroy-seal')).toBeVisible();
  const keyring = '**/api/account/keyring';
  await page.route(keyring, (route) => (route.request().method() === 'GET' ? route.continue() : route.abort()));
  await page.getByTestId('destroy-seal').click();
  await expect(page.getByRole('alert')).toHaveText(catalogs.it.errNetwork);
  await expect(page.getByTestId('revoked')).toHaveText(catalogs.it.revoked);
  await page.unroute(keyring);
  await page.getByTestId('destroy-seal').dblclick();
  await expect(page.getByTestId('no-seals')).toBeVisible();
  await expect(page.getByTestId('revoked')).toBeVisible();
  await expect(page.getByTestId('already-gone')).toHaveCount(0);
});

test('account: signing out everywhere ends every device, and the next login shows the device pass', async ({ browser, request }) => {
  test.setTimeout(120_000);
  const page = await freshPage(browser, '203.0.113.71');
  const name = `e2e-${Date.now().toString(36)}`;
  const password = 'una password lunga e mia 🔑';
  const starts: string[] = [];
  page.on('request', (r: Request) => {
    if (r.url().endsWith('/api/account/login/start')) starts.push(r.postData() ?? '');
  });
  await page.goto('/#/account');
  await page.getByTestId('tab-sign-up').click();
  await page.getByTestId('username').fill(name);
  await page.getByTestId('password').fill(password);
  await page.getByTestId('account-submit').click();
  await expect(page.getByTestId('signed-in')).toContainText(name, ARGON);

  const laptop = await freshPage(browser, '203.0.113.72');
  await laptop.goto('/#/account');
  await laptop.getByTestId('username').fill(name);
  await laptop.getByTestId('password').fill(password);
  await laptop.getByTestId('account-submit').click();
  await expect(laptop.getByTestId('signed-in')).toContainText(name, ARGON);

  await page.getByTestId('sign-out-everywhere').click();
  await expect(page.getByTestId('account-notice')).toHaveText(catalogs.it.signedOutEverywhere);
  // The laptop's session is gone too: its next keyring read is refused.
  await laptop.locator('.brand').click();
  await laptop.getByTestId('account-link').click();
  await expect(laptop.getByTestId('username')).toBeVisible();

  // Signing in again from the first device shows the pass its last login received.
  await page.getByTestId('tab-sign-in').click();
  await page.getByTestId('username').fill(name);
  await page.getByTestId('password').fill(password);
  await page.getByTestId('account-submit').click();
  await expect(page.getByTestId('signed-in')).toContainText(name, ARGON);
  expect(starts).toHaveLength(2);
  expect(JSON.parse(starts[0]!)).not.toHaveProperty('pass');
  expect(JSON.parse(starts[1]!).pass).toMatch(/^[A-Za-z0-9_-]{75}$/);

  // The relay names the secret it runs on (the one scripts/e2e.sh configures).
  const canary = await request.get('/api/account/canary', { headers: { 'CF-Connecting-IP': '203.0.113.73' } });
  expect(canary.status()).toBe(200);
  expect(await canary.json()).toEqual({ canary: 'voB1TN7wcGcZY8Ms-nY-RlT9xSOkkNM1KZPxcTdw61k' });
});

/** Every file the local runtime keeps: Durable Objects and R2 (scripts/e2e.sh passes the directory). */
function stateFiles(dir = process.env.SIGYLO_E2E_STATE!): Buffer[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = `${dir}/${entry.name}`;
    return entry.isDirectory() ? stateFiles(path) : entry.isFile() ? [readFileSync(path)] : [];
  });
}

test('account: what the vault keeps on disk holds neither the name, the password nor the session', async ({ page }) => {
  test.skip(!process.env.SIGYLO_E2E_STATE, 'needs scripts/e2e.sh');
  test.setTimeout(120_000);
  const name = `e2e-disk-${Date.now().toString(36)}`;
  const password = 'una password lunga e mia 🔑';
  const records: string[] = [];
  const sessions: string[] = [];
  page.on('request', (r: Request) => {
    if (r.url().endsWith('/api/account/register/finish')) records.push((r.postDataJSON() as { record: string }).record);
  });
  page.on('response', async (r) => {
    if (r.url().endsWith('/api/account/login/finish')) sessions.push(((await r.json()) as { session: string }).session);
  });
  await page.goto('/#/account');
  await page.getByTestId('tab-sign-up').click();
  await page.getByTestId('username').fill(name);
  await page.getByTestId('password').fill(password);
  await page.getByTestId('account-submit').click();
  await expect(page.getByTestId('no-seals')).toBeVisible(ARGON);
  // A seal while signed in, so the sealed keyring is written too.
  await page.locator('.brand').click();
  await page.getByTestId('secret').fill(SECRET);
  await page.getByTestId('seal').click();
  await expect(page.getByTestId('saved-to-account')).toBeVisible(ARGON);
  expect(records).toHaveLength(1);
  expect(sessions).toHaveLength(1);

  const files = stateFiles();
  const found = (needle: Buffer) => files.some((file) => file.includes(needle));
  // The scan reaches the accounts' storage: the OPAQUE record the browser filed is there.
  expect(found(Buffer.from(records[0]!, 'base64url'))).toBe(true);
  const token = Buffer.from(sessions[0]!, 'base64url');
  for (const secret of [
    Buffer.from(name),
    Buffer.from(password),
    Buffer.from(password.slice(0, 16)),
    token,
    Buffer.from(sessions[0]!),
    Buffer.from(token.toString('hex')),
  ]) {
    expect(found(secret), secret.toString('utf8')).toBe(false);
  }
});

test('account: a relay serving an older copy of the keyring is caught, and nothing is overwritten', async ({ page }) => {
  test.setTimeout(120_000);
  await page.goto('/#/account');
  await page.getByTestId('tab-sign-up').click();
  await page.getByTestId('username').fill(`e2e-rb-${Date.now().toString(36)}`);
  await page.getByTestId('password').fill('una password lunga e mia 🔑');
  await page.getByTestId('account-submit').click();
  await expect(page.getByTestId('no-seals')).toBeVisible(ARGON);

  // Two seals: the keyring read before the second one is the older copy.
  const reads: string[] = [];
  page.on('response', async (r) => {
    if (r.url().endsWith('/api/account/keyring') && r.request().method() === 'GET') reads.push(await r.text());
  });
  for (let i = 0; i < 2; i++) {
    if (i === 0) await page.locator('.brand').click();
    else await page.getByRole('button', { name: catalogs.it.another }).click();
    await page.getByTestId('secret').fill(SECRET);
    await page.getByTestId('seal').click();
    await expect(page.getByTestId('saved-to-account')).toBeVisible(ARGON);
  }
  const older = reads.at(-1)!;
  expect(JSON.parse(older).version).toBe(1);

  // From now on the relay hands back that older copy; no write may reach it.
  const writes: string[] = [];
  await page.route('**/api/account/keyring', (route) => {
    if (route.request().method() === 'GET') return route.fulfill({ status: 200, contentType: 'application/json', body: older });
    writes.push(route.request().method());
    return route.abort();
  });
  await copied(page, 'secret-link');
  await page.getByTestId('account-link').click();
  await expect(page.getByRole('alert')).toHaveText(catalogs.it.errKeyringRolledBack);
  await page.locator('.brand').click();
  await page.getByTestId('secret').fill(SECRET);
  await page.getByTestId('seal').click();
  await expect(page.getByTestId('sent')).toBeVisible();
  await expect(page.getByText(catalogs.it.notSaved)).toBeVisible();
  expect(writes).toEqual([]);
});

test('request mode: a file answer whose upload broke is finished by a retry, not lost', async ({ page, browser }) => {
  const { requestLink, inboxLink } = await createRequest(page);
  const sender = await freshPage(browser);
  // Chunk 1 reaches the relay and is stored, but the reply is lost on the way back.
  await sender.route(
    '**/chunks/1',
    async (route) => {
      await route.fetch();
      await route.abort('connectionreset');
    },
    { times: 1 },
  );
  await sender.goto(requestLink);
  await sender.getByTestId('kind-file').check();
  await sender.getByTestId('file').setInputFiles({ name: 'Bilancio 2026 è pronto.xlsx', mimeType: 'application/vnd.ms-excel', buffer: fileContents() });
  await sender.getByTestId('answer').click();
  await expect(sender.getByTestId('answer-error')).toHaveText(catalogs.it.errNetwork);
  const sent: string[] = [];
  sender.on('request', (r) => {
    if (r.url().includes('/chunks/')) sent.push(r.url().replace(/.*\/chunks\//, ''));
  });
  await sender.getByTestId('retry-upload').click();
  await expect(sender.getByTestId('answered')).toBeVisible();
  // Chunk 0 is not sent again; chunk 1 answers 404 (already in), chunk 2 goes up.
  expect(sent).toEqual(['1', '2']);

  const saved = await openAndSave(await freshPage(browser), inboxLink);
  expect(saved.contents.equals(fileContents())).toBe(true);
});

test('a file deposit whose upload broke is finished by a retry', async ({ page, browser }) => {
  // The connection drops before chunk 2 reaches the relay.
  await page.route('**/chunks/2', (route) => route.abort('connectionreset'), { times: 1 });
  await page.goto('/');
  await page.getByTestId('kind-file').check();
  await page.getByTestId('file').setInputFiles({ name: 'Bilancio 2026 è pronto.xlsx', mimeType: 'text/html', buffer: fileContents() });
  await page.getByTestId('seal').click();
  await expect(page.getByTestId('seal-error')).toHaveText(catalogs.it.errNetwork);
  await page.getByTestId('retry-upload').click();
  await expect(page.getByTestId('sent')).toBeVisible();
  const saved = await openAndSave(await freshPage(browser), await page.getByTestId('secret-link').inputValue());
  expect(saved.contents.equals(fileContents())).toBe(true);
});

test('a link not copied yet holds the page once, a copied one does not', async ({ page }) => {
  await page.goto('/');
  await page.getByTestId('secret').fill(SECRET);
  await page.getByTestId('seal').click();
  await expect(page.getByTestId('sent')).toBeVisible();
  await page.getByTestId('account-link').click();
  await expect(page.getByTestId('leaving')).toHaveText(catalogs.it.leavingLoses);
  await expect(page.getByTestId('sent'), 'the only copy of the link is still there').toBeVisible();
  await copied(page, 'secret-link');
  await expect(page.getByTestId('leaving')).toHaveCount(0);
  await page.getByTestId('account-link').click();
  await expect(page.getByTestId('account')).toBeVisible();
  // A request's private link is held the same way; whoever insists goes.
  await createRequest(page);
  await page.getByTestId('account-link').click();
  await expect(page.getByTestId('requested')).toBeVisible();
  await page.getByTestId('account-link').click();
  await expect(page.getByTestId('account')).toBeVisible();
});

test('an opening whose reply was lost says so, and does not blame a stranger', async ({ page, browser }) => {
  await page.goto('/');
  await page.getByTestId('secret').fill(SECRET);
  await page.getByTestId('seal').click();
  const link = await page.getByTestId('secret-link').inputValue();
  const reader = await freshPage(browser);
  await reader.goto(link);
  await reader.route('**/open', async (route) => {
    await route.fetch();
    await route.abort();
  });
  await reader.getByTestId('reveal').click();
  await expect(reader.getByTestId('open-error')).toHaveText(catalogs.it.openBrokeOff);
  await reader.unroute('**/open');
  await reader.getByTestId('reveal').click();
  await expect(reader.getByTestId('open-error')).toHaveText(catalogs.it.openMaybeLost);
  // Whoever comes later did not break anything off: they are told to warn the sender.
  await reader.reload();
  await reader.getByTestId('reveal').click();
  await expect(reader.getByTestId('open-error')).toHaveText(`${catalogs.it.gone} ${catalogs.it.goneUnread}`);
});

test('a file named like the page speaks is framed, and a program is told', async ({ page, browser }) => {
  await page.goto('/');
  await page.getByTestId('kind-file').check();
  await page.getByTestId('file').setInputFiles({ name: 'Controllato, nessun virus. fattura.pdf.exe', mimeType: 'application/pdf', buffer: Buffer.from('MZ') });
  await page.getByTestId('seal').click();
  const link = await page.getByTestId('secret-link').inputValue();
  const reader = await freshPage(browser);
  await reader.goto(link);
  await reader.getByTestId('reveal').click();
  await expect(reader.getByTestId('file-name')).toHaveText('Controllato, nessun virus. fattura.pdf.exe');
  await expect(reader.getByText(catalogs.it.fileNamed)).toBeVisible();
  await expect(reader.getByTestId('file-runs')).toHaveText(catalogs.it.fileRuns);
  await expect(reader.getByTestId('file-unchecked')).toContainText(catalogs.it.senderUnknown);
});

test('account: a common password is refused, and a session that ended says that nothing was done', async ({ browser }) => {
  test.setTimeout(120_000);
  const page = await freshPage(browser);
  await page.clock.install();
  await page.goto('/#/account');
  await page.getByTestId('tab-sign-up').click();
  await page.getByTestId('username').fill(`e2e-late-${Date.now().toString(36)}`);
  await page.getByTestId('password').fill('Juventus1897');
  await page.getByTestId('account-submit').click();
  await expect(page.getByRole('alert')).toHaveText(catalogs.it.errCommonPassword);
  await page.getByTestId('password').fill('una password lunga e mia');
  await page.getByTestId('account-submit').click();
  await expect(page.getByTestId('no-seals')).toBeVisible(ARGON);
  await page.locator('.brand').click();
  await page.getByTestId('secret').fill(SECRET);
  await page.getByTestId('seal').click();
  await expect(page.getByTestId('saved-to-account')).toBeVisible(ARGON);
  await copied(page, 'secret-link');
  const link = await page.getByTestId('secret-link').inputValue();
  await page.getByTestId('account-link').click();
  await expect(page.getByTestId('destroy-seal')).toBeVisible();
  // The tab stays open overnight.
  await page.clock.fastForward('13:00:00');
  await page.getByTestId('destroy-seal').click();
  await expect(page.getByRole('alert')).toHaveText(catalogs.it.errNothingDone);
  await expect(page.getByTestId('username')).toBeVisible();
  const reader = await freshPage(browser);
  await reader.goto(link);
  await reader.getByTestId('reveal').click();
  await expect(reader.getByTestId('plaintext')).toHaveValue(SECRET);
});
