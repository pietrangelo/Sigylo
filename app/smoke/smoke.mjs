// Drives the built app through WebDriver (tauri-driver + WebKitWebDriver) and
// checks, in the real webview, what the unit tests can only assume: the page
// has no network and no Tauri API beyond its two commands, and the webview
// never leaves the bundle. Nothing here talks to the production relay.
//
//   node app/smoke/smoke.mjs <app binary> <downloads dir> <data dir>   (tauri-driver on :4444)

import { existsSync, readFileSync, statSync, symlinkSync } from 'node:fs';
import { createServer } from 'node:net';
import { join } from 'node:path';

const DRIVER = 'http://127.0.0.1:4444';
// The downloads folder app-smoke.sh gives the app.
const DOWNLOADS = process.argv[3];
// Where the webview keeps the app's storage, the sender identity included.
const DATA = join(process.argv[4], 'net.sigylo.app');
const VERSION = JSON.parse(readFileSync(new URL('../tauri.conf.json', import.meta.url), 'utf8')).version;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function wd(method, path, body) {
  const response = await fetch(DRIVER + path, { method, headers: { 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  const { value } = await response.json();
  if (value?.error) throw new Error(`${path}: ${value.error} ${value.message}`);
  return value;
}

const { sessionId } = await wd('POST', '/session', { capabilities: { alwaysMatch: { 'tauri:options': { application: process.argv[2] } } } });
const run = (script) => wd('POST', `/session/${sessionId}/execute/sync`, { script, args: [] });
const runAsync = (script) => wd('POST', `/session/${sessionId}/execute/async`, { script: `const done = arguments[arguments.length - 1]; ${script}`, args: [] });
const url = () => wd('GET', `/session/${sessionId}/url`);

// Compare scheme and host, not a prefix: http://tauri.localhost.evil.example is not the bundle.
const inBundle = (u) => {
  const { protocol, host } = new URL(u);
  return (protocol === 'tauri:' && host === 'localhost') || (protocol === 'http:' && host === 'tauri.localhost');
};

let failures = 0;
function check(name, actual, expected) {
  const ok = typeof expected === 'function' ? expected(actual) : actual === expected;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}: ${JSON.stringify(actual)}`);
  if (!ok) failures++;
}

try {
  for (let i = 0; i < 50 && !(await run('return !!document.querySelector("[data-testid=paste-link]")')); i++) await sleep(200);
  check('serves the bundle', await url(), inBundle);
  check('shows the app view with the paste box', await run('return !!document.querySelector("[data-testid=paste-link]")'), true);
  check('exposes no global Tauri API', await run('return typeof window.__TAURI__'), 'undefined');
  check(
    'the page cannot reach the network',
    await runAsync('fetch("https://example.com/", { cache: "no-store" }).then(() => done("reached"), () => done("blocked"))'),
    'blocked',
  );
  // The content policy says nothing about a preconnect: the webview itself must have no way out.
  let connections = 0;
  const outside = createServer((socket) => {
    connections++;
    socket.destroy();
  });
  await new Promise((resolve) => outside.listen(0, '127.0.0.1', resolve));
  await run(`const link = document.createElement("link"); link.rel = "preconnect"; link.href = "http://127.0.0.1:${outside.address().port}"; document.head.append(link);`);
  await sleep(1500);
  outside.close();
  check('not even by connecting ahead of a request', connections, 0);
  check('no other user of the computer can read the storage', (statSync(DATA).mode & 0o777).toString(8), '700');
  check(
    'the relay command refuses calls outside the API',
    await runAsync('window.__TAURI_INTERNALS__.invoke("relay", { id: "AAECAwQFBgcICQoLDA0ODw", method: "GET", path: "/admin", body: null }).then(() => done("sent"), (e) => done(String(e)))'),
    'UnknownRoute',
  );
  check(
    'plugin commands are not granted',
    await runAsync('window.__TAURI_INTERNALS__.invoke("plugin:opener|open_url", { url: "https://example.com/" }).then(() => done("allowed"), () => done("refused"))'),
    'refused',
  );
  check(
    'the shell opens no page but its own few',
    await runAsync('window.__TAURI_INTERNALS__.invoke("open_page", { page: "https://example.com/" }).then(() => done("opened"), (e) => done(String(e)))'),
    'UnknownPage',
  );
  check('shows which version it is', await run('return document.querySelector("[data-testid=app-version]").textContent'), (text) => text.includes(VERSION));
  await run(`const input = document.querySelector("#paste"); input.value = "https://evil.example/#/s/AAECAwQFBgcICQoLDA0ODw/AAECAwQFBgcICQoLDA0ODwABAgMEBQYHCAkKCwwNDg8"; input.dispatchEvent(new Event("input", { bubbles: true })); document.querySelector("[data-testid=paste-link] button").click();`);
  await sleep(300);
  check('a pasted foreign link is refused', await run('return !!document.querySelector("[data-testid=paste-link] [role=alert]")'), true);
  check('and nothing navigated', await run('return location.hash'), '');
  // A Sigylo link opens in memory: its key never enters the address, which
  // a Chromium webview (WebView2 on Windows) records in a History file on disk.
  await run(`const input = document.querySelector("#paste"); input.value = "https://sigylo.net/#/s/AAECAwQFBgcICQoLDA0ODw/AAECAwQFBgcICQoLDA0ODwABAgMEBQYHCAkKCwwNDg8"; input.dispatchEvent(new Event("input", { bubbles: true })); document.querySelector("[data-testid=paste-link] button").click();`);
  await sleep(300);
  check('a pasted Sigylo link opens in the app', await run('return !!document.querySelector("[data-testid=reveal]")'), true);
  check('without its key ever entering the address', await url(), (u) => inBundle(u) && new URL(u).hash === '');
  // Saving an opened file: the page hands the webview an octet-stream blob,
  // exactly as files.ts saveFile does, and it must land in the downloads.
  const save = (name) =>
    runAsync(`addEventListener("sigylo:saved", (e) => done(e.detail), { once: true }); setTimeout(() => done("never told"), 10000); const url = URL.createObjectURL(new Blob([new TextEncoder().encode("sealed bytes")], { type: "application/octet-stream" })); const a = document.createElement("a"); a.href = url; a.download = "${name}"; a.rel = "noopener"; document.body.append(a); a.click(); a.remove();`);
  const contents = (name) => existsSync(join(DOWNLOADS, name)) && readFileSync(join(DOWNLOADS, name), 'utf8');
  check('the page is told that a file was saved', await save('smoke-check.bin'), true);
  check('a saved file lands in the downloads', contents('smoke-check.bin'), 'sealed bytes');
  // A link to a file that does not exist yet is a taken name, not a free one.
  const elsewhere = join(DOWNLOADS, 'config', 'elsewhere');
  symlinkSync(elsewhere, join(DOWNLOADS, 'linked.txt'));
  check('a file named like a link is saved too', await save('linked.txt'), true);
  check('under another name', contents('linked (1).txt'), 'sealed bytes');
  check('and nothing is written where the link points', existsSync(elsewhere), false);
  check('and the page stays where it was', await url(), inBundle);
  await run('location.href = "https://example.com/"');
  await sleep(1500);
  check('the webview never leaves the bundle', await url(), inBundle);
} finally {
  await wd('DELETE', `/session/${sessionId}`).catch(() => {});
}

if (failures > 0) {
  console.error(`${failures} check(s) failed`);
  process.exit(1);
}
