import { readFileSync, readdirSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

// A read-only field shows something the page made: an opened secret, a new
// link with its key. Firefox's session store writes form field values to disk
// (sessionstore.jsonlz4) unless the field opts out with autocomplete="off".
const dir = new URL('../src/components/', import.meta.url);
const components = readdirSync(dir)
  .filter((f) => f.endsWith('.svelte'))
  .map((f) => ({ name: f, source: readFileSync(new URL(f, dir), 'utf8') }));

function fields(source: string): string[] {
  // An arrow function inside an attribute (`=>`) does not end the tag.
  return [...source.matchAll(/<(?:input|textarea)\b(?:=>|[^>])*>/g)].map((m) => m[0]);
}

function readonlyFields(source: string): string[] {
  return fields(source).filter((tag) => /\sreadonly\b/.test(tag));
}

const passphraseFields = components.flatMap((c) =>
  fields(c.source)
    .filter((tag) => tag.includes('bind:value={passphrase}'))
    .map((tag) => ({ name: c.name, tag })),
);

describe('fields', () => {
  it('the opened secret and the new links are read-only fields', () => {
    const found = components.flatMap((c) => readonlyFields(c.source).map((tag) => `${c.name} ${tag}`));
    expect(found.some((f) => f.startsWith('Opener.svelte') && f.includes('data-testid="plaintext"'))).toBe(true);
    expect(found.some((f) => f.startsWith('LinkBox.svelte'))).toBe(true);
  });

  it('a passphrase is asked for where a secret is sealed and where it is opened, and never left empty', () => {
    expect(passphraseFields.map((f) => f.name).sort()).toEqual(['Opener.svelte', 'SealOptions.svelte']);
    for (const { name, tag } of passphraseFields) expect(tag, name).toMatch(/\srequired\b/);
  });

  describe('adversary', () => {
    it('no read-only field is kept by the browser: no autocomplete, no spellcheck', () => {
      for (const { name, source } of components) {
        for (const tag of readonlyFields(source)) {
          expect(tag, name).toContain('autocomplete="off"');
          expect(tag, name).toContain('spellcheck="false"');
        }
      }
    });

    it('no password manager takes a secret\'s passphrase for the account password', () => {
      // Chromium offers to save any type="password" field, whatever its
      // autocomplete says, and then fills it in place of the account's.
      for (const { name, tag } of passphraseFields) {
        expect(tag, name).not.toContain('type="password"');
        expect(tag, name).toContain('autocomplete="off"');
        expect(tag, name).toContain('spellcheck="false"');
        // A phone would capitalize the first letter, and that is another passphrase.
        expect(tag, name).toContain('autocapitalize="none"');
        expect(tag, name).toContain('autocorrect="off"');
      }
    });
  });
});
