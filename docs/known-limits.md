# Known limits

What Sigylo does not protect from, and what it gives up on purpose. If you found one of these, it is
not news; if you found a way to make one worse than it says here, please [tell us](../SECURITY.md).

No independent person has audited Sigylo yet. The checks so far were made with AI agents by its
author, and are only as good as that.

## The page and the link

- **On the web, the promise rests on the page you receive.** Whoever took control of the hosting could
  serve one that sends secrets away. The [installable app](../app/README.md) does not download its page.
- **Whoever holds the link opens the secret.** Sigylo does not know who made a link either: someone who
  controls the channel can open one and send you another. Confirm account numbers and files by voice.
- **Links stay in the browser's history with their key**, and in its sync, until you clear it. A read-once
  link opens nothing once read.
- **A program that turns the link's `#` into `%23` sends the key to the server** inside the address. The
  page then explains it; the secret should be revoked and sealed again.
- **The id in a link, alone, is enough to destroy a read-once secret**, not to read it. The id is in the
  address of the calls, so a proxy that opens TLS traffic sees it.
- **Files are not scanned.** Sigylo cannot see them. They are at most 10 MiB.

## Reading once

- A read-once secret is delivered **at most** once. If the connection drops while it is being delivered it
  is lost, and nobody can tell that from someone else having read it.
- After a wrong passphrase, the only copy left is in the open page: closing it loses the secret.
- An answer kept until its expiry cannot be withdrawn by its sender, and a request cannot be cancelled.
- Revoking works until the secret is read. It cannot take back what someone has already copied.

## Who sent it

- The sender code belongs to a browser profile, not to a person: everyone who uses that browser signs
  with it, and whoever copies the browser's data can too.
- A signature covers all of a text. For a file it covers the name, the size and the file's key, not the
  contents: whoever has the recipient's private link and can alter what the relay delivers could show
  another file of the same size as signed.
- A request for an expected sender hides the code only from people who do not know it: whoever suspects
  a code can check it against the link.

## What the service can see

- Whether a secret is a file, an answer, signed or behind a passphrase, its size rounded up (for a file,
  the number of 1 MiB pieces and the rounded size of the last), its expiry and the times of each call. Never the
  contents, the file name or who signed.
- Your address, in memory, to limit requests; your username while you sign in (only a keyed hash is kept).
- Sealing while signed in changes the account at the same moment: the times tie the two together.
- Logs are off, so nobody notices that someone is guessing, probing or filling the storage.

## Accounts

- An account holds only the codes that destroy your secrets, never a link or a secret.
- The password cannot be changed or recovered. Whoever obtained both the server's secret and its records
  could try passwords offline: use one that is long and used nowhere else.
- An open session can close the account without asking for the password again, and lasts 12 hours at most.
- A device pass copied from a browser stays valid for 90 days. It only gives its own allowance of attempts.
- The sign-in protocol (OPAQUE) is not post-quantum yet. The secrets are, whatever the account.

## Being there

- The service is free and anonymous, with ceilings on what it keeps. Someone determined could fill them with secrets
  that last 7 days and stop everybody from sealing new ones until those expire. Opening, burning and
  revoking go on.
- If the rate limiter does not answer, new secrets wait; what is already there can still be opened and revoked.
- What expired can no longer be opened from that second. Its ciphertext is normally deleted within half
  an hour; after a flood it can wait days, and goes in any case about 8 days after it was written.

## On the device

- JavaScript cannot wipe its own memory: copies of what you type or read stay there until the browser
  reuses it. The engine (Rust, in Wasm) wipes its own.
- A device with little memory may fail to open a secret behind a passphrase, which needs 64 MiB.
- The sender key is kept in clear in the browser's storage, or in the app's data folder.

## The app

- Its installers on GitHub are not signed by Apple or Microsoft: compare them with `SHA256SUMS`. The
  copy in the Microsoft Store is signed by the Store.
- It does not update by itself, except from the Store: look at the [releases](https://github.com/pietrangelo/Sigylo/releases) now and then.
- Its connection (TLS) is not post-quantum. The secrets inside it are.
