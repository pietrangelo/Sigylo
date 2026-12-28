// Copying to the clipboard, which a browser may refuse.

/** Whether the text really is on the clipboard: a refusal must not look like a copy. */
export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}
