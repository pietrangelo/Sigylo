// What the whole page must know about the view it shows.

/** Something on screen exists nowhere else (a link not copied, a burned secret): leaving loses it. */
export const onlyHere: { held: boolean } = $state({ held: false });

/**
 * False for a moment after the page appears or comes back to the front. A
 * hostile page can put Sigylo under the second press of a double click: the
 * buttons that open, destroy or answer do not take a press that fast.
 */
export const settled: { yet: boolean } = $state({ yet: false });

const SETTLING_MS = 700;
let timer: ReturnType<typeof setTimeout> | undefined;

export function settle(): void {
  settled.yet = false;
  clearTimeout(timer);
  timer = setTimeout(() => (settled.yet = true), SETTLING_MS);
}
