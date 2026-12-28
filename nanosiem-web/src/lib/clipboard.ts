// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Write text to the clipboard with a synchronous DOM fallback.
 *
 * `navigator.clipboard.writeText` is unavailable on non-HTTPS LAN origins
 * (e.g. `http://192.168.x.x:5173`) and can reject when focus/permission state
 * changes in Safari or embedded frames. Falling back to an off-screen readonly
 * textarea + `document.execCommand('copy')` keeps every Copy button working.
 */
const FOCUS_TRAP_SELECTOR =
  '[role="menu"], [role="dialog"], [role="alertdialog"], [data-radix-popper-content-wrapper]';
const OPEN_OVERLAY_SELECTOR =
  '[role="alertdialog"][data-state="open"], [role="dialog"][data-state="open"], [role="menu"][data-state="open"]';

function fallbackCopyText(text: string): boolean {
  if (typeof document === 'undefined' || !document.body) return false;
  const previousActive =
    document.activeElement instanceof HTMLElement ? document.activeElement : null;
  // Mount inside an active Radix focus-trapped portal (menu / dialog) when one
  // owns focus — or the topmost open overlay when focus fell to document.body —
  // otherwise Radix FocusScope immediately steals focus back from a
  // document.body textarea before execCommand('copy') runs.
  const activeHost = previousActive?.closest(FOCUS_TRAP_SELECTOR);
  const openOverlays = activeHost ? null : document.querySelectorAll(OPEN_OVERLAY_SELECTOR);
  const host = activeHost ?? openOverlays?.[openOverlays.length - 1] ?? document.body;
  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.setAttribute('readonly', '');
  textarea.setAttribute('aria-hidden', 'true');
  textarea.style.position = 'fixed';
  textarea.style.top = '0';
  textarea.style.left = '-9999px';
  textarea.style.opacity = '0';
  textarea.style.pointerEvents = 'none';
  host.appendChild(textarea);
  try {
    textarea.focus({ preventScroll: true });
    textarea.select();
    textarea.setSelectionRange(0, text.length);
    return typeof document.execCommand === 'function' ? document.execCommand('copy') : false;
  } catch {
    return false;
  } finally {
    textarea.remove();
    previousActive?.focus?.({ preventScroll: true });
  }
}

/** Write text to the clipboard; resolves false only when both APIs fail. */
export async function copyText(text: string): Promise<boolean> {
  try {
    const secureContext = typeof window === 'undefined' || window.isSecureContext !== false;
    if (secureContext && typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall through to synchronous textarea fallback below.
  }
  return fallbackCopyText(text);
}
