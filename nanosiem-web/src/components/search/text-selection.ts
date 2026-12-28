// SPDX-License-Identifier: AGPL-3.0-or-later

import type { MouseEvent } from 'react';

// NAN-3220: a click that ends a text selection must not act like a click.
// Analysts drag, double-click or triple-click raw event text to copy values,
// and the browser fires `click` at the end of each of those gestures.
const DRAG_THRESHOLD_PX = 4;
let lastPointerDown: { x: number; y: number } | null = null;

export function recordPointerDown(e: MouseEvent) {
  lastPointerDown = { x: e.clientX, y: e.clientY };
}

/** True when this click finished a selection gesture rather than a plain click. */
export function isTextSelectionGesture(e: MouseEvent): boolean {
  // Keyboard activation (Enter/Space on a button) reports detail 0.
  if (e.detail === 0) return false;
  // The second and third clicks of a double/triple click select a word/line.
  if (e.detail > 1) return true;
  if (lastPointerDown) {
    const dx = Math.abs(e.clientX - lastPointerDown.x);
    const dy = Math.abs(e.clientY - lastPointerDown.y);
    if (dx > DRAG_THRESHOLD_PX || dy > DRAG_THRESHOLD_PX) return true;
  }
  const selection = typeof window !== 'undefined' ? window.getSelection() : null;
  return !!selection && !selection.isCollapsed && selection.toString().length > 0;
}
