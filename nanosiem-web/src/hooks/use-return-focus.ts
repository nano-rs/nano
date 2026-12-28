// SPDX-License-Identifier: AGPL-3.0-or-later

import { useRef } from 'react';

/**
 * Give focus back to whatever opened a dialog when it closes.
 *
 * Radix only does this for dialogs opened by a `DialogTrigger`. One that is
 * opened from state (`open={...}`) would leave focus on the page body. Spread
 * the result on `DialogContent`. `focusFirst` picks the element to focus on
 * open, instead of the first one in the dialog.
 */
export function useReturnFocus(focusFirst?: () => HTMLElement | null | undefined) {
  const opener = useRef<Element | null>(null);
  return {
    onOpenAutoFocus: (event: Event) => {
      opener.current = document.activeElement;
      const target = focusFirst?.();
      if (target) {
        event.preventDefault();
        target.focus();
      }
    },
    onCloseAutoFocus: (event: Event) => {
      const target = opener.current;
      opener.current = null;
      if (target instanceof HTMLElement && target.isConnected && target !== document.body) {
        event.preventDefault();
        target.focus();
      }
    },
  };
}
