// SPDX-License-Identifier: AGPL-3.0-or-later

import { useCallback, useEffect, useRef, useState } from 'react';
import { copyText } from '@/lib/clipboard';

export type CopyStatus = 'idle' | 'copied' | 'failed';

/** Copy text and report the result for 1.5 seconds, for a button label. */
export function useCopyStatus(text: string): { status: CopyStatus; copy: () => Promise<void> } {
  const [status, setStatus] = useState<CopyStatus>('idle');
  const timerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
        timerRef.current = null;
      }
    };
  }, []);

  const copy = useCallback(async () => {
    if (!text) return;
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    const ok = await copyText(text);
    if (!mountedRef.current) return;
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
    }
    setStatus(ok ? 'copied' : 'failed');
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null;
      if (mountedRef.current) setStatus('idle');
    }, 1500);
  }, [text]);

  return { status, copy };
}
